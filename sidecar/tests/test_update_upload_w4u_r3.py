"""W4-U round 3: update file upload / verify / status through the host agent.

Authz (superadmin only), size cap before any read, tar safety while streaming,
confinement to the agent's upload slots, and the audit chain
(started → completed / failed) on every action.
"""

from __future__ import annotations

import io
import json
import tarfile
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import host_agent_client
from sidecar.app import main as app_main
from sidecar.app import update_api as update_mod
from sidecar.app import update_upload
from sidecar.app.update_upload import TarRefused, TarStreamChecker
from sidecar.tests.test_logs_api import _mint_bearer
from sidecar.tests.test_update_api_w4u import _wire

UPLOAD_ID = "0123456789abcdef0123456789abcdef"


def _tar(entries: list[tuple[str, Any]], fmt: int = tarfile.PAX_FORMAT) -> bytes:
    """entries: (name, bytes) for files, (name, "dir") for dirs, (name, TarInfo-mutator) for specials."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt) as tf:
        for name, val in entries:
            info = tarfile.TarInfo(name)
            info.mtime = 1_765_000_000
            if val == "dir":
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tf.addfile(info)
            elif callable(val):
                val(info)
                tf.addfile(info)
            else:
                info.size = len(val)
                tf.addfile(info, io.BytesIO(val))
    return buf.getvalue()


def _good() -> list[tuple[str, Any]]:
    return [
        ("./", "dir"),
        ("./manifest.json", b'{"release_version":"r1.1.1"}'),
        ("./manifest.json.sig", b"sig"),
        ("./images/", "dir"),
        ("./images/amastan_sidecar_abc.tar.zst", b"x" * 3000),
        ("sbom/cyclonedx.json", b"{}"),
    ]


def _sym(info: tarfile.TarInfo) -> None:
    info.type, info.linkname = tarfile.SYMTYPE, "/etc/shadow"


def _hard(info: tarfile.TarInfo) -> None:
    info.type, info.linkname = tarfile.LNKTYPE, "manifest.json"


def _chr(info: tarfile.TarInfo) -> None:
    info.type, info.devmajor, info.devminor = tarfile.CHRTYPE, 1, 3


def _fifo(info: tarfile.TarInfo) -> None:
    info.type = tarfile.FIFOTYPE


BAD_TARS: dict[str, bytes] = {
    "absolute": _tar(_good() + [("/etc/cron.d/x", b"x")]),
    "dotdot": _tar(_good() + [("images/../../escape", b"x")]),
    "symlink": _tar(_good() + [("images/link", _sym)]),
    "hardlink": _tar(_good() + [("images/hard", _hard)]),
    "chardev": _tar(_good() + [("images/dev", _chr)]),
    "fifo": _tar(_good() + [("images/fifo", _fifo)]),
    "gnu": _tar(_good(), fmt=tarfile.GNU_FORMAT),
    "duplicate": _tar(_good() + [("manifest.json", b"again")]),
    "missing_sig": _tar([("manifest.json", b"{}")]),
    "odd_name": _tar(_good() + [("images/a b.bin", b"x")]),
    "trailing": _tar(_good()) + b"not zero padding",
}


class _FakeAgent:
    """Stands in for amastan-agent on the Unix socket (httpx MockTransport)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, str], bytes]] = []
        self.status_doc: dict[str, Any] | None = {
            "phase": "idle",
            "installed_version": "r1.1.0",
            "previous_version": None,
            "task": None,
        }
        self.replies: dict[str, tuple[int, dict[str, Any]]] = {}

    async def handler(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        self.calls.append((request.method, request.url.path, dict(request.headers), body))
        if request.headers.get("x-swg-host-agent-token") != "agent-token":
            return httpx.Response(401, json={"detail": "host agent token required"})
        path = request.url.path
        if path in self.replies:
            code, doc = self.replies[path]
            return httpx.Response(code, json=doc)
        if path == "/v1/update/upload":
            declared = int(request.headers["content-length"])
            if len(body) != declared:  # the real agent refuses a cut-off upload and keeps nothing
                return httpx.Response(400, json={"detail": "upload cut off"})
            return httpx.Response(
                201,
                json={"upload_id": UPLOAD_ID, "bytes": len(body), "members": 6, "uploaded_at": "2026-12-16T00:00:00Z"},
            )
        if path == "/v1/update/status":
            if self.status_doc is None:
                return httpx.Response(503, json={"detail": "unavailable"})
            return httpx.Response(200, json=self.status_doc)
        if path == "/v1/update/verify":
            return httpx.Response(200, json={"ok": True, "release_version": "r1.1.1", "edition": "lite"})
        if path in ("/v1/update/apply", "/v1/update/rollback"):
            return httpx.Response(202, json={"accepted": True})
        return httpx.Response(404, json={"detail": "not found"})

    def paths(self) -> list[str]:
        return [c[1] for c in self.calls]


@pytest.fixture
def agent(monkeypatch: pytest.MonkeyPatch) -> _FakeAgent:
    fake = _FakeAgent()
    monkeypatch.setattr(host_agent_client, "_uds_transport", lambda: httpx.MockTransport(fake.handler))
    monkeypatch.setattr(config_mod, "SWG_HOST_AGENT_TOKEN_FILE", "")
    monkeypatch.setattr(config_mod, "SWG_HOST_AGENT_TOKEN", "agent-token")
    return fake


def _states(trail, action: str) -> list[str | None]:
    return [(row.get("details") or {}).get("state") for row in trail.rows if row.get("action") == action]


def _post_upload(client: TestClient, token: str, body: Any, **headers: str) -> httpx.Response:
    h = {"Authorization": f"Bearer {token}", "Content-Type": "application/x-tar", "X-Amastan-Filename": "upd.tar"}
    h.update(headers)
    return client.post("/api/update/upload", headers=h, content=body)


# --- streaming checker (unit) -------------------------------------------------


@pytest.mark.parametrize("chunk", [1, 7, 512, 4096, 1 << 20])
def test_checker_accepts_pax_and_ustar_in_any_chunking(chunk: int) -> None:
    for fmt in (tarfile.PAX_FORMAT, tarfile.USTAR_FORMAT):
        data = _tar(_good(), fmt=fmt)
        c = TarStreamChecker()
        for i in range(0, len(data), chunk):
            c.feed(data[i : i + chunk])
        c.finish()
        assert c.file_bytes == len(b'{"release_version":"r1.1.1"}') + 3 + 3000 + 2


@pytest.mark.parametrize("name", sorted(BAD_TARS))
def test_checker_refuses_unsafe_tar(name: str) -> None:
    c = TarStreamChecker()
    with pytest.raises(TarRefused):
        c.feed(BAD_TARS[name])
        c.finish()


def test_checker_refuses_pax_xattr_and_caps() -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for n, v in _good()[1:3]:
            ti = tarfile.TarInfo(n)
            ti.size = len(v)
            tf.addfile(ti, io.BytesIO(v))
        ti = tarfile.TarInfo("images/x.bin")
        ti.size = 1
        ti.pax_headers = {"SCHILY.xattr.user.a": "b"}
        tf.addfile(ti, io.BytesIO(b"x"))
    with pytest.raises(TarRefused, match="extended header"):
        TarStreamChecker().feed(buf.getvalue())
    with pytest.raises(TarRefused, match="larger than"):
        TarStreamChecker(max_bytes=1000).feed(_tar(_good()))
    with pytest.raises(TarRefused, match="more than"):
        TarStreamChecker(max_members=3).feed(_tar(_good()))
    c = TarStreamChecker()
    data = _tar(_good())
    c.feed(data[: len(data) // 2])
    with pytest.raises(TarRefused, match="cut off"):
        c.finish()


def test_cap_matches_host_agent() -> None:
    assert update_upload.UPDATE_UPLOAD_MAX_BYTES == 8 * 1024**3
    assert update_upload.UPDATE_UPLOAD_MAX_MEMBERS == 1024


# --- API -----------------------------------------------------------------------


def test_upload_superadmin_only(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent) -> None:
    _wire(monkeypatch, tmp_path)
    client = TestClient(app_main.app)
    body = _tar(_good())
    assert client.post("/api/update/upload", content=body, headers={"Content-Type": "application/x-tar"}).status_code == 401
    for role in ("admin", "auditor", "policy_editor"):
        token = _mint_bearer(monkeypatch, tmp_path, roles=[role])
        assert _post_upload(client, token, body).status_code == 403, role
    assert "/v1/update/upload" not in agent.paths()


def test_upload_streams_to_agent_with_audit(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent) -> None:
    trail = _wire(monkeypatch, tmp_path)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    body = _tar(_good())
    r = _post_upload(client, token, body)
    assert r.status_code == 201, r.text
    assert r.json()["upload_id"] == UPLOAD_ID
    method, path, headers, sent = agent.calls[-1]
    assert (method, path) == ("POST", "/v1/update/upload")
    assert sent == body
    assert headers["content-length"] == str(len(body))
    assert headers["content-type"] == "application/x-tar"
    assert _states(trail, "update.upload") == ["started", "completed"]
    started = next(row for row in trail.rows if row.get("action") == "update.upload")
    assert started["details"]["bytes"] == len(body)
    assert started["details"]["filename"] == "upd.tar"


def test_upload_size_cap_before_any_read(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent) -> None:
    trail = _wire(monkeypatch, tmp_path)
    monkeypatch.setattr(update_mod, "UPDATE_UPLOAD_MAX_BYTES", 2048)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    r = _post_upload(client, token, _tar(_good()))
    assert r.status_code == 413
    # No Content-Length (chunked): refused.
    r = _post_upload(client, token, iter([b"a" * 10]))
    assert r.status_code == 411
    r = _post_upload(client, token, b"x" * 10, **{"Content-Type": "text/plain"})
    assert r.status_code == 415
    assert agent.calls == []
    assert _states(trail, "update.upload") == []


@pytest.mark.parametrize("name", sorted(BAD_TARS))
def test_upload_refuses_unsafe_tar_and_agent_keeps_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent, name: str
) -> None:
    trail = _wire(monkeypatch, tmp_path)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    body = BAD_TARS[name]
    r = _post_upload(client, token, body)
    assert r.status_code == 400, (name, r.text)
    assert "refused" in r.json()["detail"]
    # The host never received the full declared length, so it stored nothing.
    for _m, p, h, sent in agent.calls:
        if p == "/v1/update/upload":
            assert len(sent) < int(h["content-length"]), name
    assert _states(trail, "update.upload") == ["started", "failed"]


def test_upload_propagates_host_refusal(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent) -> None:
    trail = _wire(monkeypatch, tmp_path)
    agent.replies["/v1/update/upload"] = (507, {"detail": "not enough free disk space"})
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    r = _post_upload(client, token, _tar(_good()))
    assert r.status_code == 507
    assert "free disk" in r.json()["detail"]
    assert _states(trail, "update.upload") == ["started", "failed"]


def test_agent_token_fault_is_not_a_console_401(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent) -> None:
    _wire(monkeypatch, tmp_path)
    monkeypatch.setattr(config_mod, "SWG_HOST_AGENT_TOKEN", "stale-token")
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    r = client.post("/api/update/verify", headers={"Authorization": f"Bearer {token}"}, json={"upload_id": UPLOAD_ID})
    assert r.status_code == 503


def test_verify_goes_to_agent_with_audit(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent) -> None:
    trail = _wire(monkeypatch, tmp_path)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    hdr = {"Authorization": f"Bearer {token}"}
    assert client.post("/api/update/verify", headers=hdr, json={"upload_id": "../../etc"}).status_code == 422
    r = client.post("/api/update/verify", headers=hdr, json={"upload_id": UPLOAD_ID})
    assert r.status_code == 200, r.text
    assert r.json()["release_version"] == "r1.1.1"
    _m, path, _h, sent = agent.calls[-1]
    assert path == "/v1/update/verify"
    assert json.loads(sent) == {"upload_id": UPLOAD_ID}
    assert _states(trail, "update.verify") == ["started", "completed"]

    agent.replies["/v1/update/verify"] = (409, {"detail": "update: signature verification failed"})
    r = client.post("/api/update/verify", headers=hdr, json={"upload_id": UPLOAD_ID})
    assert r.status_code == 409
    assert "signature" in r.json()["detail"]
    assert _states(trail, "update.verify")[-1] == "failed"

    admin = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    r = client.post("/api/update/verify", headers={"Authorization": f"Bearer {admin}"}, json={"upload_id": UPLOAD_ID})
    assert r.status_code == 403


def test_apply_by_upload_id_through_agent(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent) -> None:
    trail = _wire(monkeypatch, tmp_path)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    hdr = {"Authorization": f"Bearer {token}"}
    r = client.post("/api/update/start", headers=hdr, json={"upload_id": UPLOAD_ID, "action": "apply"})
    assert r.status_code == 200, r.text
    _m, path, _h, sent = agent.calls[-1]
    assert path == "/v1/update/apply" and json.loads(sent) == {"upload_id": UPLOAD_ID}
    assert _states(trail, "update.start") == ["started", "completed"]
    # Both or neither target: refused by the body model.
    both = {"upload_id": UPLOAD_ID, "path": f"/var/lib/amastan/update/upload/{UPLOAD_ID}"}
    assert client.post("/api/update/start", headers=hdr, json=both).status_code == 422
    assert client.post("/api/update/start", headers=hdr, json={"action": "apply"}).status_code == 422


def test_default_runner_only_starts_uploaded_slots(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent) -> None:
    trail = _wire(monkeypatch, tmp_path)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    r = client.post(
        "/api/update/start",
        headers={"Authorization": f"Bearer {token}"},
        json={"path": "/var/lib/amastan/update/incoming/bundle", "action": "apply"},
    )
    assert r.status_code == 400
    assert "/v1/update/apply" not in agent.paths()
    assert _states(trail, "update.start") == ["started", "failed"]


def test_rollback_through_agent(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent) -> None:
    trail = _wire(monkeypatch, tmp_path)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    hdr = {"Authorization": f"Bearer {token}"}
    assert client.post("/api/update/rollback", headers=hdr, json={"confirm": False}).status_code == 400
    assert "/v1/update/rollback" not in agent.paths()
    r = client.post("/api/update/rollback", headers=hdr, json={"confirm": True})
    assert r.status_code == 200, r.text
    assert json.loads(agent.calls[-1][3]) == {"confirm": True}
    agent.replies["/v1/update/rollback"] = (409, {"detail": "no previous version is kept on this appliance"})
    r = client.post("/api/update/rollback", headers=hdr, json={"confirm": True})
    assert r.status_code == 409 and "previous version" in r.json()["detail"]
    assert _states(trail, "update.rollback") == ["started", "completed", "started", "failed"]


def test_status_reads_host_agent(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent) -> None:
    _wire(monkeypatch, tmp_path)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    hdr = {"Authorization": f"Bearer {token}"}
    agent.status_doc = {
        "phase": "loading_images",
        "installed_version": "r1.1.0",
        "previous_version": "r1.0.9",
        "task": {
            "id": "t1",
            "kind": "update",
            "state": "failed",
            "error": {"detail": "docker load failed: password=hunter2-secret", "next": None, "log_path": "x"},
        },
        "upload": {"upload_id": UPLOAD_ID, "bytes": 10},
        "busy": False,
    }
    body = client.get("/api/update/status", headers=hdr).json()
    assert body["host_available"] is True
    assert body["phase"] == "loading_images"
    assert body["installed_release_version"] == "r1.1.0"
    assert body["previous_version"] == "r1.0.9"
    assert body["task"]["id"] == "t1"
    assert "hunter2-secret" not in json.dumps(body["task"])
    assert body["upload"]["upload_id"] == UPLOAD_ID
    assert body["upload_max_bytes"] == 8 * 1024**3
    agent.status_doc = None
    body = client.get("/api/update/status", headers=hdr).json()
    assert body["host_available"] is False
    assert body["task"] is None and body["upload"] is None


def test_status_reports_the_kept_rollback_slot(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent) -> None:
    """W4-U r3 follow-up 3: rollback offer = the host's kept slot; its version may be unknown."""
    _wire(monkeypatch, tmp_path)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    hdr = {"Authorization": f"Bearer {token}"}
    agent.status_doc = {"phase": "done", "installed_version": "r1.1.0", "previous_kept": True, "previous_version": "r1.0.9"}
    body = client.get("/api/update/status", headers=hdr).json()
    assert body["previous_kept"] is True and body["previous_version"] == "r1.0.9"
    # Kept slot whose release.env records no version: kept, version unknown (never invented).
    agent.status_doc = {"phase": "done", "installed_version": "r1.1.0", "previous_kept": True}
    body = client.get("/api/update/status", headers=hdr).json()
    assert body["previous_kept"] is True and body["previous_version"] is None
    agent.status_doc = {"phase": "idle", "installed_version": "r1.1.0", "previous_kept": False, "previous_version": ""}
    body = client.get("/api/update/status", headers=hdr).json()
    assert body["previous_kept"] is False and body["previous_version"] is None
    # Host down: the slot cannot be checked (the page offers no rollback without the host).
    agent.status_doc = None
    body = client.get("/api/update/status", headers=hdr).json()
    assert body["host_available"] is False and body["previous_kept"] is None


def test_status_passes_whether_a_rollback_would_change_anything(
    monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent
) -> None:
    """W4-U rollback slots: the host says rollback_available (false when the kept slot is the running version)."""
    _wire(monkeypatch, tmp_path)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    hdr = {"Authorization": f"Bearer {token}"}
    agent.status_doc = {
        "phase": "done",
        "installed_version": "r1.0.9",
        "previous_kept": True,
        "previous_version": "r1.0.9",
        "rollback_available": False,
    }
    body = client.get("/api/update/status", headers=hdr).json()
    assert body["previous_kept"] is True and body["rollback_available"] is False
    agent.status_doc = {**agent.status_doc, "previous_version": "r1.0.8", "rollback_available": True}
    assert client.get("/api/update/status", headers=hdr).json()["rollback_available"] is True
    # An older host that does not say: None (the page compares the versions itself).
    agent.status_doc = {"phase": "done", "installed_version": "r1.1.0", "previous_kept": True, "previous_version": "r1.0.9"}
    assert client.get("/api/update/status", headers=hdr).json()["rollback_available"] is None
    agent.status_doc = None
    assert client.get("/api/update/status", headers=hdr).json()["rollback_available"] is None


def test_status_keeps_the_last_good_update_visible(
    monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent
) -> None:
    """W4-U rollback slots: last applied version and hash pass through while a newer update runs."""
    _wire(monkeypatch, tmp_path)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    hdr = {"Authorization": f"Bearer {token}"}
    sha = "a" * 64
    agent.status_doc = {
        "phase": "loading_images",
        "installed_version": "r1.1.0",
        "release_version": "r1.2.0",
        "last_applied_version": "r1.1.0",
        "last_applied_sha256": sha,
    }
    body = client.get("/api/update/status", headers=hdr).json()
    assert body["last_applied_version"] == "r1.1.0" and body["last_applied_sha256"] == sha
    agent.status_doc = {"phase": "idle", "installed_version": "r1.0.0"}
    body = client.get("/api/update/status", headers=hdr).json()
    assert body["last_applied_version"] is None and body["last_applied_sha256"] is None
