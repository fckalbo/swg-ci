"""W2-PF2: the "Envoy certificate folder is incomplete" warning judges what it can really see.

Wave 2 proof, fresh Lite box: the inbox said "certs/envoy is missing" while certs/envoy held its
three files. On an appliance the sidecar's /certs is the public copy (ca.crt and server.crt, no
key, no envoy folder: compose/community/appliance-services.yml), so a check that looks for
/certs/envoy there can only ever say "missing".

The sidecar must not be given the keys to make a warning go away, and it never calls Docker. So
the certificate manager, which owns that folder, reports on it by file name, and the sidecar
judges that report. No report: unknown, no warning.

Both directions are proved against the real certificate manager handler on loopback.
"""

from __future__ import annotations

import os
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from sidecar.app.notifications import inbox

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt import ca_lifecycle, envoy_public  # noqa: E402
from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402
from certmgmt.http_api import build_handler  # noqa: E402

API_TOKEN_ENV = "CERT_ROTATOR_API_TOKEN"
TOKEN = "p" * 44
KEY = "cert:envoy_incomplete"
THREE = ("ca.crt", "server.crt", "server.key")


class _Inbox:
    """Records what the check did to the inbox row instead of writing to Mongo."""

    def __init__(self) -> None:
        self.fired: list[dict] = []
        self.resolved: list[str] = []

    async def upsert_firing(self, key: str, **kw) -> None:
        self.fired.append({"key": key, **kw})

    async def resolve(self, key: str) -> None:
        self.resolved.append(key)


@pytest.fixture
def rows(monkeypatch) -> _Inbox:
    rec = _Inbox()
    monkeypatch.setattr(inbox, "upsert_firing", rec.upsert_firing)
    monkeypatch.setattr(inbox, "resolve", rec.resolve)
    return rec


@pytest.fixture
def box(tmp_path: Path, monkeypatch):
    """A fresh appliance: the host's certs/ tree as stack-prepare leaves it, the certificate
    manager serving it (real handler), and a sidecar whose /certs is certs/public only."""
    certs = tmp_path / "certs"
    certs.mkdir()
    ca_pem, ca_key_pem = generate_ca_pem("PF2 Test CA", key_size=2048)
    (certs / "ca.crt").write_text(ca_pem)
    (certs / "ca.key").write_text(ca_key_pem)
    leaf_pem, leaf_key = issue_leaf_pem("swg.local", certs / "ca.crt", certs / "ca.key", validity_days=30)
    (certs / "server.crt").write_text(leaf_pem)
    (certs / "server.key").write_text(leaf_key)
    # prep_envoy_certs: exactly three files under certs/envoy.
    ca_lifecycle.sync_envoy_certs_copy(certs_dir=certs, strict=True)
    # prep_public_certs: what `./certs/public:/certs:ro` gives the sidecar.
    public = certs / "public"
    public.mkdir()
    for name in ("ca.crt", "server.crt"):
        (public / name).write_bytes((certs / name).read_bytes())

    monkeypatch.setenv("CERT_EVENTS_FILE", str(certs / ".rotate" / "events.json"))
    cfg = {"ca_cert": certs / "ca.crt", "target_cert": certs / "server.crt", "ca_key": certs / "ca.key"}
    handler = build_handler(cfg=cfg, request_leaf_rotate=lambda opts: True, heartbeat_ok=lambda: True)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    host, port = httpd.server_address
    monkeypatch.setenv("SWG_CERT_ROTATOR_URL", f"http://{host}:{port}")
    monkeypatch.setenv(API_TOKEN_ENV, TOKEN)
    monkeypatch.setenv("SWG_CERTS_DIR", str(public))
    yield certs
    httpd.shutdown()
    httpd.server_close()


# --- the false warning (the proof box) ---------------------------------------------------------


@pytest.mark.asyncio
async def test_healthy_fresh_box_raises_no_warning(box: Path, rows: _Inbox) -> None:
    """certs/envoy holds its three files; the sidecar sees only the public copy."""
    assert sorted(p.name for p in (box / "envoy").iterdir()) == sorted(THREE)
    assert not (Path(os.environ["SWG_CERTS_DIR"]) / "envoy").exists()

    await inbox.sync_envoy_certs_incomplete()

    assert rows.fired == []
    assert rows.resolved == [KEY]


# --- the warning still fires for a really incomplete folder --------------------------------------


@pytest.mark.parametrize("gone", THREE)
@pytest.mark.asyncio
async def test_a_missing_file_still_warns_and_is_named(box: Path, rows: _Inbox, gone: str) -> None:
    (box / "envoy" / gone).unlink()

    await inbox.sync_envoy_certs_incomplete()

    assert rows.resolved == []
    assert len(rows.fired) == 1
    row = rows.fired[0]
    assert row["key"] == KEY
    assert row["name"] == "cert.envoy_incomplete"
    assert row["severity"] == "warning"
    assert row["summary"] == f"missing {gone}"


@pytest.mark.asyncio
async def test_an_empty_file_still_warns(box: Path, rows: _Inbox) -> None:
    (box / "envoy" / "server.crt").write_bytes(b"")

    await inbox.sync_envoy_certs_incomplete()

    assert [r["summary"] for r in rows.fired] == ["missing server.crt"]
    assert rows.resolved == []


@pytest.mark.asyncio
async def test_a_missing_folder_still_warns(box: Path, rows: _Inbox) -> None:
    for name in THREE:
        (box / "envoy" / name).unlink()
    (box / "envoy").rmdir()

    await inbox.sync_envoy_certs_incomplete()

    assert [r["summary"] for r in rows.fired] == ["certs/envoy is missing"]
    assert rows.resolved == []


@pytest.mark.asyncio
async def test_warning_clears_when_the_folder_is_complete_again(box: Path, rows: _Inbox) -> None:
    (box / "envoy" / "server.key").unlink()
    await inbox.sync_envoy_certs_incomplete()
    assert len(rows.fired) == 1

    ca_lifecycle.sync_envoy_certs_copy(certs_dir=box, strict=True)
    await inbox.sync_envoy_certs_incomplete()

    assert len(rows.fired) == 1
    assert rows.resolved == [KEY]


# --- a check that cannot see says unknown: no warning, and an open one is not closed ------------


@pytest.mark.asyncio
async def test_no_answer_from_the_certificate_manager_is_unknown(box: Path, rows: _Inbox, monkeypatch) -> None:
    # A loopback port nothing listens on; the folder really is incomplete, but nobody can say so.
    (box / "envoy" / "server.key").unlink()
    monkeypatch.setenv("SWG_CERT_ROTATOR_URL", "http://127.0.0.1:9")

    state = await inbox.sync_envoy_certs_incomplete()

    assert state == "unknown"
    assert rows.fired == []
    assert rows.resolved == []


@pytest.mark.asyncio
async def test_a_refused_token_is_unknown(box: Path, rows: _Inbox, monkeypatch) -> None:
    monkeypatch.delenv(API_TOKEN_ENV)  # the manager answers 503, the status read is refused

    state = await inbox.sync_envoy_certs_incomplete()

    assert state == "unknown"
    assert rows.fired == []
    assert rows.resolved == []


@pytest.mark.asyncio
async def test_a_manager_that_does_not_report_the_folder_is_unknown(rows: _Inbox, monkeypatch) -> None:
    """An older certificate manager (its code is a bind mount, the sidecar's is an image)."""
    from sidecar.app import certificates

    async def old_status(path: str):
        assert path == "/v1/certs/status"
        return 200, {"ca": {"present": True}, "leaf": {"present": True}, "warnings": []}

    monkeypatch.setattr(certificates, "_rotator_get", old_status)

    state = await inbox.sync_envoy_certs_incomplete()

    assert state == "unknown"
    assert rows.fired == []
    assert rows.resolved == []


@pytest.mark.parametrize(
    "report",
    [
        {"state": "unknown", "reason": "PermissionError"},
        {"state": "incomplete", "folder": True, "missing": []},
        {"state": "incomplete", "folder": True, "missing": ["../../etc/passwd"]},
        {"state": "fine"},
        "complete",
        None,
    ],
)
@pytest.mark.asyncio
async def test_a_report_that_does_not_say_is_unknown(rows: _Inbox, monkeypatch, report) -> None:
    from sidecar.app import certificates

    async def status(path: str):
        return 200, {"envoy_files": report}

    monkeypatch.setattr(certificates, "_rotator_get", status)

    state = await inbox.sync_envoy_certs_incomplete()

    assert state == "unknown"
    assert rows.fired == []
    assert rows.resolved == []


@pytest.mark.asyncio
async def test_the_sidecars_own_certs_folder_is_not_what_is_judged(box: Path, rows: _Inbox, tmp_path: Path, monkeypatch) -> None:
    """Whatever the sidecar's /certs looks like (absent, public copy, whole tree): same verdict."""
    for certs_dir in (tmp_path / "nowhere", box / "public", box):
        rows.fired.clear()
        rows.resolved.clear()
        monkeypatch.setenv("SWG_CERTS_DIR", str(certs_dir))
        assert await inbox.sync_envoy_certs_incomplete() == "complete"
        assert rows.fired == []
        assert rows.resolved == [KEY]


# --- the certificate manager's report --------------------------------------------------------------


def test_report_complete(box: Path) -> None:
    assert envoy_public.envoy_directory_report(box) == {"state": "complete", "folder": True, "missing": []}


def test_report_names_missing_and_empty_files(box: Path) -> None:
    (box / "envoy" / "server.key").unlink()
    (box / "envoy" / "ca.crt").write_bytes(b"")
    assert envoy_public.envoy_directory_report(box) == {
        "state": "incomplete",
        "folder": True,
        "missing": ["ca.crt", "server.key"],
    }


def test_report_missing_folder(tmp_path: Path) -> None:
    assert envoy_public.envoy_directory_report(tmp_path) == {
        "state": "incomplete",
        "folder": False,
        "missing": ["ca.crt", "server.crt", "server.key"],
    }


def test_report_does_not_count_a_symlink_or_a_directory_as_a_file(box: Path) -> None:
    envoy = box / "envoy"
    (envoy / "server.key").unlink()
    (envoy / "server.key").symlink_to(box / "server.key")
    (envoy / "ca.crt").unlink()
    (envoy / "ca.crt").mkdir()
    assert envoy_public.envoy_directory_report(box)["missing"] == ["ca.crt", "server.key"]


def test_report_a_symlinked_folder_is_not_the_folder(box: Path, tmp_path: Path) -> None:
    real = tmp_path / "elsewhere"
    (box / "envoy").rename(real)
    (box / "envoy").symlink_to(real, target_is_directory=True)
    rep = envoy_public.envoy_directory_report(box)
    assert rep["state"] == "incomplete"
    assert rep["folder"] is False


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every folder")
def test_report_unreadable_folder_is_unknown(box: Path) -> None:
    envoy = box / "envoy"
    envoy.chmod(0o000)
    try:
        rep = envoy_public.envoy_directory_report(box)
    finally:
        envoy.chmod(0o755)
    assert rep["state"] == "unknown"
    assert rep["missing"] == []
    assert rep["reason"]


def test_report_reads_no_file_and_changes_nothing(box: Path, monkeypatch) -> None:
    """Names and sizes only: the report never opens a key, and never creates or prunes."""
    stray = box / "envoy" / "ca.key"
    stray.write_text("not for the report to judge")
    before = sorted(p.name for p in (box / "envoy").iterdir())

    def no_open(*a, **k):  # pragma: no cover - only runs if the report opens a file
        raise AssertionError(f"the report opened a file: {a!r}")

    with monkeypatch.context() as m:
        m.setattr("builtins.open", no_open)
        m.setattr(os, "open", no_open)
        rep = envoy_public.envoy_directory_report(box)

    assert rep["state"] == "complete"
    assert sorted(p.name for p in (box / "envoy").iterdir()) == before


def test_status_answer_carries_the_report_and_no_key_material(box: Path) -> None:
    import json
    import urllib.request

    req = urllib.request.Request(
        os.environ["SWG_CERT_ROTATOR_URL"] + "/v1/certs/status", headers={"X-Amastan-Cert-Token": TOKEN}
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        raw = r.read().decode()
    body = json.loads(raw)
    assert body["envoy_files"] == {"state": "complete", "folder": True, "missing": []}
    assert "PRIVATE KEY" not in raw
