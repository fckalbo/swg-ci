"""W2-PF11 round 2 (review P2): ``trust.next_ca`` is published only while the certificate manager
says a CA is staged. After an abort it is gone on the very next desired-state build, in every
sidecar worker; after a confirm only the live CA is published.

Through the real helper (``certificates.staged_ca_for_agents``) and the real certificate manager
API (``certmgmt.http_api`` on 127.0.0.1, its real CA lifecycle on a temporary tree), not mocks.
Each sidecar worker is its own process with its own memory: a fresh import of the module stands
for a second worker.
"""

from __future__ import annotations

import os
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))
sys.path.insert(0, str(Path(__file__).parent))

from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt.http_api import build_handler  # noqa: E402
from test_certmgmt_ca_activation_followers import Box  # noqa: E402

TOKEN = "t" * 40


@pytest.fixture()
def rotator(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CERT_ROTATOR_API_TOKEN", TOKEN)
    monkeypatch.setenv("CERT_EVENTS_FILE", str(tmp_path / "events.json"))
    box = Box(tmp_path)
    ca_lifecycle.abort_ca_rotation(ca_cert=box.crt, ca_key=box.key)  # the API stages its own
    handler = build_handler(
        cfg={"ca_cert": box.crt, "target_cert": box.certs / "server.crt", "ca_key": box.key},
        request_leaf_rotate=lambda opts: True,
        heartbeat_ok=lambda: True,
        request_admin_ui_import=lambda c, k: {"ok": True},
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    monkeypatch.setenv("SWG_CERT_ROTATOR_URL", "http://%s:%d" % httpd.server_address)
    monkeypatch.setenv("SWG_CERTS_DIR", str(box.public))  # the sidecar's /certs
    try:
        yield box
    finally:
        httpd.shutdown()
        httpd.server_close()


def _post(path: str, body: dict) -> int:
    import json
    import urllib.error
    import urllib.request

    req = urllib.request.Request(
        os.environ["SWG_CERT_ROTATOR_URL"] + path, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "X-Amastan-Cert-Token": TOKEN}, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


class _License:
    def has_feature(self, _feature) -> bool:
        return True


def _deps(monkeypatch) -> None:
    from sidecar.app.pilot import desired_state as ds

    monkeypatch.setattr(ds, "resolve_license_context", AsyncMock(return_value=_License()))
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 3}))
    monkeypatch.setattr(
        "sidecar.app.browser_catalog.deploy.desired_software", AsyncMock(return_value={"browsers": [], "available": []})
    )
    monkeypatch.setattr("sidecar.app.rbi_pending.peek_rbi_launch", AsyncMock(return_value=None))
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)
    monkeypatch.setattr(
        "sidecar.app.licensing.identity.get_box_identity", AsyncMock(side_effect=RuntimeError("no box key in this test"))
    )


async def _build() -> dict:
    from sidecar.app.pilot import desired_state as ds

    return (await ds.build_desired_state("global", "dev-1"))["trust"]


async def _other_worker_staged() -> str | None:
    """A second sidecar worker: its own process, nothing shared with this one but the rotator."""
    import subprocess

    code = (
        "import asyncio, sys; sys.path.insert(0, %r)\n"
        "from sidecar.app import certificates as c\n"
        "pem = asyncio.run(c.staged_ca_for_agents())\n"
        "sys.stdout.write(pem or '')\n"
    ) % str(ROOT)
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120, env=dict(os.environ))
    assert r.returncode == 0, r.stderr[-800:]
    return r.stdout or None


@pytest.mark.asyncio
async def test_next_ca_follows_the_certificate_manager_at_once(rotator: Box, monkeypatch) -> None:
    _deps(monkeypatch)
    live = (rotator.public / "ca.crt").read_text()
    trust = await _build()
    assert "next_ca" not in trust and trust["ca_cert_pem"] == live

    # Staged: published.
    assert _post("/v1/certs/ca/rotate/start", {"common_name": "Next CA", "key_size": 2048}) == 200
    trust = await _build()
    staged = trust["next_ca"]["ca_cert_pem"]
    assert "BEGIN CERTIFICATE" in staged
    assert await _other_worker_staged() == staged

    # Aborted: gone on the very next build, in this worker and in another one.
    assert _post("/v1/certs/ca/rotate/abort", {}) == 200
    assert "next_ca" not in await _build(), "next_ca still published after the abort"
    assert await _other_worker_staged() is None

    # Staged again, then confirmed: only the live CA (the new one), no next_ca.
    assert _post("/v1/certs/ca/rotate/start", {"common_name": "Next CA 2", "key_size": 2048}) == 200
    staged2 = (await _build())["next_ca"]["ca_cert_pem"]
    assert _post("/v1/certs/ca/rotate/confirm", {}) == 200
    trust = await _build()
    assert "next_ca" not in trust, "next_ca still published after the confirm"
    assert trust["ca_cert_pem"] == staged2, "the live CA published is not the confirmed one"
    assert await _other_worker_staged() is None


def test_no_per_worker_cache_of_the_staged_ca() -> None:
    src = (ROOT / "sidecar/app/certificates.py").read_text(encoding="utf-8")
    body = src[src.index("async def staged_ca_for_agents") :]
    body = body[: body.index("\nasync def ", 1) if "\nasync def " in body[1:] else len(body)]
    assert "_STAGED_CACHE" not in src and "TTL" not in body, "a time-based cache can publish an abandoned CA"
