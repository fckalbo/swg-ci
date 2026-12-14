"""F-003: the sidecar sends CERT_ROTATOR_API_TOKEN to cert-rotator (real http_api handler, loopback)."""

from __future__ import annotations

import asyncio
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from sidecar.app import certificates as certs_mod

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402
from certmgmt.http_api import build_handler  # noqa: E402

API_TOKEN_ENV = "CERT_ROTATOR_API_TOKEN"
TOKEN_HEADER = "X-Amastan-Cert-Token"
TOKEN = "s" * 44


@pytest.fixture
def rotator(tmp_path: Path, monkeypatch):
    """Real cert-rotator handler; records the token header each request carried."""
    monkeypatch.setenv("CERT_EVENTS_FILE", str(tmp_path / ".rotate" / "events.json"))
    ca_pem, ca_key_pem = generate_ca_pem("Rotator Token CA", key_size=2048)
    cfg = {
        "ca_cert": tmp_path / "ca.crt",
        "target_cert": tmp_path / "server.crt",
        "ca_key": tmp_path / "ca.key",
    }
    cfg["ca_cert"].write_text(ca_pem)
    cfg["ca_key"].write_text(ca_key_pem)
    leaf_pem, _leaf_key = issue_leaf_pem("swg.local", cfg["ca_cert"], cfg["ca_key"], validity_days=30)
    cfg["target_cert"].write_text(leaf_pem)
    seen: list[tuple[str, str, str | None]] = []
    rotations: list[object] = []
    base_handler = build_handler(
        cfg=cfg,
        request_leaf_rotate=lambda opts: rotations.append(opts) or True,
        heartbeat_ok=lambda: True,
    )

    class Recording(base_handler):  # type: ignore[misc,valid-type]
        def do_GET(self) -> None:
            seen.append(("GET", self.path, self.headers.get(TOKEN_HEADER)))
            super().do_GET()

        def do_POST(self) -> None:
            seen.append(("POST", self.path, self.headers.get(TOKEN_HEADER)))
            super().do_POST()

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Recording)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    host, port = httpd.server_address
    monkeypatch.setenv("SWG_CERT_ROTATOR_URL", f"http://{host}:{port}")
    # The rotator process and the sidecar share one env here; the server reads it per request.
    monkeypatch.setenv(API_TOKEN_ENV, TOKEN)
    yield seen, rotations
    httpd.shutdown()
    httpd.server_close()


def test_post_sends_token_and_rotator_accepts(rotator):
    seen, rotations = rotator
    code, body = asyncio.run(certs_mod._rotator_post("/v1/certs/leaf/rotate", {}))
    assert code == 200, body
    assert seen == [("POST", "/v1/certs/leaf/rotate", TOKEN)]
    assert rotations == [None]


@pytest.mark.parametrize("path", ["/v1/certs/status", "/v1/certs/ca/staged.pem"])
def test_gated_get_sends_token(rotator, path):
    seen, _ = rotator
    code, _body = asyncio.run(certs_mod._rotator_get(path))
    assert code != 401
    assert seen == [("GET", path, TOKEN)]


def test_public_ca_get_does_not_send_token(rotator):
    seen, _ = rotator
    code, body = asyncio.run(certs_mod._rotator_get("/v1/certs/ca.pem"))
    assert code == 200
    assert "BEGIN CERTIFICATE" in body
    assert seen == [("GET", "/v1/certs/ca.pem", None)]


def test_no_header_when_env_empty_and_rotator_refuses(rotator, monkeypatch):
    seen, rotations = rotator

    # Sidecar side has no token; rotator still has one configured.
    real_getenv = certs_mod.os.getenv

    def _getenv(key, default=None):
        if key == API_TOKEN_ENV:
            return ""
        return real_getenv(key, default)

    monkeypatch.setattr(certs_mod.os, "getenv", _getenv)
    code, _ = asyncio.run(certs_mod._rotator_post("/v1/certs/leaf/rotate", {}))
    assert code == 401
    code, _ = asyncio.run(certs_mod._rotator_get("/v1/certs/status"))
    assert code == 401
    assert [s[2] for s in seen] == [None, None]
    assert rotations == []
