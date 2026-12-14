"""F-003: cert-rotator API requires CERT_ROTATOR_API_TOKEN on every change and on state reads.

Fail closed: no strong token configured => every POST is refused (503). GET status and the
staged CA need the token too (event history, Admin UI cert state). /healthz, /metrics and the
public CA certificate stay open (Docker healthcheck, Prometheus scrape, agent CA download).
"""

from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402
from certmgmt.http_api import build_handler  # noqa: E402

# Contract values (callers: sidecar/app/certificates.py, reload-cert-clock-prom.sh).
API_TOKEN_ENV = "CERT_ROTATOR_API_TOKEN"
TOKEN_HEADER = "X-Amastan-Cert-Token"
GOOD = "t" * 40


@pytest.fixture
def server(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CERT_EVENTS_FILE", str(tmp_path / ".rotate" / "events.json"))
    calls: list[object] = []
    ca_pem, ca_key_pem = generate_ca_pem("Auth Test CA", key_size=2048)
    cfg = {
        "ca_cert": tmp_path / "ca.crt",
        "target_cert": tmp_path / "server.crt",
        "ca_key": tmp_path / "ca.key",
    }
    cfg["ca_cert"].write_text(ca_pem)
    cfg["ca_key"].write_text(ca_key_pem)
    leaf_pem, _leaf_key = issue_leaf_pem("swg.local", cfg["ca_cert"], cfg["ca_key"], validity_days=30)
    cfg["target_cert"].write_text(leaf_pem)
    handler = build_handler(
        cfg=cfg,
        request_leaf_rotate=lambda opts: calls.append(("leaf", opts)) or True,
        heartbeat_ok=lambda: True,
        request_admin_ui_import=lambda c, k: calls.append(("import", c, k)) or {"ok": True},
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    host, port = httpd.server_address
    yield f"http://{host}:{port}", calls
    httpd.shutdown()
    httpd.server_close()


def _post(base: str, path: str, headers: dict[str, str] | None = None, body: dict | None = None):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(body or {}).encode(),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def _get(base: str, path: str, headers: dict[str, str] | None = None) -> int:
    req = urllib.request.Request(base + path, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


MUTATING = [
    "/v1/certs/leaf/rotate",
    "/v1/certs/ca/rotate/start",
    "/v1/certs/ca/rotate/abort",
    "/v1/certs/ca/rotate/confirm",
    "/v1/certs/admin-ui/import",
]

GATED_GETS = ["/v1/certs/status", "/v1/certs/ca/staged.pem"]
OPEN_GETS = ["/healthz", "/metrics", "/v1/certs/ca.pem"]


@pytest.mark.parametrize("path", MUTATING)
def test_no_configured_token_refuses_every_post(server, monkeypatch, path):
    base, calls = server
    monkeypatch.delenv(API_TOKEN_ENV, raising=False)
    assert _post(base, path, {TOKEN_HEADER: GOOD}) == 503
    assert calls == []


@pytest.mark.parametrize("weak", ["short", "__SET_A_RANDOM_SECRET_32_CHARS_MIN__"])
def test_weak_configured_token_is_treated_as_unset(server, monkeypatch, weak):
    base, calls = server
    monkeypatch.setenv(API_TOKEN_ENV, weak)
    assert _post(base, "/v1/certs/leaf/rotate", {TOKEN_HEADER: weak}) == 503
    assert calls == []


@pytest.mark.parametrize("path", MUTATING)
@pytest.mark.parametrize("headers", [{}, {TOKEN_HEADER: "x" * 40}, {"Authorization": "Bearer nope"}])
def test_missing_or_wrong_token_is_401(server, monkeypatch, path, headers):
    base, calls = server
    monkeypatch.setenv(API_TOKEN_ENV, GOOD)
    assert _post(base, path, headers) == 401
    assert calls == []


@pytest.mark.parametrize("headers", [{TOKEN_HEADER: GOOD}, {"Authorization": f"Bearer {GOOD}"}])
def test_correct_token_reaches_handler(server, monkeypatch, headers):
    base, calls = server
    monkeypatch.setenv(API_TOKEN_ENV, GOOD)
    assert _post(base, "/v1/certs/leaf/rotate", headers) == 200
    assert calls == [("leaf", None)]


@pytest.mark.parametrize("path", GATED_GETS)
@pytest.mark.parametrize("headers", [{}, {TOKEN_HEADER: "x" * 40}])
def test_state_reads_need_the_token(server, monkeypatch, path, headers):
    base, _ = server
    monkeypatch.setenv(API_TOKEN_ENV, GOOD)
    assert _get(base, path, headers) == 401


@pytest.mark.parametrize("path", GATED_GETS)
def test_state_reads_refused_without_configured_token(server, monkeypatch, path):
    base, _ = server
    monkeypatch.delenv(API_TOKEN_ENV, raising=False)
    assert _get(base, path, {TOKEN_HEADER: GOOD}) == 503


def test_status_with_token_is_served(server, monkeypatch):
    base, _ = server
    monkeypatch.setenv(API_TOKEN_ENV, GOOD)
    assert _get(base, "/v1/certs/status", {TOKEN_HEADER: GOOD}) == 200
    # No CA staged in the fixture: the token passes, the handler answers 404.
    assert _get(base, "/v1/certs/ca/staged.pem", {"Authorization": f"Bearer {GOOD}"}) == 404


@pytest.mark.parametrize("path", OPEN_GETS)
@pytest.mark.parametrize("configured", [True, False])
def test_health_metrics_and_public_ca_stay_open(server, monkeypatch, path, configured):
    base, _ = server
    if configured:
        monkeypatch.setenv(API_TOKEN_ENV, GOOD)
    else:
        monkeypatch.delenv(API_TOKEN_ENV, raising=False)
    assert _get(base, path) == 200
