"""W4-HONEST-UI A15: SIEM webhook test must really send through the forwarder path."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


class _OneShotHandler(BaseHTTPRequestHandler):
    received: list[bytes] = []

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        type(self).received.append(body)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


@pytest.fixture
def loopback_receiver():
    _OneShotHandler.received = []
    server = HTTPServer(("127.0.0.1", 0), _OneShotHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}/hook"
    finally:
        server.shutdown()
        thread.join(timeout=2)


def test_log_export_webhook_test_sends_one_request(
    monkeypatch: pytest.MonkeyPatch, tmp_path, loopback_receiver: str
) -> None:
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_BACKOFF_BASE_SEC", 0.01)
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    cfg = {
        "enabled": True,
        "destination_type": "webhook",
        "webhook_url": loopback_receiver,
        "format": "json",
        "circuit_state": "closed",
    }
    redis.kv["swg:integrations:log_export"] = json.dumps(cfg)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/integrations/log-export/test",
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200
    body = r.json()
    assert body.get("status") in {"ok", "sent", "error"}
    assert "status_code" in body or body.get("status") == "error"
    assert len(_OneShotHandler.received) == 1
    assert body.get("status") != "ok" or body.get("status_code") == 200


def test_log_export_webhook_test_closed_port_is_honest_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_BACKOFF_BASE_SEC", 0.01)
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    cfg = {
        "enabled": True,
        "destination_type": "webhook",
        "webhook_url": "http://127.0.0.1:9/hook",
        "format": "json",
        "circuit_state": "closed",
    }
    redis.kv["swg:integrations:log_export"] = json.dumps(cfg)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/integrations/log-export/test",
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200
    body = r.json()
    assert body.get("status") in {"error", "not_sent", "failed"}
    assert body.get("status") != "ok"
    msg = str(body.get("message") or body.get("detail") or "").lower()
    assert "not sent" in msg or "fail" in msg or "error" in msg or "refused" in msg or "connect" in msg


def test_log_export_webhook_test_uses_post_siem_event(
    monkeypatch: pytest.MonkeyPatch, tmp_path, loopback_receiver: str
) -> None:
    """A15 review: test endpoint must call siem_forwarder._post_siem_event (no private client)."""
    from sidecar.app.workers import siem_forwarder as siem
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_BACKOFF_BASE_SEC", 0.01)
    called: dict[str, int] = {"n": 0}
    real = siem._post_siem_event

    async def _spy(client, body):  # noqa: ANN001
        called["n"] += 1
        return await real(client, body)

    monkeypatch.setattr(siem, "_post_siem_event", _spy)
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    cfg = {
        "enabled": True,
        "destination_type": "webhook",
        "webhook_url": loopback_receiver,
        "format": "json",
        "circuit_state": "closed",
    }
    redis.kv["swg:integrations:log_export"] = json.dumps(cfg)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/integrations/log-export/test",
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200
    assert called["n"] == 1, "webhook test must go through siem_forwarder._post_siem_event"
    assert len(_OneShotHandler.received) == 1


def test_log_export_webhook_test_forwarder_validation_failure_fails_endpoint(
    monkeypatch: pytest.MonkeyPatch, tmp_path, loopback_receiver: str
) -> None:
    """A15 review: a validation failure in the real sender path must fail the test endpoint."""
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    # Circuit open is enforced inside _post_siem_event before any POST.
    cfg = {
        "enabled": True,
        "destination_type": "webhook",
        "webhook_url": loopback_receiver,
        "format": "json",
        "circuit_state": "open",
        "last_error": "prior_failure",
    }
    redis.kv["swg:integrations:log_export"] = json.dumps(cfg)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/integrations/log-export/test",
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200
    body = r.json()
    assert body.get("status") in {"error", "not_sent", "failed"}
    assert body.get("status") != "ok"
    assert len(_OneShotHandler.received) == 0
    msg = str(body.get("message") or "").lower()
    assert "not sent" in msg or "circuit" in msg or "fail" in msg or "error" in msg


def test_watermark_docstring_does_not_claim_visible_footer() -> None:
    from pathlib import Path

    text = Path(__file__).resolve().parents[1].joinpath("app/dlp/watermark.py").read_text(encoding="utf-8")
    assert "visible footer" not in text.lower()
    assert "watermarked pdf" not in text.lower() or "metadata" in text.lower()
