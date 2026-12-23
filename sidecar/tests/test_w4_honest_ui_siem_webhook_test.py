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
from sidecar.tests.siem_test_worker_harness import answer_with_worker, run_test_worker, without_honesty
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


@pytest.fixture(autouse=True)
def _allow_test_receivers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hunt P2 round 3: these tests post to fake hosts or a loopback receiver. The product
    refuses loopback and unresolvable destinations; only these tests allow them, here."""
    from sidecar.app.workers import siem_forwarder as _siem

    async def _unpinned(url: str):
        # Round 4: post to the URL as given (no resolve, no pin) - test receivers only.
        return None, _siem._Pinned(url=url, headers={}, extensions={})

    # raising=True: if the guard is renamed again this stub fails instead of silently doing nothing.
    monkeypatch.setattr(_siem, "_pin_destination", _unpinned)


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
    # Retargeted (ruling W9-1 TEST-BUTTON-RETARGET, §12.3): the exporter's worker sends.
    body = run_test_worker(monkeypatch, redis)
    assert body.get("status") in {"ok", "sent", "error"}
    assert "status_code" in body or body.get("status") == "error"
    # Hunt P2 (OPS-03): one plain JSON event + one gzip batch, the two shapes real forwarding sends.
    assert len(_OneShotHandler.received) == 2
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
    # Ruling W9-1 R3 item 5: the worker answers the route; the route passes its failure through.
    written = answer_with_worker(monkeypatch, redis)
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/integrations/log-export/test",
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200
    body = r.json()
    assert len(written) == 1 and without_honesty(body) == written[0], (body, written)
    assert body.get("status") in {"error", "not_sent", "failed"}
    assert body.get("status") != "ok"
    msg = str(body.get("message") or body.get("detail") or "").lower()
    assert "not sent" in msg or "fail" in msg or "error" in msg or "refused" in msg or "connect" in msg


def test_log_export_webhook_test_uses_forwarder_encoders_not_failure_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path, loopback_receiver: str
) -> None:
    """Hunt P2 (OPS-03/04): the Test uses the forwarder's URL resolution and batch encoder,
    but not _post_siem_event (whose failure path spills, dead-letters and pauses forwarding)."""
    from sidecar.app.workers import siem_forwarder as siem
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_BACKOFF_BASE_SEC", 0.01)
    called: dict[str, int] = {"post_event": 0, "encode": 0, "resolve": 0, "webhook_post": 0}
    real_encode = siem._encode_batch_payload
    real_resolve = siem._resolve_webhook_url
    real_webhook_post = siem._webhook_post
    real_post_event = siem._post_siem_event

    async def _spy_webhook_post(*args, **kwargs):  # noqa: ANN002, ANN003
        called["webhook_post"] += 1
        return await real_webhook_post(*args, **kwargs)

    async def _spy_post(client, body):  # noqa: ANN001
        called["post_event"] += 1
        return False

    def _spy_encode(events):  # noqa: ANN001
        called["encode"] += 1
        return real_encode(events)

    async def _spy_resolve():
        called["resolve"] += 1
        return await real_resolve()

    monkeypatch.setattr(siem, "_post_siem_event", _spy_post)
    monkeypatch.setattr(siem, "_encode_batch_payload", _spy_encode)
    monkeypatch.setattr(siem, "_resolve_webhook_url", _spy_resolve)
    monkeypatch.setattr(siem, "_webhook_post", _spy_webhook_post)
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
    # Retargeted (ruling W9-1 TEST-BUTTON-RETARGET, §12.3): the exporter's worker sends.
    assert run_test_worker(monkeypatch, redis).get("status") == "ok"
    assert called["post_event"] == 0, "Test must not use the forwarder's spill/DLQ/circuit failure path"
    assert called["encode"] == 1
    assert called["resolve"] >= 1
    # A15 "no private client": every Test request goes through the forwarder's own sender,
    # the one real forwarding (_post_siem_event / _post_siem_batch / replay) uses.
    assert called["webhook_post"] == 2
    import inspect

    for real_sender in (real_post_event, siem._post_siem_batch, siem._send_held):
        assert "_webhook_post(" in inspect.getsource(real_sender)
    assert len(_OneShotHandler.received) == 2


def test_log_export_webhook_test_forwarder_validation_failure_fails_endpoint(
    monkeypatch: pytest.MonkeyPatch, tmp_path, loopback_receiver: str
) -> None:
    """A15 review: a URL the real sender cannot use must fail the test endpoint honestly."""
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    cfg = {
        "enabled": True,
        "destination_type": "webhook",
        # Same live receiver, a scheme the sender refuses: nothing may reach it.
        "webhook_url": loopback_receiver.replace("http://", "ftp://", 1),
        "format": "json",
        "circuit_state": "closed",
    }
    redis.kv["swg:integrations:log_export"] = json.dumps(cfg)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    # Ruling W9-1 R3 item 5: the worker answers the route; the route passes its failure through.
    written = answer_with_worker(monkeypatch, redis)
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/integrations/log-export/test",
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200
    body = r.json()
    assert len(written) == 1 and without_honesty(body) == written[0], (body, written)
    assert body.get("status") in {"error", "not_sent", "failed"}
    assert body.get("status") != "ok"
    assert len(_OneShotHandler.received) == 0
    msg = str(body.get("message") or "").lower()
    assert "not sent" in msg


def _worker_cfg(monkeypatch: pytest.MonkeyPatch, url: str) -> PolicyRedis:
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_BACKOFF_BASE_SEC", 0.01)
    redis = PolicyRedis()
    redis.kv["swg:integrations:log_export"] = json.dumps(
        {"enabled": True, "destination_type": "webhook", "webhook_url": url, "format": "json", "circuit_state": "closed"}
    )
    monkeypatch.setattr(database_mod, "redis_client", redis)
    return redis


def test_worker_test_to_a_closed_port_is_an_honest_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """§12.3: the closed-port check above, where the sending happens now (the exporter's worker)."""
    body = run_test_worker(monkeypatch, _worker_cfg(monkeypatch, "http://127.0.0.1:9/hook"))
    assert body.get("status") in {"error", "not_sent", "failed"}
    msg = str(body.get("message") or "").lower()
    assert "not sent" in msg


def test_worker_test_with_a_url_the_sender_refuses_sends_nothing(
    monkeypatch: pytest.MonkeyPatch, loopback_receiver: str
) -> None:
    """§12.3: the validation-failure check above, at the exporter's worker."""
    redis = _worker_cfg(monkeypatch, loopback_receiver.replace("http://", "ftp://", 1))
    body = run_test_worker(monkeypatch, redis)
    assert body.get("status") in {"error", "not_sent", "failed"}
    assert len(_OneShotHandler.received) == 0
    assert "not sent" in str(body.get("message") or "").lower()


def test_watermark_docstring_does_not_claim_visible_footer() -> None:
    from pathlib import Path

    text = Path(__file__).resolve().parents[1].joinpath("app/dlp/watermark.py").read_text(encoding="utf-8")
    assert "visible footer" not in text.lower()
    assert "watermarked pdf" not in text.lower() or "metadata" in text.lower()
