"""Hunt P2 SIEM routes: OPS-02 (save keeps the webhook URL), OPS-01 resets, OPS-03/04 (Test).

- OPS-02: re-saving the page (which never sends the stored URL back) erased it.
- OPS-01: saving or a successful Test must close an open circuit.
- OPS-03: Test must send the same wire format as real forwarding.
- OPS-04: a failed Test must not pause forwarding, spill, or dead-letter the sample.
"""

from __future__ import annotations

import gzip
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

KEY = "swg:integrations:log_export"
SECRET_URL = "https://siem.example/ingest/tok-ABCDEF123456"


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


class _Recorder(BaseHTTPRequestHandler):
    received: list[tuple[dict[str, str], bytes]] = []

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        type(self).received.append(({k.lower(): v for k, v in self.headers.items()}, body))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


@pytest.fixture
def receiver():
    _Recorder.received = []
    server = HTTPServer(("127.0.0.1", 0), _Recorder)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/hook"
    finally:
        server.shutdown()
        thread.join(timeout=2)


@pytest.fixture
def app_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _patch_lifespan_deps(monkeypatch)
    spill = tmp_path / "spill.jsonl"
    monkeypatch.setattr(config_mod, "SIEM_EXPORT_SPILL_PATH", str(spill))
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_BACKOFF_BASE_SEC", 0.01)
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    dlq = MagicMock(insert_one=AsyncMock())
    monkeypatch.setattr(database_mod, "siem_dead_letter_collection", dlq)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    return {"redis": redis, "spill": spill, "dlq": dlq, "auth": {"Authorization": f"Bearer {tok}"}}


def _stored(redis) -> dict:
    return json.loads(redis.kv[KEY])


def _page_save_body(get_json: dict) -> dict:
    """What SiemForwardingPage sends on Save: the GET fields, webhook_url left out."""
    body = {**get_json}
    body.pop("webhook_url", None)
    return body


# ---------- OPS-02 ----------


def test_resave_without_url_keeps_stored_webhook_url(app_env) -> None:
    redis = app_env["redis"]
    redis.kv[KEY] = json.dumps(
        {"enabled": True, "destination_type": "webhook", "webhook_url": SECRET_URL, "format": "json"}
    )
    with TestClient(app_main.app) as client:
        got = client.get("/admin/integrations/log-export", headers=app_env["auth"]).json()
        body = _page_save_body(got)
        body["format"] = "cef"
        r = client.put("/admin/integrations/log-export", json=body, headers=app_env["auth"])
    assert r.status_code == 200
    assert _stored(redis)["webhook_url"] == SECRET_URL
    assert _stored(redis)["format"] == "cef"
    assert "webhook_url" not in r.json() or r.json()["webhook_url"] != ""
    assert SECRET_URL not in r.text, "PUT response must not echo the secret URL"


def test_put_with_empty_string_url_keeps_stored_url(app_env) -> None:
    redis = app_env["redis"]
    redis.kv[KEY] = json.dumps({"enabled": True, "destination_type": "webhook", "webhook_url": SECRET_URL})
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/integrations/log-export",
            json={"enabled": True, "destination_type": "webhook", "webhook_url": ""},
            headers=app_env["auth"],
        )
    assert r.status_code == 200
    assert _stored(redis)["webhook_url"] == SECRET_URL


def test_put_explicit_clear_removes_url(app_env) -> None:
    redis = app_env["redis"]
    redis.kv[KEY] = json.dumps({"enabled": True, "destination_type": "webhook", "webhook_url": SECRET_URL})
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/integrations/log-export",
            json={"enabled": False, "destination_type": "webhook", "clear_webhook_url": True},
            headers=app_env["auth"],
        )
        got = client.get("/admin/integrations/log-export", headers=app_env["auth"]).json()
    assert r.status_code == 200
    assert _stored(redis)["webhook_url"] == ""
    assert got["webhook_url_set"] is False
    assert not got.get("webhook_url_masked")


def test_put_new_url_replaces(app_env) -> None:
    redis = app_env["redis"]
    redis.kv[KEY] = json.dumps({"enabled": True, "destination_type": "webhook", "webhook_url": SECRET_URL})
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/integrations/log-export",
            json={"enabled": True, "destination_type": "webhook", "webhook_url": "https://new.example/hook"},
            headers=app_env["auth"],
        )
    assert r.status_code == 200
    assert _stored(redis)["webhook_url"] == "https://new.example/hook"


def test_get_masks_url_and_says_it_is_set(app_env) -> None:
    app_env["redis"].kv[KEY] = json.dumps(
        {"enabled": True, "destination_type": "webhook", "webhook_url": SECRET_URL}
    )
    with TestClient(app_main.app) as client:
        got = client.get("/admin/integrations/log-export", headers=app_env["auth"])
    assert got.status_code == 200
    body = got.json()
    assert "webhook_url" not in body
    assert body["webhook_url_set"] is True
    masked = body["webhook_url_masked"]
    assert "siem.example" in masked
    assert "tok-ABCDEF" not in masked
    assert SECRET_URL not in got.text


# ---------- OPS-01: operator actions close the circuit; page truth ----------


def test_save_closes_open_circuit(app_env) -> None:
    redis = app_env["redis"]
    redis.kv[KEY] = json.dumps(
        {
            "enabled": True,
            "destination_type": "webhook",
            "webhook_url": SECRET_URL,
            "circuit_state": "open",
            "circuit_opened_at": "2026-12-21T10:00:00+00:00",
            "circuit_retry_at": time.time() + 600,
            "last_error": "http_status=503",
        }
    )
    with TestClient(app_main.app) as client:
        got = client.get("/admin/integrations/log-export", headers=app_env["auth"]).json()
        r = client.put("/admin/integrations/log-export", json=_page_save_body(got), headers=app_env["auth"])
    assert r.status_code == 200
    stored = _stored(redis)
    assert stored["circuit_state"] == "closed"
    assert stored["last_error"] == ""
    assert not stored.get("circuit_opened_at")


def test_get_reports_paused_since_and_waiting_count(app_env) -> None:
    redis = app_env["redis"]
    redis.kv[KEY] = json.dumps(
        {
            "enabled": True,
            "destination_type": "webhook",
            "webhook_url": SECRET_URL,
            "circuit_state": "open",
            "circuit_opened_at": "2026-12-21T10:05:00+00:00",
            "circuit_retry_at": 1766312000.0,
            "last_error": "http_status=503",
        }
    )
    spill: Path = app_env["spill"]
    spill.write_text("".join(json.dumps({"event_type": "block", "url": f"https://w{n}/"}) + "\n" for n in range(3)))
    with TestClient(app_main.app) as client:
        body = client.get("/admin/integrations/log-export", headers=app_env["auth"]).json()
    assert body["circuit_state"] == "open"
    assert body["circuit_opened_at"] == "2026-12-21T10:05:00+00:00"
    assert body["waiting_count"] == 3
    assert body["circuit_next_retry_at"].startswith("2025-12-21T")


def test_successful_test_closes_open_circuit(app_env, receiver: str) -> None:
    redis = app_env["redis"]
    redis.kv[KEY] = json.dumps(
        {
            "enabled": True,
            "destination_type": "webhook",
            "webhook_url": receiver,
            "circuit_state": "open",
            "circuit_opened_at": "2026-12-21T10:00:00+00:00",
            "circuit_retry_at": time.time() + 600,
            "last_error": "http_status=503",
        }
    )
    with TestClient(app_main.app) as client:
        r = client.post("/admin/integrations/log-export/test", headers=app_env["auth"])
    assert r.status_code == 200
    assert r.json()["status"] == "ok", r.json()
    assert len(_Recorder.received) >= 1, "Test must send even while the circuit is open"
    assert _stored(redis)["circuit_state"] == "closed"


# ---------- OPS-03: Test sends the real wire format ----------


def test_test_sends_both_shapes_the_forwarder_uses(app_env, receiver: str) -> None:
    app_env["redis"].kv[KEY] = json.dumps(
        {"enabled": True, "destination_type": "webhook", "webhook_url": receiver, "format": "cef"}
    )
    with TestClient(app_main.app) as client:
        r = client.post("/admin/integrations/log-export/test", headers=app_env["auth"])
    body = r.json()
    assert body["status"] == "ok", body
    shapes = {}
    for headers, raw in _Recorder.received:
        if headers.get("content-encoding") == "gzip":
            shapes["batch"] = json.loads(gzip.decompress(raw).decode())
        else:
            shapes["single"] = json.loads(raw.decode())
    # Single event: plain JSON object, as _post_siem_event sends it.
    assert shapes["single"]["event_type"] == "investigation_case"
    # Several events: gzip {"batch": true, "events": [...]}, as _post_siem_batch sends it.
    assert shapes["batch"]["batch"] is True
    assert shapes["batch"]["count"] == len(shapes["batch"]["events"]) >= 2
    # Webhook never sends CEF/LEEF lines: the preview must not pretend it does.
    assert not str(body.get("line_preview") or "").startswith("CEF:")


# ---------- OPS-04: failed Test leaves forwarding alone ----------


def test_failed_test_does_not_pause_spill_or_dead_letter(app_env) -> None:
    redis = app_env["redis"]
    redis.kv[KEY] = json.dumps(
        {
            "enabled": True,
            "destination_type": "webhook",
            "webhook_url": "http://127.0.0.1:9/hook",
            "circuit_state": "closed",
        }
    )
    with TestClient(app_main.app) as client:
        r = client.post("/admin/integrations/log-export/test", headers=app_env["auth"])
    body = r.json()
    assert body["status"] != "ok"
    assert "not sent" in body["message"].lower()
    stored = _stored(redis)
    assert stored.get("circuit_state", "closed") == "closed"
    assert not app_env["spill"].exists() or app_env["spill"].read_text() == ""
    app_env["dlq"].insert_one.assert_not_called()


# ---------- Round 2: where the waiting queue lives ----------


@pytest.mark.parametrize(
    "layout,scope",
    [(None, "per_gateway"), ("ha", "per_gateway"), ("standard", "appliance"), ("lite", "appliance")],
)
def test_get_says_whose_queue_the_count_is(app_env, monkeypatch, layout, scope) -> None:
    """HA: each gateway keeps its own on-disk queue; the page must say so (not one shared queue)."""
    if layout is None:
        monkeypatch.delenv("SWG_LAYOUT", raising=False)
    else:
        monkeypatch.setenv("SWG_LAYOUT", layout)
    app_env["redis"].kv[KEY] = json.dumps({"enabled": True, "destination_type": "webhook", "webhook_url": SECRET_URL})
    with TestClient(app_main.app) as client:
        body = client.get("/admin/integrations/log-export", headers=app_env["auth"]).json()
    assert body["queue_scope"] == scope
