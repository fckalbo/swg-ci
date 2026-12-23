"""Hunt P2 SIEM round 3 (security review): URL mask, held queue on destination change, SSRF guard.

1. The webhook URL is a secret (tokens live in the path or query). Everything shown or stored
   about it is ``scheme://host[:port]`` only: GET, PUT, the audit row, the DLQ row.
2. Events held for one destination are never sent to another: replacing or clearing the URL
   discards the held queue (count in the audit row and on the page), and a batch already in
   flight when the destination changes is dropped, not sent to the new receiver.
3. Before any POST (Test and real forwarding) the host is resolved and every address is checked:
   loopback, link-local, cloud metadata and unspecified addresses are refused; RFC1918 is allowed.
   There is no switch to turn the check off. Tests that need a local receiver patch it themselves.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.integrations import export_buffer
from sidecar.app.workers import siem_forwarder as siem
from sidecar.tests.siem_test_worker_harness import run_test_worker
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

KEY = "swg:integrations:log_export"
OLD_URL = "https://old-siem.example:8443/ingest/tok-OLDSECRET123"
NEW_URL = "https://new-siem.example/hook?token=NEWSECRET456"
PUBLIC_IP = "203.0.113.10"  # TEST-NET-3: neither loopback, link-local nor metadata


class _Resp:
    def __init__(self, status: int) -> None:
        self.status_code = status


class _FakeClient:
    def __init__(self, status: int = 200) -> None:
        self.status = status
        self.posts: list[tuple[str, Any]] = []

    async def post(self, url, json=None, content=None, headers=None, timeout=None, extensions=None):  # noqa: A002
        self.posts.append((url, json if json is not None else content))
        return _Resp(self.status)


def _ev(n: int) -> dict[str, Any]:
    return {"event_type": "block", "url": f"https://held{n}.example/", "source": {"mongo_id": f"h{n}"}}


@pytest.fixture
def app_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "SIEM_EXPORT_SPILL_PATH", str(tmp_path / "spill.jsonl"))
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_BACKOFF_BASE_SEC", 0.01)
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    dlq = MagicMock(insert_one=AsyncMock())
    monkeypatch.setattr(database_mod, "siem_dead_letter_collection", dlq)
    _meta, audit = _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    return {"redis": redis, "dlq": dlq, "audit": audit, "auth": {"Authorization": f"Bearer {tok}"}}


def _public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every name resolves to a public test address (the real check still runs)."""

    async def _resolve(host: str, port: int) -> list[str]:
        return [PUBLIC_IP]

    monkeypatch.setattr(siem, "_resolve_all", _resolve, raising=False)


def _completed_rows(audit) -> list[dict]:
    return [r for r in audit.rows if (r.get("details") or {}).get("state") == "completed"]


# ---------- 1. mask: scheme://host[:port] only ----------


@pytest.mark.parametrize(
    "url,masked",
    [
        ("https://siem.example/ingest/tok-ABCDEF123456", "https://siem.example"),
        ("https://siem.example:8443/x?token=SECRET9999", "https://siem.example:8443"),
        ("http://10.1.2.3:8088/services/collector/abcd", "http://10.1.2.3:8088"),
        ("https://[2001:db8::5]:9443/t/SECRETPATH", "https://[2001:db8::5]:9443"),
    ],
)
def test_get_and_put_show_scheme_host_port_only(app_env, url: str, masked: str) -> None:
    app_env["redis"].kv[KEY] = json.dumps({"enabled": True, "destination_type": "webhook", "webhook_url": url})
    with TestClient(app_main.app) as client:
        got = client.get("/admin/integrations/log-export", headers=app_env["auth"])
        put = client.put(
            "/admin/integrations/log-export",
            json={"enabled": True, "destination_type": "webhook"},
            headers=app_env["auth"],
        )
    assert got.json()["webhook_url_masked"] == masked
    assert put.json()["webhook_url_masked"] == masked
    path_and_query = url.split(masked, 1)[1]
    for text in (got.text, put.text):
        assert path_and_query not in text
        assert path_and_query[-4:] not in text, "no characters from the path or query"


def test_audit_row_records_destination_without_path(app_env) -> None:
    app_env["redis"].kv[KEY] = json.dumps({"enabled": True, "destination_type": "webhook", "webhook_url": OLD_URL})
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/integrations/log-export",
            json={"enabled": True, "destination_type": "webhook", "webhook_url": NEW_URL},
            headers=app_env["auth"],
        )
    assert r.status_code == 200
    rows = _completed_rows(app_env["audit"])
    assert rows, "no completed audit row"
    details = rows[-1]["details"]
    assert details["webhook_destination"] == "https://new-siem.example"
    blob = json.dumps(rows, default=str)
    for secret in ("NEWSECRET456", "OLDSECRET123", "token=", "/hook", "/ingest"):
        assert secret not in blob


@pytest.mark.asyncio
async def test_dead_letter_row_stores_masked_destination(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(config_mod, "SIEM_EXPORT_SPILL_PATH", str(tmp_path / "spill.jsonl"))
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "")
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)
    _public_dns(monkeypatch)
    cfg = {"enabled": True, "destination_type": "webhook", "webhook_url": OLD_URL, "circuit_state": "closed"}

    async def _get() -> dict:
        return dict(cfg)

    async def _save(patch: dict) -> dict:
        cfg.update(patch)
        return dict(cfg)

    monkeypatch.setattr(siem, "get_log_export_config", _get)
    monkeypatch.setattr(siem, "save_log_export_config", _save)
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(set=AsyncMock(), incr=AsyncMock(), get=AsyncMock(return_value=None)))
    dlq = MagicMock(insert_one=AsyncMock())
    monkeypatch.setattr(database_mod, "siem_dead_letter_collection", dlq)
    ok = await siem._post_siem_event(_FakeClient(status=503), _ev(1))
    assert ok is False
    doc = dlq.insert_one.await_args.args[0]
    assert doc["webhook_url_host"] == "https://old-siem.example:8443"
    assert "OLDSECRET" not in json.dumps(doc, default=str)


# ---------- 2. held events never go to a new destination ----------


def _hold(app_env, n: int) -> None:
    async def _go() -> None:
        for i in range(1, n + 1):
            await export_buffer.spill_export_event(_ev(i))

    asyncio.run(_go())


def _open_old(app_env) -> None:
    app_env["redis"].kv[KEY] = json.dumps(
        {
            "enabled": True,
            "destination_type": "webhook",
            "webhook_url": OLD_URL,
            "circuit_state": "open",
            "circuit_opened_at": "2026-12-21T10:00:00+00:00",
            "circuit_retry_at": time.time() + 600,
        }
    )


def test_replace_discards_held_queue_and_recovery_sends_nothing_old(app_env, monkeypatch) -> None:
    _open_old(app_env)
    _hold(app_env, 3)
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/integrations/log-export",
            json={"enabled": True, "destination_type": "webhook", "webhook_url": NEW_URL},
            headers=app_env["auth"],
        )
        got = client.get("/admin/integrations/log-export", headers=app_env["auth"]).json()
    assert r.status_code == 200
    assert r.json()["held_discarded"] == 3
    assert got["waiting_count"] == 0
    assert _completed_rows(app_env["audit"])[-1]["details"]["held_discarded"] == 3

    # The new SIEM comes up: replay must send nothing that was held for the old one.
    _public_dns(monkeypatch)
    new_siem = _FakeClient()
    asyncio.run(siem._replay_held_events(new_siem))
    assert new_siem.posts == []


def test_clear_discards_held_queue(app_env) -> None:
    _open_old(app_env)
    _hold(app_env, 2)
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/integrations/log-export",
            json={"enabled": False, "destination_type": "webhook", "clear_webhook_url": True},
            headers=app_env["auth"],
        )
    assert r.json()["held_discarded"] == 2
    assert _completed_rows(app_env["audit"])[-1]["details"]["held_discarded"] == 2
    assert asyncio.run(export_buffer.spill_waiting_count()) == 0


def test_same_url_or_omitted_url_keeps_held_queue(app_env) -> None:
    _open_old(app_env)
    _hold(app_env, 2)
    with TestClient(app_main.app) as client:
        r1 = client.put(
            "/admin/integrations/log-export",
            json={"enabled": True, "destination_type": "webhook", "webhook_url": OLD_URL},
            headers=app_env["auth"],
        )
        r2 = client.put(
            "/admin/integrations/log-export",
            json={"enabled": True, "destination_type": "webhook"},
            headers=app_env["auth"],
        )
    assert r1.json()["held_discarded"] == 0
    assert r2.json()["held_discarded"] == 0
    assert asyncio.run(export_buffer.spill_waiting_count()) == 2


def test_events_held_for_old_destination_left_on_disk_are_never_sent(app_env, monkeypatch) -> None:
    """Belt and braces: events stamped for the old destination that are still on disk
    (written between the save and the discard) are dropped by the replay."""
    _open_old(app_env)
    _hold(app_env, 2)
    cfg = json.loads(app_env["redis"].kv[KEY])
    cfg.update(
        {
            "webhook_url": NEW_URL,
            "destination_epoch": int(cfg.get("destination_epoch") or 0) + 1,
            "circuit_state": "closed",
        }
    )
    app_env["redis"].kv[KEY] = json.dumps(cfg)  # destination changed, queue not discarded
    _public_dns(monkeypatch)
    new_siem = _FakeClient()
    asyncio.run(siem._replay_held_events(new_siem))
    assert new_siem.posts == []
    assert asyncio.run(export_buffer.spill_waiting_count()) == 0


def test_batch_in_flight_when_destination_changes_is_not_sent(app_env, monkeypatch) -> None:
    _open_old(app_env)
    cfg = json.loads(app_env["redis"].kv[KEY])
    cfg.update({"circuit_state": "closed"})
    app_env["redis"].kv[KEY] = json.dumps(cfg)
    _hold(app_env, 2)
    real_drain = siem.drain_spill_batch

    async def _drain_then_admin_changes_url(*a, **k):
        batch = await real_drain(*a, **k)
        now = json.loads(app_env["redis"].kv[KEY])
        now.update({"webhook_url": NEW_URL, "destination_epoch": int(now.get("destination_epoch") or 0) + 1})
        app_env["redis"].kv[KEY] = json.dumps(now)
        return batch

    monkeypatch.setattr(siem, "drain_spill_batch", _drain_then_admin_changes_url)
    _public_dns(monkeypatch)
    new_siem = _FakeClient()
    asyncio.run(siem._replay_held_events(new_siem))
    assert new_siem.posts == []


# ---------- 3. SSRF guard before every POST ----------


@pytest.mark.parametrize(
    "answer",
    [
        ["127.0.0.1"],
        ["127.8.9.10"],
        ["::1"],
        ["169.254.169.254"],
        ["fd00:ec2::254"],
        ["169.254.10.1"],
        ["fe80::1"],
        ["0.0.0.0"],
        ["::"],
        ["::ffff:127.0.0.1"],
        ["::ffff:169.254.169.254"],
        ["10.0.0.5", "127.0.0.1"],  # one bad answer among good ones
        ["203.0.113.10", "169.254.169.254"],
    ],
)
@pytest.mark.asyncio
async def test_refused_addresses_get_no_post(monkeypatch, answer: list[str]) -> None:
    async def _resolve(host: str, port: int) -> list[str]:
        return list(answer)

    monkeypatch.setattr(siem, "_resolve_all", _resolve, raising=False)
    client = _FakeClient()
    ok, status, err = await siem._webhook_post(client, "https://siem.example/hook", [_ev(1)], max_attempts=3)
    assert ok is False and status is None
    assert client.posts == []
    assert "refused" in err
    assert "/hook" not in err


@pytest.mark.parametrize("answer", [["10.0.0.5"], ["172.16.4.4"], ["192.168.1.20"], [PUBLIC_IP], ["2001:db8::7"]])
@pytest.mark.asyncio
async def test_rfc1918_and_public_addresses_are_allowed(monkeypatch, answer: list[str]) -> None:
    async def _resolve(host: str, port: int) -> list[str]:
        return list(answer)

    monkeypatch.setattr(siem, "_resolve_all", _resolve, raising=False)
    client = _FakeClient()
    ok, _status, _err = await siem._webhook_post(client, "https://siem.example/hook", [_ev(1)], max_attempts=1)
    assert ok is True
    assert len(client.posts) == 1


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:9/hook",
        "http://[::1]:9/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://0.0.0.0:80/",
        "http://2130706433/hook",  # 127.0.0.1 as a decimal number
        "http://localhost:9/hook",
    ],
)
@pytest.mark.asyncio
async def test_literal_and_localhost_urls_refused_with_real_resolver(url: str) -> None:
    client = _FakeClient()
    ok, _status, err = await siem._webhook_post(client, url, [_ev(1)], max_attempts=1)
    assert ok is False
    assert client.posts == []
    assert "refused" in err


@pytest.mark.asyncio
async def test_unresolvable_host_is_refused(monkeypatch) -> None:
    async def _resolve(host: str, port: int) -> list[str]:
        raise OSError("no such host")

    monkeypatch.setattr(siem, "_resolve_all", _resolve, raising=False)
    client = _FakeClient()
    ok, _s, err = await siem._webhook_post(client, "https://nowhere.example/hook", [_ev(1)], max_attempts=1)
    assert ok is False and client.posts == []
    assert "nowhere.example" in err


def test_test_button_to_loopback_is_refused_and_sends_nothing(app_env, monkeypatch) -> None:
    """Retargeted (ruling W9-1 TEST-BUTTON-RETARGET, §12.3): the exporter's worker sends the Test;
    a loopback webhook is refused there and nothing reaches the receiver."""
    received: list[bytes] = []

    class _H(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            received.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), _H)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/hook"
        app_env["redis"].kv[KEY] = json.dumps({"enabled": True, "destination_type": "webhook", "webhook_url": url})
        body = run_test_worker(monkeypatch, app_env["redis"])
    finally:
        server.shutdown()
        t.join(timeout=2)
    assert body["status"] != "ok"
    assert "refused" in body["message"]
    assert received == []


@pytest.mark.asyncio
async def test_real_forwarding_to_metadata_is_refused(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(config_mod, "SIEM_EXPORT_SPILL_PATH", str(tmp_path / "spill.jsonl"))
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "")
    cfg = {
        "enabled": True,
        "destination_type": "webhook",
        "webhook_url": "http://169.254.169.254/latest/meta-data/",
        "circuit_state": "closed",
    }

    async def _get() -> dict:
        return dict(cfg)

    async def _save(patch: dict) -> dict:
        cfg.update(patch)
        return dict(cfg)

    monkeypatch.setattr(siem, "get_log_export_config", _get)
    monkeypatch.setattr(siem, "save_log_export_config", _save)
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(set=AsyncMock(), incr=AsyncMock(), get=AsyncMock(return_value=None)))
    monkeypatch.setattr(database_mod, "siem_dead_letter_collection", MagicMock(insert_one=AsyncMock()))
    client = _FakeClient()
    assert await siem._post_siem_batch(client, [_ev(1), _ev(2)]) is False
    assert client.posts == []
    assert "refused" in cfg["last_error"]


def test_the_guard_has_no_off_switch() -> None:
    # Round 4: the check lives in _pin_destination (resolve once, check, pin).
    src = inspect.getsource(siem._pin_destination) + inspect.getsource(siem._refused_reason)
    for needle in ("getenv", "environ", "config.", "settings"):
        assert needle not in src, f"guard reads {needle}: no switch may turn it off"
    cfg_src = Path(config_mod.__file__).read_text(encoding="utf-8")
    for needle in ("SSRF", "ALLOW_LOOPBACK", "ALLOW_PRIVATE", "SIEM_ALLOW", "DESTINATION_CHECK"):
        assert needle not in cfg_src
