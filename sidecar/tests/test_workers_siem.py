"""SIEM forwarder: JSON helpers, webhook POST, early exit."""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from bson import ObjectId

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.workers import siem_forwarder as siem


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


def test_siem_event_from_request_block_only() -> None:
    """Verify siem event from request block only."""
    from datetime import UTC, datetime

    ts = datetime(2024, 6, 1, 12, 0, tzinfo=UTC)
    ev = siem.siem_event_from_request(
        {
            "_id": ObjectId(),
            "url": "https://evil.example/phish",
            "verdict": "block",
            "final_score": 0.91,
            "tenant_id": "acme",
            "user_id": "u1",
            "timestamp": ts,
            "edge_score": 0.9,
        }
    )
    assert ev is not None
    assert ev["event_type"] == "block"
    assert ev["score"] == 0.91
    assert ev["source"]["collection"] == "requests"


def test_siem_event_from_request_allow_skipped() -> None:
    """Verify siem event from request allow skipped."""
    assert siem.siem_event_from_request({"verdict": "allow"}) is None


def test_siem_event_from_dlp_appends_case_context() -> None:
    """DLP mapper keeps shared envelope and appends evidence/corr/scan_path in details."""
    ts = datetime(2024, 6, 1, 12, 0, tzinfo=UTC)
    ev = siem.siem_event_from_dlp(
        {
            "_id": ObjectId(),
            "timestamp": ts,
            "tenant_id": "acme",
            "user_id": "u1",
            "channel": "web",
            "verdict": "BLOCK",
            "match_count": 1,
            "triggered_rule": "pci",
            "risk_action": "alert",
            "dest_host": "upload.example",
            "correlation_id": "corr-lab-01",
            "scan_path": "tap_stream",
            "evidence_uri": "s3://swg-dlp-evidence/acme/corr-lab-01",
        }
    )
    assert ev is not None
    assert ev["event_type"] == "dlp"
    assert ev["verdict"] == "block"
    assert ev["url"] == "upload.example"
    assert ev["source"]["collection"] == "dlp_events"
    details = ev["details"]
    assert details["correlation_id"] == "corr-lab-01"
    assert details["scan_path"] == "tap_stream"
    assert details["evidence_uri"] == "s3://swg-dlp-evidence/acme/corr-lab-01"
    assert details["risk_action"] == "alert"
    assert details["triggered_rule"] == "pci"
    # Top-level envelope keys stay stable for multi-source consumers.
    for key in ("schema_version", "timestamp", "event_type", "tenant_id", "user_id", "details", "source"):
        assert key in ev


def test_siem_event_from_dlp_skips_web_allow_without_matches() -> None:
    assert siem.siem_event_from_dlp({"channel": "web", "verdict": "ALLOW", "match_count": 0}) is None


def test_json_safe_nested() -> None:
    """Verify json safe nested."""
    doc = {
        "_id": ObjectId(),
        "ts": datetime(2024, 1, 1, tzinfo=UTC),
        "nested": {"x": [ObjectId()]},
    }
    out = siem._json_safe(doc)
    assert isinstance(out["_id"], str)
    assert isinstance(out["nested"]["x"][0], str)


@pytest.mark.asyncio
async def test_siem_redis_mirror_success(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify siem redis mirror success."""
    r = MagicMock()
    r.set = AsyncMock()
    r.incr = AsyncMock()
    monkeypatch.setattr(database_mod, "redis_client", r)
    await siem._siem_redis_mirror(True, 42)
    r.set.assert_called()


@pytest.mark.asyncio
async def test_siem_redis_mirror_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify siem redis mirror failure."""
    r = MagicMock()
    r.set = AsyncMock()
    r.incr = AsyncMock()
    monkeypatch.setattr(database_mod, "redis_client", r)
    await siem._siem_redis_mirror(False, 1)


@pytest.mark.asyncio
async def test_post_audit_row_success(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify post audit row success."""
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "http://hook")

    class Resp:
        status_code = 200

    client = MagicMock()
    client.post = AsyncMock(return_value=Resp())
    r = MagicMock(set=AsyncMock(), incr=AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", r)
    ok = await siem._post_audit_row(client, {"seq": 1, "action": "x"})
    assert ok is True


@pytest.mark.asyncio
async def test_post_audit_row_retries_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify post audit row retries fail."""
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "http://hook")
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 5)
    client = MagicMock()
    client.post = AsyncMock(side_effect=httpx.ConnectError("x", request=MagicMock()))
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(set=AsyncMock(), incr=AsyncMock()))
    sleep_m = AsyncMock()
    monkeypatch.setattr("sidecar.app.workers.siem_forwarder.asyncio.sleep", sleep_m)
    dlq = MagicMock(insert_one=AsyncMock())
    monkeypatch.setattr(database_mod, "siem_dead_letter_collection", dlq)
    ok = await siem._post_audit_row(client, {"seq": 2})
    assert ok is False
    assert client.post.call_count == 5
    assert sleep_m.call_count == 4
    dlq.insert_one.assert_awaited()


@pytest.mark.asyncio
async def test_siem_forwarder_loop_no_webhook(monkeypatch: pytest.MonkeyPatch) -> None:
    """No destination: the loop idles waiting for one (env or Admin UI log-export) and exits on shutdown.
    (It no longer returns by itself — the leader always starts it since UI-only SIEM setup must work.)"""
    import asyncio

    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "")
    monkeypatch.setattr(siem, "_destination_ready", AsyncMock(return_value=False))
    ev = asyncio.Event()
    ev.set()
    monkeypatch.setattr(database_mod, "shutdown_event", ev)
    await asyncio.wait_for(siem.siem_forwarder_loop(), timeout=5)


@pytest.mark.asyncio
async def test_run_change_stream_posts_insert(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify run change stream posts insert."""
    oid = ObjectId()

    class FakeCS:
        def __init__(self) -> None:
            self._items = [{"operationType": "insert", "fullDocument": {"seq": 1, "_id": oid}}, {"operationType": "update"}]

        def __aiter__(self):
            return self

        async def __anext__(self):
            if not self._items:
                raise StopAsyncIteration
            return self._items.pop(0)

        async def close(self) -> None:
            return None

    monkeypatch.setattr(database_mod, "shutdown_event", None)
    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "http://siem.test/hook")  # no destination → nothing is posted

    class HC:
        def __init__(self) -> None:
            self.posted: list[dict] = []

        async def post(self, _url, json=None, timeout=None):
            self.posted.append(json or {})

            class R:
                status_code = 200

            return R()

    hc = HC()
    await siem._run_change_stream(FakeCS(), hc)  # type: ignore[arg-type]
    assert hc.posted and hc.posted[0].get("audit_seq") == 1
    assert hc.posted[0].get("event_type") == "admin_action"


@pytest.mark.asyncio
async def test_post_audit_row_non_success_then_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify post audit row non success then ok."""
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "http://hook")

    class R500:
        status_code = 500

    class R200:
        status_code = 200

    client = MagicMock()
    client.post = AsyncMock(side_effect=[R500(), R200()])
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(set=AsyncMock(), incr=AsyncMock()))
    monkeypatch.setattr("sidecar.app.workers.siem_forwarder.asyncio.sleep", AsyncMock())
    ok = await siem._post_audit_row(client, {"seq": 9})
    assert ok is True


@pytest.mark.asyncio
async def test_siem_forwarder_task(monkeypatch: pytest.MonkeyPatch) -> None:
    """The task wraps the loop: with no destination and shutdown requested it returns."""
    import asyncio

    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "")
    monkeypatch.setattr(siem, "_destination_ready", AsyncMock(return_value=False))
    ev = asyncio.Event()
    ev.set()
    monkeypatch.setattr(database_mod, "shutdown_event", ev)
    await asyncio.wait_for(siem.siem_forwarder_task(), timeout=5)
