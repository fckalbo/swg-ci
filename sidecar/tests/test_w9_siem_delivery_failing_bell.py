"""W9 rule 7 notices, part 2 (ops-readiness r1.1.0 row 4): SIEM destination unreachable or refusing.

The SIEM forwarder trips its circuit when a batch cannot be delivered (workers/siem_forwarder.py
_trip_circuit); events are then held on the box. Until now nothing told the admin unless they opened the
SIEM forwarding page. The leader checks open ``siem:delivery_failing`` (``siem.delivery_failing``,
category system) while export is on and the circuit has been open for over SIEM_DELIVERY_FAILING_AFTER_S,
and resolve it when the circuit closes or export is off. The row never names the destination.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest

from sidecar.app import database as database_mod
from sidecar.app.integrations import log_export
from sidecar.app.notifications import dispatch, inbox, preferences, producers
from sidecar.app.workers import siem_forwarder
from sidecar.tests.test_notifications_inbox import FakeColl

KEY = "siem:delivery_failing"
NAME = "siem.delivery_failing"
DEST = "siem-receiver.example.test"


@pytest.fixture
def coll(monkeypatch: pytest.MonkeyPatch) -> FakeColl:
    fake = FakeColl()
    monkeypatch.setattr(inbox, "_coll", lambda: fake)
    return fake


@pytest.fixture
def redis(fake_redis, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(database_mod, "redis_client", fake_redis)
    return fake_redis


async def _export_on(redis, **extra) -> None:
    await log_export.save_log_export_config(
        {"enabled": True, "destination_type": "syslog", "syslog_host": DEST, "syslog_port": 6514, **extra}
    )


async def _open_for(redis, seconds: float) -> None:
    """Trip the circuit as the forwarder does, then age its opening time."""
    await siem_forwarder._trip_circuit(f"syslog_send_failed:{DEST}:6514")
    cfg = await log_export.get_log_export_config()
    assert cfg["circuit_state"] == "open"
    opened = datetime.now(UTC) - timedelta(seconds=seconds)
    await log_export.save_log_export_config({"circuit_opened_at": opened.isoformat()})


def _open(coll: FakeColl) -> dict | None:
    row = coll.docs.get(KEY)
    return row if row and row["state"] == inbox.OPEN else None


@pytest.mark.asyncio
async def test_open_past_n_minutes_opens_the_row(coll, redis) -> None:
    await _export_on(redis)
    await _open_for(redis, producers.SIEM_DELIVERY_FAILING_AFTER_S + 60)
    assert await producers.sync_siem_delivery_failing() == "failing"
    row = _open(coll)
    assert row is not None, "a SIEM that refuses for minutes must reach the bell"
    assert row["name"] == NAME and row["category"] == "system"
    assert row["title"] == inbox.GUIDANCE[NAME][0] and row["what_to_do"] == inbox.GUIDANCE[NAME][1]
    assert "held" in row["summary"]
    for text in (row["summary"], row["what_to_do"], json.dumps(row.get("labels") or {})):
        assert DEST not in text and "6514" not in text, "the bell never names the destination"


@pytest.mark.asyncio
async def test_a_short_trip_opens_nothing(coll, redis) -> None:
    await _export_on(redis)
    await _open_for(redis, 60)
    assert await producers.sync_siem_delivery_failing() == "tripped"
    assert KEY not in coll.docs


@pytest.mark.asyncio
async def test_closed_resolves_it(coll, redis) -> None:
    await _export_on(redis)
    await _open_for(redis, producers.SIEM_DELIVERY_FAILING_AFTER_S + 60)
    await producers.sync_siem_delivery_failing()
    assert _open(coll)
    await siem_forwarder._close_circuit()
    assert await producers.sync_siem_delivery_failing() == "ok"
    assert coll.docs[KEY]["state"] == inbox.RESOLVED


@pytest.mark.asyncio
async def test_export_off_resolves_it(coll, redis) -> None:
    await _export_on(redis)
    await _open_for(redis, producers.SIEM_DELIVERY_FAILING_AFTER_S + 60)
    await producers.sync_siem_delivery_failing()
    await log_export.save_log_export_config({"enabled": False})
    assert await producers.sync_siem_delivery_failing() == "off"
    assert coll.docs[KEY]["state"] == inbox.RESOLVED


@pytest.mark.asyncio
@pytest.mark.parametrize("opened_at", [None, "", "not a time"])
async def test_an_open_circuit_without_a_readable_start_opens_the_row(coll, redis, opened_at) -> None:
    await _export_on(redis, circuit_state="open", circuit_opened_at=opened_at)
    assert await producers.sync_siem_delivery_failing() == "failing"
    assert _open(coll) is not None


@pytest.mark.asyncio
async def test_redis_down_leaves_the_row_as_it_is(coll, redis, monkeypatch) -> None:
    await _export_on(redis)
    await _open_for(redis, producers.SIEM_DELIVERY_FAILING_AFTER_S + 60)
    await producers.sync_siem_delivery_failing()
    monkeypatch.setattr(database_mod, "redis_client", None)
    assert await producers.sync_siem_delivery_failing() is None
    assert _open(coll) is not None


@pytest.mark.asyncio
async def test_the_leader_checks_run_it(monkeypatch) -> None:
    for name in dir(inbox):
        if name.startswith("sync_") and name not in ("sync_producers", "sync_if_due", "sync_status", "sync_alertmanager"):
            monkeypatch.setattr(inbox, name, AsyncMock(return_value="complete"))
    for name in dir(producers):
        if name.startswith("sync_"):
            monkeypatch.setattr(producers, name, AsyncMock(return_value="ok"))
    monkeypatch.setattr(inbox, "resolve", AsyncMock())
    monkeypatch.setattr(inbox, "_record_checks", AsyncMock())
    producers.sync_siem_delivery_failing.return_value = None
    results = await inbox.sync_producers()
    producers.sync_siem_delivery_failing.assert_awaited_once()
    assert results["siem_delivery"] is False, "cannot tell is a check that did not answer"
    assert inbox.CHECK_LABELS["siem_delivery"]


@pytest.mark.asyncio
async def test_the_row_is_mailed_at_once_and_posted_to_chat(coll, redis) -> None:
    assert preferences.category_for(NAME, "warning") == "system"
    await _export_on(redis)
    await _open_for(redis, producers.SIEM_DELIVERY_FAILING_AFTER_S + 60)
    await producers.sync_siem_delivery_failing()
    item = {**{k: v for k, v in coll.docs[KEY].items() if k != "_id"}, "id": KEY}
    now = datetime.now(UTC) + timedelta(seconds=1)
    prefs = preferences.normalize({"email": "ana@example.com"})
    mails, _ = dispatch.plan("ana", prefs, {"created_at": now - timedelta(hours=1)}, [dict(item)], now, UTC)
    assert [m["idempotency_key"] for m in mails] == [f"imm:ana:{KEY}:1"]
    posts, _ = dispatch.chat_plan(None, [dict(item)], now)
    assert [p["idempotency_key"] for p in posts] == [f"chat:{KEY}:1"]
