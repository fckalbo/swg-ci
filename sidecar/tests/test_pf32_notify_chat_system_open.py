"""W3-PF32: System problems must reach configured chat while Redis is down.

Attempt-24 / DIAG-14: EdgePolicyChangeLag (and CircuitBreakerOpen) were open in the
Mongo inbox, a chat channel was configured, Redis was down, yet notify dispatch never
POSTed /v1/notify. Existing n25c fixtures seed ``__chat__`` with a past ``created_at``;
the live path often has no chat state yet (first tick after the problem is already
open), and ``chat_plan`` then baselines via ``opened < created_at`` and skips the send.
"""

from __future__ import annotations

import copy
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from sidecar.app import database as database_mod
from sidecar.app.notifications import dispatch, preferences
from sidecar.app.notifications import inbox
from sidecar.tests.test_n25c_edge_policy_lag_redis_down import DownRedis
from sidecar.tests.test_n25c_r2_notify_dispatch_redis_down import (
    FakeDB,
    FakeMongoAnchor,
    NOW,
    STARTS_AT,
    TITLE,
    UID,
    INBOX_ID,
    _patch_mail,
)

# Problem opened during the outage, shortly before the first dispatch tick that sees it.
OPENED_AT = NOW - timedelta(seconds=13)


@pytest.fixture
def redis_down(monkeypatch: pytest.MonkeyPatch) -> DownRedis:
    down = DownRedis()
    monkeypatch.setattr(database_mod, "redis_client", down)
    monkeypatch.setattr(database_mod, "background_leader", False)
    return down


@pytest.fixture
def fake_db(monkeypatch: pytest.MonkeyPatch) -> FakeDB:
    db = FakeDB()
    db.set_server_now(NOW)
    monkeypatch.setattr(database_mod, "mongo_collection", FakeMongoAnchor(db))
    return db


def _seed_attempt24_inbox(db: FakeDB, *, with_chat_state: bool = False) -> None:
    """System row open + email prefs; chat channel comes from mail_client mock.

    Deliberately omits ``__chat__`` state unless asked — that is the attempt-24 gap.
    """
    db["notifications_inbox"].docs[INBOX_ID] = {
        "_id": INBOX_ID,
        "source": "alertmanager",
        "name": "EdgePolicyChangeLag",
        "severity": "warning",
        "state": inbox.OPEN,
        "category": "system",
        "title": TITLE,
        "summary": TITLE,
        "count": 1,
        "first_seen": OPENED_AT,
        "opened_at": OPENED_AT,
        "last_seen": OPENED_AT,
    }
    prefs = preferences.normalize(
        {"email": "ops@customer.test", "categories": {"system": {"frequency": "immediate"}}}
    )
    prefs["_id"] = UID
    db[preferences._COLLECTION].docs[UID] = prefs
    # Email planner baseline only (past created_at) so mail is not the focus.
    baseline = {
        "created_at": STARTS_AT - timedelta(days=1),
        "imm": {},
        "imm_at": {},
        "slot": {},
        "hour": {},
    }
    db[dispatch._STATE].docs[UID] = {"_id": UID, **baseline}
    if with_chat_state:
        db[dispatch._STATE].docs[dispatch.CHAT_STATE_ID] = {
            "_id": dispatch.CHAT_STATE_ID,
            **copy.deepcopy(baseline),
        }


@pytest.mark.asyncio
async def test_attempt24_open_system_with_chat_channel_redis_down_sends_once(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DIAG-14 reproduction: open System + chat configured + Redis down + no prior __chat__ state.

    Before the fix this baselines the open row (opened < created_at=now) and sends no chat.
    """
    _seed_attempt24_inbox(fake_db, with_chat_state=False)
    assert dispatch.CHAT_STATE_ID not in fake_db[dispatch._STATE].docs
    sends: list[dict] = []
    _patch_mail(monkeypatch, sends)

    out = await dispatch.dispatch_tick("holder-a", now=NOW)
    assert out is not None
    chat = [s for s in sends if s["channel"] == "chat"]
    assert len(chat) == 1, (
        f"attempt-24: expected one chat notify for open System problem, got {chat!r}"
    )
    assert chat[0]["idempotency_key"] == f"chat:{INBOX_ID}:1"

    # Same open occurrence: no duplicate.
    sends.clear()
    again = await dispatch.dispatch_tick("holder-a", now=NOW + timedelta(seconds=30))
    assert again is not None
    assert [s for s in sends if s["channel"] == "chat"] == []


@pytest.mark.asyncio
async def test_resolve_sends_at_most_once(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_attempt24_inbox(fake_db, with_chat_state=False)
    sends: list[dict] = []
    _patch_mail(monkeypatch, sends)

    opened = await dispatch.dispatch_tick("holder-a", now=NOW)
    assert opened is not None
    assert len([s for s in sends if s["channel"] == "chat"]) == 1

    # Problem clears.
    row = fake_db["notifications_inbox"].docs[INBOX_ID]
    row["state"] = inbox.RESOLVED
    row["resolved_at"] = NOW + timedelta(minutes=2)
    sends.clear()
    cleared = await dispatch.dispatch_tick("holder-a", now=NOW + timedelta(minutes=2))
    assert cleared is not None
    chat_resolve = [s for s in sends if s["channel"] == "chat"]
    assert len(chat_resolve) == 1, f"expected one resolve chat, got {chat_resolve!r}"
    assert chat_resolve[0]["idempotency_key"] == f"chat-resolved:{INBOX_ID}:1"

    sends.clear()
    again = await dispatch.dispatch_tick("holder-a", now=NOW + timedelta(minutes=3))
    assert again is not None
    assert [s for s in sends if s["channel"] == "chat"] == []


@pytest.mark.asyncio
async def test_no_chat_send_without_channel(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_attempt24_inbox(fake_db, with_chat_state=False)
    sends: list[dict] = []

    async def send(**payload: Any) -> dict[str, Any]:
        sends.append({"channel": "mail", **payload})
        return {"status": "sent"}

    async def call(method: str, path: str, **kwargs: Any) -> Any:
        if method == "GET" and path == "/v1/chat":
            return {"channels": []}
        if method == "GET" and path == "/v1/snmp":
            return {"enabled": False}
        raise AssertionError(f"unexpected mail_client.call {method} {path}")

    monkeypatch.setattr("sidecar.app.mail.client.send", send)
    monkeypatch.setattr("sidecar.app.mail.client.call", call)
    monkeypatch.setattr("sidecar.app.mail.client.enabled", lambda: True)

    out = await dispatch.dispatch_tick("holder-a", now=NOW)
    assert out is not None
    assert [s for s in sends if s["channel"] == "chat"] == []
    assert "POST /v1/notify" not in repr(sends)


@pytest.mark.asyncio
async def test_two_dispatchers_one_chat_send(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    _seed_attempt24_inbox(fake_db, with_chat_state=False)
    sends: list[dict] = []
    _patch_mail(monkeypatch, sends)
    gate = asyncio.Event()
    entered = 0
    real_run = dispatch.run_once

    async def slow_run_once(*args, **kwargs):
        nonlocal entered
        entered += 1
        await gate.wait()
        return await real_run(*args, **kwargs)

    monkeypatch.setattr(dispatch, "run_once", slow_run_once)

    t1 = asyncio.create_task(dispatch.dispatch_tick("holder-a", now=NOW))
    for _ in range(50):
        await asyncio.sleep(0)
        if entered >= 1:
            break
    t2 = asyncio.create_task(dispatch.dispatch_tick("holder-b", now=NOW))
    await asyncio.sleep(0)
    gate.set()
    r1, r2 = await asyncio.gather(t1, t2)
    winners = [r for r in (r1, r2) if r is not None]
    losers = [r for r in (r1, r2) if r is None]
    assert len(winners) == 1 and len(losers) == 1
    chat = [s for s in sends if s["channel"] == "chat"]
    assert len(chat) == 1


@pytest.mark.asyncio
async def test_redis_down_still_sends_system_chat(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same as attempt-24 happy path: Redis client failing must not block chat."""
    assert isinstance(database_mod.redis_client, DownRedis)
    _seed_attempt24_inbox(fake_db, with_chat_state=False)
    sends: list[dict] = []
    _patch_mail(monkeypatch, sends)
    out = await dispatch.dispatch_tick("holder-a", now=NOW)
    assert out is not None
    assert len([s for s in sends if s["channel"] == "chat"]) == 1
