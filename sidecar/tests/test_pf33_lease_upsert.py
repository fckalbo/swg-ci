"""W3-PF33: notify dispatch lease acquire without $expr in upsert filter.

MongoDB 8 rejects ``$expr`` in an upsert predicate (code 224). Acquire must stay
one atomic ``find_one_and_update`` on ``{_id}`` with a pipeline ``$cond`` that
grants only when the holder is self or the lease is missing/expired on ``$$NOW``.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any

import pytest
from pymongo.errors import OperationFailure

from sidecar.app import database as database_mod
from sidecar.app.notifications import dispatch, inbox
from sidecar.tests.test_n25c_edge_policy_lag_redis_down import DownRedis
from sidecar.tests.test_n25c_r2_notify_dispatch_redis_down import (
    FakeDB,
    FakeMongoAnchor,
    NOW,
    _filter_has_expr,
    _patch_mail,
    _seed_lag_row,
)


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


@pytest.mark.asyncio
async def test_fake_coll_raises_224_on_expr_upsert(fake_db: FakeDB) -> None:
    """Honest fake: upsert + $expr (incl. inside $or) → OperationFailure 224."""
    coll = fake_db[dispatch._LEASE_COLL]
    bad = {
        "_id": dispatch._LEASE_ID,
        "$or": [
            {"holder": "x"},
            {"$expr": {"$lte": ["$expires_at", "$$NOW"]}},
        ],
    }
    assert _filter_has_expr(bad) is True
    with pytest.raises(OperationFailure) as ei:
        await coll.find_one_and_update(
            bad,
            [{"$set": {"holder": "x"}}],
            upsert=True,
        )
    assert ei.value.code == 224
    # Fence-style $expr with upsert=False remains allowed.
    assert (
        await coll.find_one_and_update(
            {
                "_id": dispatch._LEASE_ID,
                "holder": "x",
                "$expr": {"$gt": ["$expires_at", "$$NOW"]},
            },
            [{"$set": {"holder": "x"}}],
            upsert=False,
        )
        is None
    )


@pytest.mark.asyncio
async def test_acquire_empty_collection_grants_holder(fake_db: FakeDB) -> None:
    assert fake_db[dispatch._LEASE_COLL].docs == {}
    assert await dispatch.try_hold_dispatch_lease("holder-a") is True
    lease = fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]
    assert lease["holder"] == "holder-a"
    assert lease["expires_at"] == NOW + timedelta(seconds=dispatch.LEASE_TTL_SECONDS)
    assert lease["renewed_at"] == NOW


@pytest.mark.asyncio
async def test_acquire_renew_by_same_holder(fake_db: FakeDB) -> None:
    assert await dispatch.try_hold_dispatch_lease("holder-a") is True
    later = NOW + timedelta(seconds=30)
    fake_db.set_server_now(later)
    assert await dispatch.try_hold_dispatch_lease("holder-a") is True
    lease = fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]
    assert lease["holder"] == "holder-a"
    assert lease["expires_at"] == later + timedelta(seconds=dispatch.LEASE_TTL_SECONDS)
    assert lease["renewed_at"] == later


@pytest.mark.asyncio
async def test_acquire_peer_refused_while_unexpired(fake_db: FakeDB) -> None:
    assert await dispatch.try_hold_dispatch_lease("holder-a") is True
    assert await dispatch.try_hold_dispatch_lease("holder-b") is False
    assert fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]["holder"] == "holder-a"


@pytest.mark.asyncio
async def test_acquire_peer_takeover_after_expiry(fake_db: FakeDB) -> None:
    assert await dispatch.try_hold_dispatch_lease("holder-a") is True
    after = NOW + timedelta(seconds=dispatch.LEASE_TTL_SECONDS + 1)
    fake_db.set_server_now(after)
    assert await dispatch.try_hold_dispatch_lease("holder-b") is True
    assert fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]["holder"] == "holder-b"


@pytest.mark.asyncio
async def test_acquire_two_concurrent_one_holder(fake_db: FakeDB) -> None:
    results = await asyncio.gather(
        dispatch.try_hold_dispatch_lease("holder-a"),
        dispatch.try_hold_dispatch_lease("holder-b"),
    )
    assert sorted(results) == [False, True]
    holder = fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]["holder"]
    assert holder in ("holder-a", "holder-b")
    assert results[0] is (holder == "holder-a")
    assert results[1] is (holder == "holder-b")


@pytest.mark.asyncio
async def test_acquire_now_hook_matches_server_semantics(fake_db: FakeDB) -> None:
    """``now=`` test hook uses the same {_id}+$cond shape (no $expr upsert)."""
    held = NOW + timedelta(seconds=5)
    assert await dispatch.try_hold_dispatch_lease("holder-a", now=held) is True
    assert await dispatch.try_hold_dispatch_lease("holder-b", now=held + timedelta(seconds=1)) is False
    expired = held + timedelta(seconds=dispatch.LEASE_TTL_SECONDS + 1)
    assert await dispatch.try_hold_dispatch_lease("holder-b", now=expired) is True


@pytest.mark.asyncio
async def test_fence_on_expired_lease_refused(fake_db: FakeDB) -> None:
    """Fence must not reclaim an expired lease (upsert=False + $expr is fine)."""
    assert await dispatch.try_hold_dispatch_lease("holder-a") is True
    fake_db.set_server_now(NOW + timedelta(seconds=dispatch.LEASE_TTL_SECONDS + 1))
    with pytest.raises(dispatch._LeaseLost):
        await dispatch._fence_dispatch_lease("holder-a")
    # Doc still shows holder-a (fence did not steal / renew).
    assert fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]["holder"] == "holder-a"


@pytest.mark.asyncio
async def test_redis_down_chat_sends_once(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_lag_row(fake_db)
    sends: list[dict] = []
    _patch_mail(monkeypatch, sends)
    out = await dispatch.dispatch_tick("holder-a", now=NOW)
    assert out is not None and out["sent"] >= 2
    chat = [s for s in sends if s["channel"] == "chat"]
    assert len(chat) == 1
    sends.clear()
    again = await dispatch.dispatch_tick("holder-a", now=NOW + timedelta(seconds=30))
    assert again is not None and again["sent"] == 0
    assert sends == []


@pytest.mark.asyncio
async def test_dispatch_fail_streak_opens_and_clears_crashing_only(
    fake_db: FakeDB, monkeypatch: pytest.MonkeyPatch
) -> None:
    """3 raises → dispatch_crashing opens; mail-fail recovery leaves delivery_failing FIRING;
    clean tick resolves crashing only (does not clear delivery_failing).
    """
    from sidecar.app.notifications import preferences

    monkeypatch.setenv("NOTIFY_DISPATCH_SECONDS", "1")
    calls = {"n": 0}
    real_sleep = asyncio.sleep

    async def fast_sleep(_seconds: float) -> None:
        await real_sleep(0)

    async def boom_then_mail_fail_then_ok(holder: str, now: Any = None) -> dict[str, int] | None:
        calls["n"] += 1
        if calls["n"] <= 3:
            raise RuntimeError("lease explode")
        if calls["n"] == 4:
            crashing = fake_db["notifications_inbox"].docs.get("sidecar:alert.dispatch_crashing")
            assert crashing is not None
            assert crashing["state"] == inbox.OPEN
            assert crashing["name"] == "alert.dispatch_crashing"
            assert crashing["summary"].startswith("Alert sending is failing: RuntimeError")
            assert "http" not in crashing["summary"].lower()
            assert "://" not in crashing["summary"]
            # Mail-failure path (run_once) — must not be clobbered by streak resolve.
            await inbox.upsert_firing(
                "sidecar:alert.delivery_failing",
                source="sidecar",
                name="alert.delivery_failing",
                severity="critical",
                summary="2 notification email(s) could not be sent",
            )
            return {"sent": 0, "failed": 2}
        if calls["n"] == 5:
            if database_mod.shutdown_event is None:
                database_mod.shutdown_event = asyncio.Event()
            database_mod.shutdown_event.set()
            return {"sent": 0, "failed": 0}
        return {"sent": 0, "failed": 0}

    monkeypatch.setattr(dispatch, "dispatch_tick", boom_then_mail_fail_then_ok)
    monkeypatch.setattr(asyncio, "sleep", fast_sleep)
    database_mod.shutdown_event = asyncio.Event()

    await dispatch.notify_dispatch_task()

    crashing = fake_db["notifications_inbox"].docs.get("sidecar:alert.dispatch_crashing")
    delivery = fake_db["notifications_inbox"].docs.get("sidecar:alert.delivery_failing")
    assert crashing is not None
    assert crashing["state"] == inbox.RESOLVED
    assert crashing["summary"].startswith("Alert sending is failing: RuntimeError")
    assert delivery is not None
    assert delivery["state"] == inbox.OPEN
    assert delivery["summary"] == "2 notification email(s) could not be sent"
    # Catalog / guidance parity with delivery_failing (System, critical routing).
    assert preferences.category_for("alert.dispatch_crashing", "critical") == "system"
    assert "alert.dispatch_crashing" in inbox.GUIDANCE
    title, _todo = inbox.GUIDANCE["alert.dispatch_crashing"]
    assert title


@pytest.mark.asyncio
async def test_fail_streak_inbox_exception_does_not_kill_loop(
    fake_db: FakeDB, monkeypatch: pytest.MonkeyPatch
) -> None:
    """upsert_firing / resolve exceptions must not abort notify_dispatch_task."""
    monkeypatch.setenv("NOTIFY_DISPATCH_SECONDS", "1")
    calls = {"n": 0}
    real_sleep = asyncio.sleep

    async def fast_sleep(_seconds: float) -> None:
        await real_sleep(0)

    async def boom_then_ok(holder: str, now: Any = None) -> dict[str, int] | None:
        calls["n"] += 1
        if calls["n"] <= 3:
            raise RuntimeError("still broken")
        if calls["n"] == 4:
            if database_mod.shutdown_event is None:
                database_mod.shutdown_event = asyncio.Event()
            database_mod.shutdown_event.set()
            return {"sent": 0, "failed": 0}
        return {"sent": 0, "failed": 0}

    async def upsert_boom(*_a: Any, **_kw: Any) -> None:
        raise RuntimeError("inbox upsert down")

    async def resolve_boom(_key: str) -> None:
        raise RuntimeError("inbox resolve down")

    monkeypatch.setattr(dispatch, "dispatch_tick", boom_then_ok)
    monkeypatch.setattr(inbox, "upsert_firing", upsert_boom)
    monkeypatch.setattr(inbox, "resolve", resolve_boom)
    monkeypatch.setattr(asyncio, "sleep", fast_sleep)
    database_mod.shutdown_event = asyncio.Event()

    await dispatch.notify_dispatch_task()
    assert calls["n"] == 4


@pytest.mark.asyncio
async def test_acquire_duplicate_key_on_first_insert_returns_false(
    fake_db: FakeDB, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Concurrent first-insert DuplicateKeyError → False (not a crash)."""
    from pymongo.errors import DuplicateKeyError

    coll = fake_db[dispatch._LEASE_COLL]
    raised = {"n": 0}

    async def raise_dup_once(flt: Any, update: Any, **kw: Any) -> Any:
        raised["n"] += 1
        if raised["n"] == 1:
            raise DuplicateKeyError("E11000 duplicate key")
        raise AssertionError("should not retry inside try_hold_dispatch_lease")

    monkeypatch.setattr(coll, "find_one_and_update", raise_dup_once)
    assert await dispatch.try_hold_dispatch_lease("holder-a") is False
    assert raised["n"] == 1


@pytest.mark.asyncio
async def test_acquire_foreign_non_date_expires_at_refused(fake_db: FakeDB) -> None:
    """Corrupt foreign expires_at (string/number) must not grant; null/missing may."""
    coll = fake_db[dispatch._LEASE_COLL]
    # Foreign string — refuse ($$NOW path).
    coll.docs[dispatch._LEASE_ID] = {
        "_id": dispatch._LEASE_ID,
        "holder": "holder-a",
        "expires_at": "not-a-date",
        "renewed_at": NOW,
    }
    assert await dispatch.try_hold_dispatch_lease("holder-b") is False
    assert coll.docs[dispatch._LEASE_ID]["holder"] == "holder-a"

    # Foreign number — refuse.
    coll.docs[dispatch._LEASE_ID]["expires_at"] = 1_700_000_000_000
    assert await dispatch.try_hold_dispatch_lease("holder-b") is False
    assert coll.docs[dispatch._LEASE_ID]["holder"] == "holder-a"

    # Foreign null — grant.
    coll.docs[dispatch._LEASE_ID]["expires_at"] = None
    assert await dispatch.try_hold_dispatch_lease("holder-b") is True
    assert coll.docs[dispatch._LEASE_ID]["holder"] == "holder-b"


@pytest.mark.asyncio
async def test_acquire_foreign_non_date_expires_at_refused_now_hook(fake_db: FakeDB) -> None:
    """Same typed rule on the ``now=`` test hook path."""
    coll = fake_db[dispatch._LEASE_COLL]
    held = NOW + timedelta(seconds=5)
    coll.docs[dispatch._LEASE_ID] = {
        "_id": dispatch._LEASE_ID,
        "holder": "holder-a",
        "expires_at": "corrupt",
        "renewed_at": held,
    }
    assert await dispatch.try_hold_dispatch_lease("holder-b", now=held) is False
    coll.docs[dispatch._LEASE_ID]["expires_at"] = 42
    assert await dispatch.try_hold_dispatch_lease("holder-b", now=held) is False
    coll.docs[dispatch._LEASE_ID]["expires_at"] = None
    assert await dispatch.try_hold_dispatch_lease("holder-b", now=held) is True
    assert coll.docs[dispatch._LEASE_ID]["holder"] == "holder-b"


def test_filter_has_expr_under_and_only() -> None:
    """``_filter_has_expr`` must catch ``$expr`` nested only under ``$and``."""
    assert (
        _filter_has_expr(
            {
                "_id": dispatch._LEASE_ID,
                "$and": [
                    {"holder": "x"},
                    {"$expr": {"$gt": ["$expires_at", "$$NOW"]}},
                ],
            }
        )
        is True
    )
    assert (
        _filter_has_expr(
            {
                "_id": dispatch._LEASE_ID,
                "$and": [{"holder": "x"}, {"expires_at": {"$exists": True}}],
            }
        )
        is False
    )


@pytest.mark.asyncio
async def test_fake_coll_raises_224_on_expr_under_and_upsert(fake_db: FakeDB) -> None:
    coll = fake_db[dispatch._LEASE_COLL]
    bad = {
        "_id": dispatch._LEASE_ID,
        "$and": [
            {"holder": "x"},
            {"$expr": {"$lte": ["$expires_at", "$$NOW"]}},
        ],
    }
    assert _filter_has_expr(bad) is True
    with pytest.raises(OperationFailure) as ei:
        await coll.find_one_and_update(bad, [{"$set": {"holder": "x"}}], upsert=True)
    assert ei.value.code == 224
