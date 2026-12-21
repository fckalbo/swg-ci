"""learner worker + janitor_task."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.workers import learner as learner_mod


@pytest.mark.asyncio
async def test_learner_task_run_suggests_wildcard_dry_run(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify learner task run suggests wildcard dry run."""
    monkeypatch.setattr(config_mod, "LEARNER_THRESHOLD", 3)
    monkeypatch.setattr(config_mod, "LEARNER_WINDOW_MINUTES", 15)
    monkeypatch.setattr(config_mod, "LEARNER_AUTO_MODE", False)
    monkeypatch.setattr(config_mod, "LEARNER_DRY_RUN", True)
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", {"evil.com"})

    urls = ["http://a.evil.com/x", "http://b.evil.com/y", "http://c.evil.com/z"]
    ins = AsyncMock()

    class DB:
        def __getitem__(self, _k):
            return MagicMock(insert_one=ins)

    mc = MagicMock(distinct=AsyncMock(return_value=urls), database=DB())
    monkeypatch.setattr(database_mod, "mongo_collection", mc)

    r = MagicMock()
    r.sismember = AsyncMock(return_value=False)
    r.sadd = AsyncMock()
    r.hset = AsyncMock()
    monkeypatch.setattr(database_mod, "redis_client", r)

    await learner_mod.learner_task_run()
    r.sadd.assert_called()
    ins.assert_called()


@pytest.mark.asyncio
async def test_learner_task_run_auto_approve(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify learner task run auto approve."""
    monkeypatch.setattr(config_mod, "LEARNER_THRESHOLD", 2)
    monkeypatch.setattr(config_mod, "LEARNER_WINDOW_MINUTES", 15)
    monkeypatch.setattr(config_mod, "LEARNER_AUTO_MODE", True)
    monkeypatch.setattr(config_mod, "LEARNER_DRY_RUN", False)
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", {"auto.com"})

    urls = ["http://x.auto.com/", "http://y.auto.com/"]
    ins = AsyncMock()

    class DB:
        def __getitem__(self, _k):
            return MagicMock(insert_one=ins)

    mc = MagicMock(distinct=AsyncMock(return_value=urls), database=DB())
    monkeypatch.setattr(database_mod, "mongo_collection", mc)

    r = MagicMock()
    r.sismember = AsyncMock(return_value=False)
    r.sadd = AsyncMock()
    r.hset = AsyncMock()
    monkeypatch.setattr(database_mod, "redis_client", r)

    await learner_mod.learner_task_run()
    assert r.sadd.await_count >= 2


@pytest.mark.asyncio
async def test_learner_task_run_skips_when_in_blocklist(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify learner task run skips when in blocklist."""
    monkeypatch.setattr(config_mod, "LEARNER_THRESHOLD", 2)
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", {"blk.com"})
    mc = MagicMock(
        distinct=AsyncMock(return_value=["http://a.blk.com", "http://b.blk.com"]),
        database=MagicMock(),
    )
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    r = MagicMock()
    r.sismember = AsyncMock(return_value=True)
    monkeypatch.setattr(database_mod, "redis_client", r)

    await learner_mod.learner_task_run()


@pytest.mark.asyncio
async def test_learner_task_exits_when_not_leader(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify learner task exits when not leader."""
    monkeypatch.setattr(database_mod, "background_leader", False)
    monkeypatch.setattr(database_mod, "sleep_with_leader_check", AsyncMock(return_value=True))

    async def boom():
        raise AssertionError("should not sleep long")

    monkeypatch.setattr(learner_mod, "learner_task_run", boom)
    # learner_task first checks leader before sleep
    await learner_mod.learner_task()


@pytest.mark.asyncio
async def test_janitor_removes_stale_wildcard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify janitor removes stale wildcard."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    calls = {"sleep": 0}

    async def fake_sleep(total, check_interval=5):
        calls["sleep"] += 1
        return calls["sleep"] == 1

    monkeypatch.setattr(database_mod, "sleep_with_leader_check", fake_sleep)

    old = (datetime.now(UTC) - timedelta(days=90)).isoformat()
    r = MagicMock()
    r.smembers = AsyncMock(return_value={"*.stale.com"})
    r.hget = AsyncMock(return_value=old)
    r.srem = AsyncMock()
    r.hdel = AsyncMock()
    monkeypatch.setattr(database_mod, "redis_client", r)

    ins = AsyncMock()

    class DB:
        def __getitem__(self, _k):
            return MagicMock(insert_one=ins)

    monkeypatch.setattr(database_mod, "mongo_collection", MagicMock(database=DB()))

    from sidecar.app.database import WildcardBasesChange

    remove = AsyncMock(return_value=WildcardBasesChange("global", set(), {"stale.com"}))
    monkeypatch.setattr(database_mod, "remove_active_wildcard", remove)

    await learner_mod.janitor_task()
    # Round 2: wildcard, meta and bases go in one transaction (database.remove_active_wildcard).
    remove.assert_awaited_once_with("*.stale.com", tenant_id="global")
    ins.assert_called()


@pytest.mark.asyncio
async def test_janitor_exits_when_sleep_loses_leader(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify janitor exits when sleep loses leader."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(database_mod, "sleep_with_leader_check", AsyncMock(return_value=False))
    await learner_mod.janitor_task()


@pytest.mark.asyncio
async def test_learner_task_run_empty_distinct(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify learner task run empty distinct."""
    mc = MagicMock(distinct=AsyncMock(return_value=[]), database=MagicMock())
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    monkeypatch.setattr(database_mod, "redis_client", MagicMock())
    await learner_mod.learner_task_run()
    mc.distinct.assert_called_once()


@pytest.mark.asyncio
async def test_learner_task_run_distinct_raises(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    """Verify learner task run distinct raises."""
    mc = MagicMock(distinct=AsyncMock(side_effect=RuntimeError("mongo")), database=MagicMock())
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    monkeypatch.setattr(database_mod, "redis_client", MagicMock())
    with caplog.at_level("ERROR"):
        await learner_mod.learner_task_run()
    combined = caplog.text
    assert "mongo" in combined or "[Learner] Error" in combined


@pytest.mark.asyncio
async def test_learner_task_run_skips_already_active_wildcard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify learner task run skips already active wildcard."""
    monkeypatch.setattr(config_mod, "LEARNER_THRESHOLD", 2)
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", {"dup.com"})
    urls = ["http://a.dup.com", "http://b.dup.com"]
    ins = AsyncMock()

    class DB:
        def __getitem__(self, _k):
            return MagicMock(insert_one=ins)

    mc = MagicMock(distinct=AsyncMock(return_value=urls), database=DB())
    monkeypatch.setattr(database_mod, "mongo_collection", mc)

    async def sismember(key: str, member: str) -> bool:
        if "blocklist" in key:
            return False
        if "active_wildcards" in key:
            return member == "*.dup.com"
        return False

    r = MagicMock()
    r.sismember = AsyncMock(side_effect=sismember)
    monkeypatch.setattr(database_mod, "redis_client", r)

    await learner_mod.learner_task_run()
    r.sadd.assert_not_called()
    ins.assert_not_called()


@pytest.mark.parametrize(
    "urls",
    [
        [
            "https://a.googlevideo.com/v1",
            "https://b.googlevideo.com/v2",
            "https://c.googlevideo.com/v3",
        ],
    ],
)
@pytest.mark.asyncio
async def test_learner_task_run_groups_etld_for_preapproved_tld(
    monkeypatch: pytest.MonkeyPatch,
    urls: list[str],
) -> None:
    """Verify learner task run groups etld for preapproved tld."""
    monkeypatch.setattr(config_mod, "LEARNER_THRESHOLD", 3)
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", {"googlevideo.com"})
    monkeypatch.setattr(config_mod, "LEARNER_AUTO_MODE", False)
    monkeypatch.setattr(config_mod, "LEARNER_DRY_RUN", True)
    ins = AsyncMock()

    class DB:
        def __getitem__(self, _k):
            return MagicMock(insert_one=ins)

    mc = MagicMock(distinct=AsyncMock(return_value=urls), database=DB())
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    r = MagicMock(sismember=AsyncMock(return_value=False), sadd=AsyncMock(), hset=AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", r)

    await learner_mod.learner_task_run()
    r.sadd.assert_called()
    ins.assert_called()


@pytest.mark.asyncio
async def test_manual_learner_trigger_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    """Manual trigger sets Redis flag; leader consumes and runs."""
    store: dict[str, str] = {}

    class FakeRedis:
        async def set(self, key, value, ex=None):
            store[key] = value

        async def delete(self, key):
            return 1 if store.pop(key, None) is not None else 0

    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    await learner_mod.request_manual_learner_run()
    assert learner_mod.LEARNER_MANUAL_TRIGGER_KEY in store

    run = AsyncMock()
    monkeypatch.setattr(learner_mod, "learner_task_run", run)
    monkeypatch.setattr(database_mod, "background_leader", True)
    assert await learner_mod.run_manual_learner_if_leader() is True
    run.assert_called_once()
    assert learner_mod.LEARNER_MANUAL_TRIGGER_KEY not in store


@pytest.mark.asyncio
async def test_learner_task_one_schedule_cycle(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify learner task one schedule cycle."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    calls = {"n": 0}

    async def fake_sleep(_total: int, _check_interval: int = 5) -> bool:
        calls["n"] += 1
        return calls["n"] == 1

    monkeypatch.setattr(database_mod, "sleep_with_leader_check", fake_sleep)
    run = AsyncMock()
    monkeypatch.setattr(learner_mod, "learner_task_run", run)
    await learner_mod.learner_task()
    run.assert_called_once()


@pytest.mark.asyncio
async def test_janitor_skips_when_no_wildcard_meta(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify janitor skips when no wildcard meta."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    n = {"s": 0}

    async def fake_sleep(_t: int, _c: int = 5) -> bool:
        n["s"] += 1
        return n["s"] == 1

    monkeypatch.setattr(database_mod, "sleep_with_leader_check", fake_sleep)
    r = MagicMock()
    r.smembers = AsyncMock(return_value={"*.nometa.com"})
    r.hget = AsyncMock(return_value=None)
    r.srem = AsyncMock()
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(database_mod, "mongo_collection", MagicMock(database=MagicMock()))

    await learner_mod.janitor_task()
    r.srem.assert_not_called()


@pytest.mark.asyncio
async def test_janitor_skips_recent_wildcard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify janitor skips recent wildcard."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    n = {"s": 0}

    async def fake_sleep(_t: int, _c: int = 5) -> bool:
        n["s"] += 1
        return n["s"] == 1

    monkeypatch.setattr(database_mod, "sleep_with_leader_check", fake_sleep)
    recent = (datetime.now(UTC) - timedelta(days=10)).isoformat()
    r = MagicMock()
    r.smembers = AsyncMock(return_value={"*.fresh.com"})
    r.hget = AsyncMock(return_value=recent)
    r.srem = AsyncMock()
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(database_mod, "mongo_collection", MagicMock(database=MagicMock()))

    await learner_mod.janitor_task()
    r.srem.assert_not_called()


@pytest.mark.asyncio
async def test_janitor_outer_exception(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    """Verify janitor outer exception."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    n = {"s": 0}

    async def fake_sleep(_t: int, _c: int = 5) -> bool:
        n["s"] += 1
        return n["s"] == 1

    monkeypatch.setattr(database_mod, "sleep_with_leader_check", fake_sleep)
    r = MagicMock()
    r.smembers = AsyncMock(side_effect=RuntimeError("redis down"))
    monkeypatch.setattr(database_mod, "redis_client", r)

    with caplog.at_level("ERROR"):
        await learner_mod.janitor_task()
    out = caplog.text
    assert "Janitor" in out or "redis" in out
