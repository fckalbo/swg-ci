"""Leader lock acquire/renew resilience (Redis transient failures)."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import database as db


@pytest.fixture(autouse=True)
def _reset_shutdown_after_leader_tests():
    yield
    db.reset_shutdown_signal()


@pytest.fixture
def instant_sleep(monkeypatch):
    async def _sleep(_delay: float = 0) -> None:
        return None

    monkeypatch.setattr("sidecar.app.database.asyncio.sleep", _sleep)


@pytest.mark.asyncio
async def test_acquire_succeeds_after_transient_redis_error(instant_sleep, monkeypatch):
    """Verify acquire succeeds after transient redis error."""
    redis = MagicMock()
    calls = {"n": 0}

    async def fake_set(*_a, **_k):
        calls["n"] += 1
        if calls["n"] < 2:
            raise ConnectionError("redis unreachable")
        return True

    redis.set = AsyncMock(side_effect=fake_set)
    monkeypatch.setattr(db, "redis_client", redis)
    assert await db.acquire_background_leader_lock() is True
    assert calls["n"] == 2


@pytest.mark.asyncio
async def test_acquire_raises_after_three_failures(instant_sleep, monkeypatch):
    """Verify acquire raises after three failures."""
    redis = MagicMock()
    redis.set = AsyncMock(side_effect=ConnectionError("down"))
    monkeypatch.setattr(db, "redis_client", redis)
    with pytest.raises(ConnectionError):
        await db.acquire_background_leader_lock()
    assert redis.set.await_count == 3


@pytest.mark.asyncio
async def test_renew_tick_retries_then_succeeds(instant_sleep, monkeypatch):
    """Verify renew tick retries then succeeds."""
    monkeypatch.setattr(db, "background_leader_value", "sidecar-test")
    redis = MagicMock()
    eval_calls = {"n": 0}

    async def fake_eval(*_a, **_k):
        eval_calls["n"] += 1
        if eval_calls["n"] < 2:
            raise ConnectionError("eval failed")
        return 1

    redis.eval = AsyncMock(side_effect=fake_eval)
    monkeypatch.setattr(db, "redis_client", redis)

    assert await db._renew_leader_tick_with_retries() is True
    assert eval_calls["n"] == 2


@pytest.mark.asyncio
async def test_renew_fatal_demotes_increments_counter_and_raises(instant_sleep, monkeypatch):
    """Fatal renew demotes worker and raises; process shutdown is not triggered (A-012)."""
    db.reset_shutdown_signal()
    monkeypatch.setattr(db, "background_leader", True)
    monkeypatch.setattr(db, "background_leader_value", "sidecar-fatal")
    redis = MagicMock()
    redis.eval = AsyncMock(side_effect=ConnectionError("always fail"))
    redis.get = AsyncMock(return_value="sidecar-fatal")
    redis.delete = AsyncMock(return_value=1)
    monkeypatch.setattr(db, "redis_client", redis)

    before = db.swg_leader_lock_renewal_failures_total._value.get()

    with pytest.raises(db.LeaderLockRenewalFailed):
        await db._renew_leader_tick_with_retries()

    assert db.swg_leader_lock_renewal_failures_total._value.get() == before + 1
    assert db.background_leader is False
    assert db.shutdown_event is not None
    assert not db.shutdown_event.is_set()
    assert redis.eval.await_count >= 1


@pytest.mark.asyncio
async def test_release_background_leader_lock_uses_atomic_lua(monkeypatch: pytest.MonkeyPatch) -> None:
    """Release uses Lua compare-and-del with lock token."""
    monkeypatch.setattr(db, "background_leader_value", "pid-a")
    redis = MagicMock()
    redis.eval = AsyncMock(return_value=1)
    monkeypatch.setattr(db, "redis_client", redis)
    await db.release_background_leader_lock()
    redis.eval.assert_awaited_once()
    args = redis.eval.await_args.args
    assert db.config.BACKGROUND_LEADER_LOCK_KEY in args
    assert "pid-a" in args


@pytest.mark.asyncio
async def test_renew_lost_lock_returns_false_without_counter_increment(instant_sleep, monkeypatch):
    """Verify renew lost lock returns false without counter increment."""
    db.reset_shutdown_signal()
    monkeypatch.setattr(db, "background_leader_value", "holder-a")
    redis = MagicMock()
    redis.eval = AsyncMock(return_value=0)
    monkeypatch.setattr(db, "redis_client", redis)

    before = db.swg_leader_lock_renewal_failures_total._value.get()
    assert await db._renew_leader_tick_with_retries() is False
    assert db.swg_leader_lock_renewal_failures_total._value.get() == before


def test_leader_token_unique_per_worker(monkeypatch):
    """preload_app forks every worker from one master: each worker must mint its own token."""
    monkeypatch.setattr(db, "background_leader_value", db.background_leader_value)
    first = db.background_leader_value
    second = db.reset_leader_token()
    assert second != first and db.background_leader_value == second
    import socket

    assert second.startswith(socket.gethostname() + "-")


@pytest.mark.asyncio
async def test_other_replica_release_keeps_leader_lock(monkeypatch):
    """A shutting-down non-leader must not delete the live leader's lock."""
    store = {}

    class FakeRedis:
        async def eval(self, _lua, _n, key, value, *rest):
            if store.get(key) == value:
                del store[key]
                return 1
            return 0

    monkeypatch.setattr(db, "redis_client", FakeRedis())
    leader = db.reset_leader_token()
    store[db.config.BACKGROUND_LEADER_LOCK_KEY] = leader
    db.reset_leader_token()  # another worker / replica
    await db.release_background_leader_lock(swallow_errors=True)
    assert store[db.config.BACKGROUND_LEADER_LOCK_KEY] == leader
