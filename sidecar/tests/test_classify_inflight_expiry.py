"""F-011: a shared classify result expires at its TTL from the moment it was written, and a leader's
failure is never handed to waiters (each runs its own classification once)."""

from __future__ import annotations

import asyncio
import time

import pytest

from sidecar.app import classify_inflight, config
from sidecar.tests.coalesce_fakes import clock_redis, inflight_key, result_key, stored_payload  # noqa: F401

KEY = "global:hot.example:GET:web"
# An ordinary shareable allow (the fast-path allow is never shared since review P3-4).
ALLOW = {"verdict": "allow", "score": 0.1, "channel": "web"}


def _counting(calls: dict[str, int], answer: dict, *, delay: float = 0.0):
    async def fn():
        calls["n"] += 1
        if delay:
            await asyncio.sleep(delay)
        return dict(answer)

    return fn


@pytest.mark.asyncio
async def test_result_read_every_second_still_expires_at_its_ttl(clock_redis) -> None:  # noqa: F811
    ttl = int(config.CLASSIFY_COALESCE_RESULT_TTL_SECONDS)
    calls = {"n": 0}
    fn = _counting(calls, ALLOW)
    materialize = lambda c: c["body"]  # noqa: E731

    await classify_inflight.coalesce_classify(KEY, fn, materialize=materialize)  # written at t=0
    assert calls["n"] == 1
    for second in range(1, ttl):
        clock_redis.advance(1)
        assert (await classify_inflight.coalesce_classify(KEY, fn, materialize=materialize))["verdict"] == "allow"
        assert calls["n"] == 1, f"t={second}s should be a cache hit"

    clock_redis.advance(1)  # t = TTL: gone, however often it was read
    await classify_inflight.coalesce_classify(KEY, fn, materialize=materialize)
    assert calls["n"] == 2


@pytest.mark.asyncio
async def test_waiting_on_a_result_never_extends_it(clock_redis) -> None:  # noqa: F811
    await classify_inflight.coalesce_classify(KEY, _counting({"n": 0}, ALLOW), materialize=lambda c: c["body"])
    clock_redis.advance(3)
    await clock_redis.set(inflight_key(KEY), "1", nx=True, ex=5)  # another sidecar is leading again

    assert await classify_inflight._redis_poll_result(KEY, "global") is not None
    assert clock_redis.ttl_left(result_key(KEY)) == pytest.approx(2)


@pytest.mark.asyncio
async def test_local_waiter_does_not_receive_the_leaders_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "CLASSIFY_REDIS_COALESCE", False)
    classify_inflight._inflight.clear()

    async def leader_fn():
        await asyncio.sleep(0.05)
        raise RuntimeError("triton exploded")

    calls = {"n": 0}
    leader = asyncio.create_task(classify_inflight.coalesce_classify(KEY, leader_fn))
    await asyncio.sleep(0.01)
    waiter = await classify_inflight.coalesce_classify(KEY, _counting(calls, ALLOW))

    assert waiter == ALLOW
    assert calls["n"] == 1  # its own classification, once
    with pytest.raises(RuntimeError, match="triton exploded"):
        await leader


@pytest.mark.asyncio
async def test_waiter_runs_its_own_classification_once_and_keeps_its_own_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "CLASSIFY_REDIS_COALESCE", False)
    classify_inflight._inflight.clear()
    calls = {"n": 0}

    async def leader_fn():
        await asyncio.sleep(0.05)
        raise RuntimeError("leader failure")

    async def waiter_fn():
        calls["n"] += 1
        raise ValueError("waiter's own failure")

    leader = asyncio.create_task(classify_inflight.coalesce_classify(KEY, leader_fn))
    await asyncio.sleep(0.01)
    with pytest.raises(ValueError, match="waiter's own failure"):
        await classify_inflight.coalesce_classify(KEY, waiter_fn)
    assert calls["n"] == 1
    with pytest.raises(RuntimeError):
        await leader


@pytest.mark.asyncio
async def test_redis_leader_failure_is_not_published(clock_redis) -> None:  # noqa: F811
    async def fn():
        raise RuntimeError("triton exploded")

    with pytest.raises(RuntimeError):
        await classify_inflight.coalesce_classify(KEY, fn, materialize=lambda c: c["body"])

    assert stored_payload(clock_redis, KEY) is None
    assert result_key(KEY) not in clock_redis.writes
    assert await clock_redis.exists(inflight_key(KEY)) == 0  # lock released


@pytest.mark.asyncio
async def test_redis_waiter_stops_waiting_when_the_leader_releases_without_a_result(
    clock_redis, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """Another sidecar leads, fails and releases its lock: the waiter runs its own classification
    right away, bounded by that lock, not after the whole wait timeout."""
    monkeypatch.setattr(config, "CLASSIFY_COALESCE_WAIT_TIMEOUT_SECONDS", 3.0)
    await clock_redis.set(inflight_key(KEY), "1", nx=True, ex=5)
    calls = {"n": 0}
    waiter = asyncio.create_task(
        classify_inflight.coalesce_classify(KEY, _counting(calls, ALLOW), materialize=lambda c: c["body"])
    )
    await asyncio.sleep(0.05)
    assert calls["n"] == 0  # still waiting on the other sidecar
    started = time.monotonic()
    await clock_redis.delete(inflight_key(KEY))  # its leader failed: lock gone, nothing published

    result = await waiter
    assert result["verdict"] == "allow"
    assert calls["n"] == 1
    assert time.monotonic() - started < 1.0
