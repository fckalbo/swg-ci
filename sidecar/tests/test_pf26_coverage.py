"""W2-PF26 round 2: a change is covered only by a build that read its change number.

Coverage is by monotonic change number (``swg:policy_generation``), never by absence of a
pending marker. Non-covering skips and Redis errors keep the retry loop going.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.edge_policy import hooks
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.notifications import inbox
from sidecar.tests.test_pf26_build_lock import TtlFakeRedis, _drain


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 10)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)
    monkeypatch.setattr(sb, "_SNAPSHOT_BUILD_LOCK_TTL_SECONDS", 1)
    monkeypatch.setattr(sb, "_SNAPSHOT_BUILD_LOCK_RENEW_SECONDS", 0.25, raising=False)
    redis = TtlFakeRedis(allow={"good.test", "example.net"})
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(database_mod, "background_leader_value", "sidecar-test")
    sb._snapshot_lock_holders.clear()
    yield redis, tmp_path
    sb._snapshot_lock_holders.clear()


@pytest.fixture
def fast_hooks(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(hooks, "DEBOUNCE_SECONDS", 0)
    monkeypatch.setattr(hooks, "LOCK_RETRY_SECONDS", 0.05)
    monkeypatch.setattr(hooks, "LOCK_RETRY_MAX_SECONDS", 0.1, raising=False)
    hooks._pending.clear()
    hooks._rerun.clear()
    yield
    for task in list(hooks._pending.values()):
        task.cancel()
    hooks._pending.clear()
    hooks._rerun.clear()


async def _set_generation(redis: TtlFakeRedis, n: int, tenant: str = "global") -> None:
    await redis.set(f"tenant:{tenant}:swg:policy_generation", str(n))


@pytest.mark.asyncio
async def test_inflight_build_that_read_n_minus_1_does_not_cover_change_n(env, fast_hooks, monkeypatch) -> None:
    """A build that read change number N-1 must not cover a change noted at N; waiter rebuilds."""
    redis, policy_dir = env
    await _set_generation(redis, 4)
    # Simulate another worker's in-flight build that already read generation 4.
    read_generation = {"n": 4}
    real_read = sb._read_policy_generation

    async def gated_read(tid: str):
        # First build (the "other worker") sees 4; later builds see the live counter.
        if read_generation["n"] is not None:
            n = read_generation["n"]
            read_generation["n"] = None
            return n
        return await real_read(tid)

    monkeypatch.setattr(sb, "_read_policy_generation", gated_read)

    # Start the in-flight build at N=4; hold it inside run_blocking until the change lands.
    release_compile = asyncio.Event()
    entered_compile = asyncio.Event()
    real_run_blocking = sb.run_blocking

    async def slow_run_blocking(fn, *args, **kwargs):
        entered_compile.set()
        await release_compile.wait()
        return await real_run_blocking(fn, *args, **kwargs)

    monkeypatch.setattr(sb, "run_blocking", slow_run_blocking)

    inflight = asyncio.create_task(sb.build_edge_policy_snapshot("global"))
    await asyncio.wait_for(entered_compile.wait(), timeout=3)

    # Change N=5 while that build is in flight.
    await _set_generation(redis, 5)
    redis.sets["block"].add("example.net")
    await sb.note_pending_list_change("global")
    hooks.schedule_edge_policy_rebuild("global")

    # Let the stale build finish (it read 4). It must not raise covered to 5.
    release_compile.set()
    stale = await inflight
    assert stale.get("skipped") is not True or stale.get("reason") in {
        None,
        "content_unchanged",
    } or not stale.get("skipped")
    covered_after_stale = await sb.read_covered_change_number("global")
    assert covered_after_stale is not None
    assert covered_after_stale < 5, covered_after_stale

    # Restore normal run_blocking so the waiter can publish.
    monkeypatch.setattr(sb, "run_blocking", real_run_blocking)
    await _drain(timeout=8)

    covered = await sb.read_covered_change_number("global")
    assert covered is not None and covered >= 5, covered
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    exact = json.loads((policy_dir / current["files"]["exact"]).read_text(encoding="utf-8"))
    assert "example.net" in exact["block"]
    assert hooks._pending == {}


@pytest.mark.asyncio
async def test_redis_error_while_checking_coverage_keeps_retrying(env, fast_hooks, monkeypatch) -> None:
    """A Redis blip reading covered must not stop the loop; it finishes once Redis answers."""
    redis, _policy_dir = env
    await _set_generation(redis, 3)
    await sb.note_pending_list_change("global")

    reads = {"n": 0}
    real_read = sb.read_covered_change_number

    async def flaky_covered(tid: str = "global"):
        reads["n"] += 1
        if reads["n"] <= 4:
            return None  # Redis error / circuit-open / unreadable
        return await real_read(tid)

    builds = {"n": 0}

    async def fake_build(tid: str):
        builds["n"] += 1
        # Cover only after several coverage-check failures have been observed.
        if builds["n"] >= 3:
            await sb.raise_covered_change_number(tid, 3)
            return {"skipped": True, "reason": "content_unchanged", "version": 1}
        return {"skipped": True, "reason": "snapshot_build_lock_held"}

    monkeypatch.setattr(sb, "read_covered_change_number", flaky_covered)
    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build)
    # hooks imports read_covered at module level after the fix; patch both surfaces.
    if hasattr(hooks, "read_covered_change_number"):
        monkeypatch.setattr(hooks, "read_covered_change_number", flaky_covered)

    hooks.schedule_edge_policy_rebuild("global")
    await _drain(timeout=6)
    assert reads["n"] > 4, reads
    assert builds["n"] >= 3, builds
    assert hooks._pending == {}


@pytest.mark.asyncio
async def test_empty_redis_read_and_overrides_unreadable_keep_retrying(env, fast_hooks, monkeypatch) -> None:
    """Non-covering skips must not end the retry loop."""
    await _set_generation(env[0], 2)
    await sb.note_pending_list_change("global")
    results = [
        {"skipped": True, "reason": "empty_redis_read"},
        {"skipped": True, "reason": "overrides_unreadable"},
        {"skipped": True, "reason": "snapshot_build_lock_held"},
    ]
    calls: list[str] = []

    async def fake_build(tid: str):
        if results:
            r = results.pop(0)
            calls.append(str(r["reason"]))
            return r
        await sb.raise_covered_change_number(tid, 2)
        calls.append("covered")
        return {"skipped": True, "reason": "content_unchanged", "version": 1}

    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build)
    hooks.schedule_edge_policy_rebuild("global")
    await _drain(timeout=6)
    assert "empty_redis_read" in calls
    assert "overrides_unreadable" in calls
    assert "covered" in calls
    assert hooks._pending == {}


@pytest.mark.asyncio
async def test_lock_lost_mid_build_skips_publish_and_leaves_covered_unchanged(env, monkeypatch) -> None:
    """If the lock expires during run_blocking, do not publish and do not raise covered."""
    redis, policy_dir = env
    await _set_generation(redis, 7)
    await sb.raise_covered_change_number("global", 6)
    before = await sb.read_covered_change_number("global")
    assert before == 6

    real_run_blocking = sb.run_blocking

    async def expire_then_compile(fn, *args, **kwargs):
        # Drop the cluster lock as if TTL lapsed while the holder was in CPU/disk work.
        lock_key = "swg:edge_snapshot:build:global"
        await redis.delete(lock_key)
        sb._snapshot_lock_holders.clear()
        return await real_run_blocking(fn, *args, **kwargs)

    monkeypatch.setattr(sb, "run_blocking", expire_then_compile)
    out = await sb.build_edge_policy_snapshot("global")
    assert out.get("skipped") is True
    assert out.get("reason") == "snapshot_build_lock_lost"
    assert not (policy_dir / "current.json").exists()
    after = await sb.read_covered_change_number("global")
    assert after == 6


@pytest.mark.asyncio
async def test_covered_never_decreases(env) -> None:
    await sb.raise_covered_change_number("global", 10)
    await sb.raise_covered_change_number("global", 7)
    assert await sb.read_covered_change_number("global") == 10
    await sb.raise_covered_change_number("global", 12)
    assert await sb.read_covered_change_number("global") == 12


@pytest.mark.asyncio
async def test_lag_gauge_rises_on_tick_without_new_change_events(env, monkeypatch) -> None:
    """Lag must keep advancing on a regular tick while uncovered, then fall to 0 after coverage."""
    clock = {"t": 1_700_000_000.0}
    monkeypatch.setattr(sb.time, "time", lambda: clock["t"])
    await _set_generation(env[0], 1)
    await sb.note_pending_list_change("global")
    await sb.refresh_change_lag_metric("global")
    assert sb.swg_edge_snapshot_change_lag_seconds._value.get() == pytest.approx(0.0, abs=0.01)

    clock["t"] += 30.0
    await sb.refresh_change_lag_metric("global")
    mid = sb.swg_edge_snapshot_change_lag_seconds._value.get()
    assert mid >= 30.0

    # No note/clear — only the tick refreshes — lag must keep rising past 60 s.
    clock["t"] += 35.0
    await sb.refresh_change_lag_metric("global")
    assert sb.swg_edge_snapshot_change_lag_seconds._value.get() >= 60.0

    await sb.raise_covered_change_number("global", 1)
    await sb.refresh_change_lag_metric("global")
    assert sb.swg_edge_snapshot_change_lag_seconds._value.get() == pytest.approx(0.0, abs=0.01)


@pytest.mark.asyncio
async def test_oldest_change_time_keeps_minimum_under_concurrent_notes(env, monkeypatch) -> None:
    """Two concurrent notes must keep the earlier timestamp (atomic min)."""
    redis, _ = env
    clock = {"t": 1_000.0}
    monkeypatch.setattr(sb.time, "time", lambda: clock["t"])

    # First note at t=1000.
    await sb.note_pending_list_change("global")
    key = sb._pending_change_key("global")
    first = float(await redis.get(key))
    assert first == pytest.approx(1000.0)

    # Second note later must not overwrite the older stamp.
    clock["t"] = 1_500.0
    await sb.note_pending_list_change("global")
    second = float(await redis.get(key))
    assert second == pytest.approx(1000.0)

    # Racing writers both seeing "empty" still keep the minimum.
    # Per-task clock so concurrent notes do not clobber each other's "now".
    await redis.delete(key)
    barrier = asyncio.Event()
    stamps: list[float] = []
    task_now: dict[asyncio.Task, float] = {}

    def time_for_task() -> float:
        task = asyncio.current_task()
        if task in task_now:
            return task_now[task]
        return clock["t"]

    monkeypatch.setattr(sb.time, "time", time_for_task)

    async def note_at(t: float) -> None:
        task_now[asyncio.current_task()] = t  # type: ignore[index]
        await barrier.wait()
        await sb.note_pending_list_change("global")
        stamps.append(t)

    t1 = asyncio.create_task(note_at(2_000.0))
    t2 = asyncio.create_task(note_at(2_100.0))
    await asyncio.sleep(0)  # let both reach the barrier
    barrier.set()
    await asyncio.gather(t1, t2)
    kept = float(await redis.get(key))
    assert kept == pytest.approx(min(stamps))


def test_edge_policy_change_lag_has_bell_guidance() -> None:
    """Console notification text for EdgePolicyChangeLag (same shape as EnvoyRestarted)."""
    title, todo = inbox.GUIDANCE["EdgePolicyChangeLag"]
    assert title
    assert todo
    envoy_title, envoy_todo = inbox.GUIDANCE["EnvoyRestarted"]
    assert isinstance(title, type(envoy_title))
    assert isinstance(todo, type(envoy_todo))
