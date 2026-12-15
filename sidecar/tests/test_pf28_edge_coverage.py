"""W2-PF28: proof attempt 11 findings N22-N25 on the edge snapshot path.

- N22: a Redis error inside a build ended the per-worker waiter; a change whose worker died
  waited for the next change or the leader's 600 s rebuild (192 s on the box).
- N23: category blocks never reached the proxy on Lite: the builder checked a signed
  licence payload while the category routes pass on the edition's entitlements.
- N24: after a dead lock holder a new block took 17.5-20.7 s (bound 15 s): the 10 s lock
  TTL and 5 s backoff ceiling were sized without the ~7 s build.
- N25: the change-lag gauge read one "oldest uncovered" stamp from Redis: frozen during a
  Redis outage, and inflated by a stream of changes each covered in about 10 s.

W4-T1: N22b tests arm faulthandler (dump_traceback_later / pytest faulthandler_timeout
mechanism) at FAULTHANDLER_TIMEOUT_SEC so a hang dumps stacks inside the outer gate budget.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import time
import types
from pathlib import Path

import pytest
import redis.exceptions

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.categories import service as category_service
from sidecar.app.edge_policy import hooks
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.licensing import guard
from sidecar.app.licensing import store as license_store
from sidecar.app.licensing.schema import Feature, LicenseContext, LicensePayload, LicenseStatus
from sidecar.app.workers import edge_policy_snapshot as edge_worker
from sidecar.tests import faulthandler_hang as _fh
from sidecar.tests.test_pf23_override_suffix_roundtrip import rust_lookup_l1
from sidecar.tests.test_pf26_build_lock import TtlFakeRedis, _drain

# W4-T1: N22b under load hung ~1/15 without a dump; 90s is above normal N22b bounds (~15s).
FAULTHANDLER_TIMEOUT_SEC = 90


@pytest.fixture(autouse=True)
def _w4_t1_faulthandler():
    with _fh.armed(FAULTHANDLER_TIMEOUT_SEC):
        yield


@pytest.fixture(autouse=True)
def _n22b_isolate_pending():
    """W4-T1 isolation: clear leftover edge-policy debounce tasks between tests (sync; no product asserts)."""
    yield
    pending = list(getattr(hooks, "_pending", {}).values())
    for task in pending:
        if task is not None and not task.done():
            task.cancel()
    if hasattr(hooks, "_pending"):
        hooks._pending.clear()
    if hasattr(hooks, "_rerun"):
        hooks._rerun.clear()

_LOCK_KEY = "swg:edge_snapshot:build:global"
_GEN_KEY = "tenant:global:swg:policy_generation"


class OutageRedis(TtlFakeRedis):
    """TtlFakeRedis that can be stopped (every command raises ConnectionError) and holds sets."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.down = False
        self.fail_sscan = 0

    def __getattribute__(self, name):
        attr = super().__getattribute__(name)
        if name.startswith("_") or name in {"down", "fail_sscan", "sets", "kv", "zsets", "hashes", "expiry"}:
            return attr
        if super().__getattribute__("down") and callable(attr):

            async def _refused(*_a, **_k):
                raise redis.exceptions.ConnectionError("Error 111 connecting to redis:6379. Connection refused.")

            return _refused
        return attr

    async def sscan(self, key, cursor=0, count=1000):
        if self.fail_sscan > 0:
            self.fail_sscan -= 1
            # The traceback of attempt 11 (``_load_domain_sets`` -> SSCAN) mid-build.
            raise redis.exceptions.ConnectionError("Connection closed by server.")
        return await super().sscan(key, cursor=cursor, count=count)

    async def sadd(self, key, *members):
        s = self._set_for(key)
        before = len(s)
        s.update(str(m) for m in members)
        return len(s) - before

    async def srem(self, key, *members):
        s = self._set_for(key)
        n = 0
        for m in members:
            if str(m) in s:
                s.discard(str(m))
                n += 1
        return n


@pytest.fixture
def breaker_closed():
    """Injected ConnectionErrors must not leave the shared Redis breaker open for later tests."""
    from sidecar.app.redis_call import circuit_breaker

    def _close():
        circuit_breaker._set_state(circuit_breaker.CLOSED)
        circuit_breaker.failure_count = 0
        circuit_breaker.last_failure_time = 0.0
        circuit_breaker.open_until = 0.0

    _close()
    yield _close
    _close()


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, breaker_closed):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 10)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)
    monkeypatch.setattr(config_mod, "CDN_DEDICATED_SUFFIXES", set())
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", set())
    monkeypatch.setattr(config_mod, "CDN_SHARED_SUFFIXES", set())
    monkeypatch.setattr(sb, "_SNAPSHOT_BUILD_LOCK_TTL_SECONDS", 1)
    monkeypatch.setattr(sb, "_SNAPSHOT_BUILD_LOCK_RENEW_SECONDS", 0.25, raising=False)
    redis_fake = OutageRedis(allow={"good.test", "example.net"})
    monkeypatch.setattr(database_mod, "redis_client", redis_fake)
    monkeypatch.setattr(database_mod, "background_leader_value", "sidecar-test")
    sb._snapshot_lock_holders.clear()
    # Module-level asyncio.Lock must be reborn for this test's event loop.
    sb._rebuild_lock = asyncio.Lock()
    getattr(sb, "_lag_oldest_uncovered", {}).clear()
    getattr(sb, "_lag_first_seen_behind", {}).clear()
    getattr(sb, "_covering_local_holders", {}).clear()
    getattr(sb, "_covering_local_expiry", {}).clear()
    yield redis_fake, tmp_path
    sb._snapshot_lock_holders.clear()
    getattr(sb, "_lag_oldest_uncovered", {}).clear()
    getattr(sb, "_lag_first_seen_behind", {}).clear()
    getattr(sb, "_covering_local_holders", {}).clear()
    getattr(sb, "_covering_local_expiry", {}).clear()


@pytest.fixture
def fast_hooks(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(hooks, "DEBOUNCE_SECONDS", 0)
    monkeypatch.setattr(hooks, "LOCK_RETRY_SECONDS", 0.05)
    monkeypatch.setattr(hooks, "LOCK_RETRY_MAX_SECONDS", 0.1, raising=False)
    hooks._pending.clear()
    hooks._rerun.clear()
    getattr(hooks, "_periodic_build_covers_through", {}).clear()
    yield
    for task in list(hooks._pending.values()):
        task.cancel()
    hooks._pending.clear()
    hooks._rerun.clear()
    getattr(hooks, "_periodic_build_covers_through", {}).clear()


def _exact(policy_dir: Path) -> dict:
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    return json.loads((policy_dir / current["files"]["exact"]).read_text(encoding="utf-8"))


def _lag() -> float:
    return float(sb.swg_edge_snapshot_change_lag_seconds._value.get())


# ---------------------------------------------------------------------------
# N22 (a): a build that raises must not end the waiter
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_n22a_build_error_keeps_waiter_alive_and_covers_after_error_clears(
    env, fast_hooks, caplog
) -> None:
    """Attempt 11 2a: SSCAN raised inside the build; the waiter ended. It must keep going."""
    redis_fake, policy_dir = env
    await redis_fake.set(_GEN_KEY, "3")
    redis_fake.sets["block"].add("example.net")
    redis_fake.fail_sscan = 2  # two builds raise mid-read, then Redis answers again

    with caplog.at_level("WARNING"):
        hooks.schedule_edge_policy_rebuild("global")
        await _drain(timeout=6)

    assert redis_fake.fail_sscan == 0, "the injected errors must have been hit"
    covered = await sb.read_covered_change_number("global")
    assert covered is not None and covered >= 3, covered
    assert "example.net" in _exact(policy_dir)["block"]
    assert "Debounced edge policy rebuild failed" not in caplog.text
    assert hooks._pending == {}


# ---------------------------------------------------------------------------
# N22 (b): the leader's tick covers a change whose worker disappeared
# ---------------------------------------------------------------------------


async def _start_leader_task(monkeypatch, tick: float) -> asyncio.Task:
    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_SECONDS", 600)
    monkeypatch.setattr(edge_worker, "_LAG_REFRESH_SECONDS", tick)

    async def _sleep_as_leader(total, check_interval_seconds=5):
        await asyncio.sleep(total)
        return True

    monkeypatch.setattr(database_mod, "sleep_with_leader_check", _sleep_as_leader)
    return asyncio.create_task(edge_worker.edge_policy_snapshot_task())


async def _wait_covered(n: int, timeout: float) -> float | None:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        covered = await sb.read_covered_change_number("global")
        if covered is not None and covered >= n:
            return time.monotonic() - t0
        await asyncio.sleep(0.02)
    return None


@pytest.mark.asyncio
@pytest.mark.parametrize("dead_holder_left_lock", [False, True])
async def test_n22b_change_of_vanished_worker_is_covered_by_leader_tick(
    env, fast_hooks, monkeypatch, dead_holder_left_lock
) -> None:
    """Attempt 11 2b run 5: the worker that noted gen 59 was killed; nothing covered it for 192 s."""
    redis_fake, policy_dir = env
    tick = 0.2
    await redis_fake.set(_GEN_KEY, "1")
    task = await _start_leader_task(monkeypatch, tick)
    try:
        # The leader's start-up build covers what exists before the orphan.
        assert await _wait_covered(1, timeout=5) is not None

        # Another worker accepts a block (gen 2), notes it, then dies: no waiter anywhere.
        redis_fake.sets["block"].add("example.net")
        await redis_fake.incr(_GEN_KEY)
        await sb.note_pending_list_change("global")
        if dead_holder_left_lock:
            await redis_fake.set(_LOCK_KEY, "dead-worker:42", ex=sb._SNAPSHOT_BUILD_LOCK_TTL_SECONDS)
        assert hooks._pending == {}

        bound = tick + (sb._SNAPSHOT_BUILD_LOCK_TTL_SECONDS if dead_holder_left_lock else 0) + 1.5
        elapsed = await _wait_covered(2, timeout=bound + 1.0)
        assert elapsed is not None, "orphaned change never covered by the leader tick"
        assert elapsed <= bound, (elapsed, bound)
        assert "example.net" in _exact(policy_dir)["block"]
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await _drain(timeout=1)


@pytest.mark.asyncio
async def test_n22b_leader_tick_adds_no_build_when_nothing_is_pending(env, fast_hooks, monkeypatch) -> None:
    """No new periodic load: with ``covered`` at the change number the tick starts no build."""
    redis_fake, _ = env
    await redis_fake.set(_GEN_KEY, "4")
    builds: list[str] = []
    real_build = sb.build_edge_policy_snapshot

    async def counting_build(tid: str = "global"):
        builds.append(tid)
        return await real_build(tid)

    monkeypatch.setattr(edge_worker, "build_edge_policy_snapshot", counting_build)
    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", counting_build)
    task = await _start_leader_task(monkeypatch, 0.1)
    try:
        assert await _wait_covered(4, timeout=5) is not None
        settled = len(builds)
        await asyncio.sleep(1.0)  # about ten ticks
        assert len(builds) == settled, builds
        assert hooks._pending == {}
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


@pytest.mark.asyncio
async def test_covering_at_latest_generation_leaves_no_pending_debounce(
    env, fast_hooks, monkeypatch
) -> None:
    """After coverage reaches latest, ``_schedule_rebuild_if_generation_moved`` must not debounce.

    pf15-category gate: a lagging build whose start-gen is behind ``latest`` still must not
    start ``edge_policy_debounce`` when a concurrent covering tick already raised ``covered``
    to ``latest`` (otherwise ``hooks._pending`` stays populated after n22b-style cover).
    """
    redis_fake, _ = env
    # Long debounce so a mistaken schedule is still visible as a live pending task.
    monkeypatch.setattr(hooks, "DEBOUNCE_SECONDS", 60.0)
    await redis_fake.set(_GEN_KEY, "2")
    await sb.raise_covered_change_number("global", 2)
    assert await sb.read_covered_change_number("global") == 2
    assert hooks._pending == {}

    # Lagging build covered only start-gen 1; latest is 2 but already covered.
    await sb._schedule_rebuild_if_generation_moved("global", 1)
    await asyncio.sleep(0)
    pending = hooks._pending.get("global")
    assert pending is None, (
        "covering at latest must not leave edge_policy_debounce pending; "
        f"got {pending.get_name() if pending is not None else pending}"
    )
    assert hooks._rerun == set()

    # Stable covering build at latest also schedules nothing.
    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out
    await asyncio.sleep(0)
    assert await sb.read_covered_change_number("global") == 2
    assert hooks._pending == {}
    assert hooks._rerun == set()


@pytest.mark.asyncio
async def test_incr_right_after_covered_publish_leaves_no_pending_debounce(
    env, fast_hooks, monkeypatch
) -> None:
    """N22b race: INCR gen immediately after covered is published must leave no debounce.

    On ``d052b42d`` both ``build_edge_policy_snapshot`` sites raised covered then scheduled.
    A waiter (or n22b after ``_wait_covered``) that INCRs ``swg:policy_generation`` in the
    window between those calls makes ``_schedule_rebuild_if_generation_moved`` see
    ``latest > start-gen`` with ``covered`` still behind, leaving ``edge_policy_debounce``.
    Schedule-before-raise closes that window: the move check runs while gen is still the
    start-gen. Covers the ``content_unchanged`` site then the publish site.
    """
    redis_fake, _ = env
    # Long debounce so a mistaken schedule stays visible as a live pending task.
    monkeypatch.setattr(hooks, "DEBOUNCE_SECONDS", 60.0)
    await redis_fake.set(_GEN_KEY, "1")
    real_raise = sb.raise_covered_change_number

    async def raise_then_incr_like_waiter(tid, change_number):
        out = await real_raise(tid, change_number)
        # Deterministic race: wake as soon as covered is published and bump gen.
        await redis_fake.incr(_GEN_KEY)
        return out

    # Seed a live snapshot without the race wrapper so the next build can be
    # content_unchanged (same hash + same policy_generation on disk).
    seed = await sb.build_edge_policy_snapshot("global")
    assert not seed.get("skipped"), seed
    assert await sb.read_covered_change_number("global") == 1
    assert await sb.read_change_number("global") == 1

    monkeypatch.setattr(sb, "raise_covered_change_number", raise_then_incr_like_waiter)
    hooks._pending.clear()
    hooks._rerun.clear()

    # content_unchanged path (same lists, same generation as the seed snapshot).
    out_cu = await sb.build_edge_policy_snapshot("global")
    assert out_cu.get("skipped") and out_cu.get("reason") == "content_unchanged", out_cu
    await asyncio.sleep(0)
    assert await sb.read_covered_change_number("global") == 1
    assert await sb.read_change_number("global") == 2
    pending_cu = hooks._pending.get("global")
    assert pending_cu is None, (
        "content_unchanged: INCR after covered must not leave edge_policy_debounce; "
        f"got {pending_cu.get_name() if pending_cu is not None else pending_cu}"
    )
    assert hooks._rerun == set()

    # Publish path: list change forces a new version at the post-INCR generation.
    redis_fake.sets.setdefault("block", set()).add("race-publish.example")
    hooks._pending.clear()
    hooks._rerun.clear()
    out_pub = await sb.build_edge_policy_snapshot("global")
    assert not out_pub.get("skipped"), out_pub
    await asyncio.sleep(0)
    assert await sb.read_covered_change_number("global") == 2
    assert await sb.read_change_number("global") == 3
    pending_pub = hooks._pending.get("global")
    assert pending_pub is None, (
        "publish: INCR after covered must not leave edge_policy_debounce; "
        f"got {pending_pub.get_name() if pending_pub is not None else pending_pub}"
    )
    assert hooks._rerun == set()


@pytest.mark.asyncio
async def test_generation_moved_during_build_still_schedules_covering_rebuild(
    env, fast_hooks, monkeypatch
) -> None:
    """A write that lands during the build must still queue a covering rebuild.

    Schedule-before-raise must keep the "only when a newer change is really uncovered"
    behaviour: if ``swg:policy_generation`` moves after the start-gen read and before the
    end-of-build check, the build schedules; covered is raised only to the start-gen.
    """
    redis_fake, _ = env
    monkeypatch.setattr(hooks, "DEBOUNCE_SECONDS", 60.0)
    await redis_fake.set(_GEN_KEY, "1")
    real_read = sb._read_policy_generation
    calls = {"n": 0}

    async def read_then_bump(tenant_id: str = "global"):
        gen = await real_read(tenant_id)
        calls["n"] += 1
        if calls["n"] == 1:
            await redis_fake.incr(_GEN_KEY)
        return gen

    monkeypatch.setattr(sb, "_read_policy_generation", read_then_bump)
    hooks._pending.clear()
    hooks._rerun.clear()

    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out
    await asyncio.sleep(0)
    assert await sb.read_covered_change_number("global") == 1
    assert await sb.read_change_number("global") == 2
    pending = hooks._pending.get("global")
    assert pending is not None, "gen moved during build must schedule a covering rebuild"
    assert pending.get_name() == "edge_policy_debounce:global"
    # Cancel so fixture teardown is clean.
    pending.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await pending


@pytest.mark.asyncio
async def test_overlapping_builds_skip_schedule_when_peer_already_covered_start_gen(
    env, fast_hooks, monkeypatch
) -> None:
    """Two overlapping builds both read start-gen 1; only the watermark advancer may schedule.

    Goblin-vendor / full-suite N22b[False] flake: build 1 raises ``covered=1``, the test
    INCRs gen, then build 2 (still holding start-gen 1) checks and must **not** schedule.
    ``covered_now >= start-gen`` means another build already covered our watermark; the
    leader ``cover_if_behind`` tick is the backstop (what N22b asserts).
    """
    redis_fake, _ = env
    monkeypatch.setattr(hooks, "DEBOUNCE_SECONDS", 60.0)
    await redis_fake.set(_GEN_KEY, "1")
    hooks._pending.clear()
    hooks._rerun.clear()

    # Build 1 (start-gen 1): gen has not moved → no schedule, then raise covered=1.
    await sb._schedule_rebuild_if_generation_moved("global", 1)
    await sb.raise_covered_change_number("global", 1)
    assert await sb.read_covered_change_number("global") == 1
    assert hooks._pending == {}

    # Concurrent writer / n22b waiter bumps gen while build 2 is still finishing.
    await redis_fake.incr(_GEN_KEY)
    assert await sb.read_change_number("global") == 2

    # Build 2 (same start-gen 1): peer already covered our start-gen → skip schedule.
    await sb._schedule_rebuild_if_generation_moved("global", 1)
    await asyncio.sleep(0)
    pending = hooks._pending.get("global")
    assert pending is None, (
        "overlapping build whose start-gen is already covered must not leave "
        f"edge_policy_debounce; got {pending.get_name() if pending is not None else pending}"
    )
    assert hooks._rerun == set()
    # Uncovered gen 2 remains for the leader tick (N22b), not a debounce from build 2.
    assert await sb.read_covered_change_number("global") == 1
    assert await sb.read_change_number("global") == 2


# ---------------------------------------------------------------------------
# pf18-E: leader must not cover-wait for a change its own in-flight periodic covers
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pf18e_startup_periodic_build_creates_no_waiter_for_own_gen(
    env, fast_hooks, monkeypatch
) -> None:
    """Leader start-up with gen 1: no covering waiter while the periodic build covers 1.

    N22b flake: first tick races the start-up build and logs
    ``change 1 not covered (covered=0); leader starts a covering rebuild``.
    """
    redis_fake, _ = env
    tick = 0.15
    await redis_fake.set(_GEN_KEY, "1")
    build_started = asyncio.Event()
    release_build = asyncio.Event()
    real_once = edge_worker.run_edge_policy_snapshot_once

    async def held_once(tenant_id: str = "global"):
        build_started.set()
        await release_build.wait()
        return await real_once(tenant_id)

    monkeypatch.setattr(edge_worker, "run_edge_policy_snapshot_once", held_once)
    monkeypatch.setattr(hooks, "DEBOUNCE_SECONDS", 60.0)
    task = await _start_leader_task(monkeypatch, tick)
    try:
        await asyncio.wait_for(build_started.wait(), timeout=5)
        # Several coverage ticks while the periodic build (covering gen 1) is in flight.
        await asyncio.sleep(tick * 4 + 0.05)
        assert hooks._pending == {}, (
            "leader must not start a covering waiter for a change its own in-flight "
            f"periodic build already covers; pending={list(hooks._pending)}"
        )
        assert await sb.read_covered_change_number("global") in (None, 0)
        release_build.set()
        assert await _wait_covered(1, timeout=5) is not None
        assert hooks._pending == {}
    finally:
        release_build.set()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await _drain(timeout=1)


@pytest.mark.asyncio
async def test_pf18e_orphan_above_g_gets_waiter_within_one_tick(
    env, fast_hooks, monkeypatch
) -> None:
    """Orphan G+1 noted mid-build still gets a covering waiter within one tick (P2 15 s)."""
    redis_fake, _ = env
    tick = 0.2
    # Already caught up so the start-up race is not under test; G is 1 for this periodic.
    await redis_fake.set(_GEN_KEY, "1")
    await sb.raise_covered_change_number("global", 1)
    build_started = asyncio.Event()
    release_build = asyncio.Event()
    real_once = edge_worker.run_edge_policy_snapshot_once

    async def held_once(tenant_id: str = "global"):
        build_started.set()
        await release_build.wait()
        return await real_once(tenant_id)

    monkeypatch.setattr(edge_worker, "run_edge_policy_snapshot_once", held_once)
    monkeypatch.setattr(hooks, "DEBOUNCE_SECONDS", 60.0)
    task = await _start_leader_task(monkeypatch, tick)
    try:
        await asyncio.wait_for(build_started.wait(), timeout=5)
        assert hooks._pending == {}
        # Orphan: another worker notes gen 2 and dies (no local waiter).
        redis_fake.sets["block"].add("example.net")
        await redis_fake.incr(_GEN_KEY)
        await sb.note_pending_list_change("global")
        assert await sb.read_change_number("global") == 2
        assert hooks._pending == {}

        deadline = time.monotonic() + tick + 0.5
        while time.monotonic() < deadline and not hooks._pending:
            await asyncio.sleep(0.02)
        pending = hooks._pending.get("global")
        assert pending is not None, (
            "orphan G+1 noted mid-build must get a covering waiter within one tick"
        )
        assert pending.get_name() == "edge_policy_debounce:global"
    finally:
        release_build.set()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await _drain(timeout=1)


@pytest.mark.asyncio
async def test_pf18e_failed_periodic_build_starts_covering_waiter_on_next_tick(
    env, fast_hooks, monkeypatch
) -> None:
    """Failed periodic build → covering waiter on the immediate next tick (never wait 600 s)."""
    redis_fake, policy_dir = env
    tick = 0.15
    await redis_fake.set(_GEN_KEY, "1")
    redis_fake.sets["block"].add("example.net")
    fail_once = {"n": 0}

    async def boom_once(tenant_id: str = "global"):
        fail_once["n"] += 1
        if fail_once["n"] == 1:
            raise RuntimeError("injected periodic build failure")
        return await sb.build_edge_policy_snapshot(tenant_id)

    monkeypatch.setattr(edge_worker, "run_edge_policy_snapshot_once", boom_once)
    # Long periodic interval so coverage after failure cannot wait for the next rebuild.
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_SECONDS", 600)
    task = await _start_leader_task(monkeypatch, tick)
    try:
        # Waiter (or covering path) must cover gen 1 well under the 600 s interval.
        elapsed = await _wait_covered(1, timeout=tick + 2.5)
        assert elapsed is not None, (
            "failed periodic build must start a covering waiter on the next tick; "
            f"covered={await sb.read_covered_change_number('global')} fail_calls={fail_once['n']}"
        )
        assert fail_once["n"] >= 1
        assert "example.net" in _exact(policy_dir)["block"]
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await _drain(timeout=1)


# ---------------------------------------------------------------------------
# N24: dead-holder recovery within 15 s with a 7 s build (product constants)
# ---------------------------------------------------------------------------

# Measured on the box in attempt 11 (2b): 6.7-7.3 s per full build. Use the slowest.
_BOX_BUILD_SECONDS = 7.3


@pytest.mark.asyncio
async def test_n24_change_right_after_dead_holder_is_covered_within_15s(monkeypatch) -> None:
    """Simulated clock, product TTL / debounce / backoff: every death phase covers within 15 s.

    The holder dies at t=0 having just renewed (worst case: the lock lives one full TTL) or at any
    point in its renewal cycle; the change is accepted at t=0 on another worker. The waiter's
    sleeps advance a fake clock; a build attempt is "lock held" until the lock expires, then
    takes ``_BOX_BUILD_SECONDS``.
    """
    ttl = float(sb._SNAPSHOT_BUILD_LOCK_TTL_SECONDS)
    real_sleep = asyncio.sleep
    state = {"t": 0.0, "covered": 0, "lock_free_at": 0.0}

    async def fake_sleep(delay):
        state["t"] += max(0.0, float(delay))
        await real_sleep(0)

    async def fake_build(tid):
        if state["t"] < state["lock_free_at"]:
            return {"skipped": True, "reason": "snapshot_build_lock_held"}
        state["t"] += _BOX_BUILD_SECONDS
        state["covered"] = 1
        return {"version": 1}

    async def change_number(tid="global"):
        return 1

    async def covered(tid="global"):
        return state["covered"]

    async def noop(tid="global"):
        return None

    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(hooks, "asyncio", types.SimpleNamespace(sleep=fake_sleep, CancelledError=asyncio.CancelledError))
    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build)
    monkeypatch.setattr(hooks, "read_change_number", change_number)
    monkeypatch.setattr(hooks, "read_covered_change_number", covered)
    monkeypatch.setattr(hooks, "note_pending_list_change", noop)
    monkeypatch.setattr(hooks, "refresh_change_lag_metric", noop)
    hooks._pending.clear()
    hooks._rerun.clear()

    worst = (0.0, 0.0)
    steps = int(ttl * 20)
    for i in range(steps + 1):
        remaining = ttl * i / steps
        state.update(t=0.0, covered=0, lock_free_at=remaining)
        hooks.schedule_edge_policy_rebuild("global")
        await asyncio.wait_for(hooks._pending["global"], timeout=5)
        assert state["covered"] == 1
        if state["t"] > worst[0]:
            worst = (state["t"], remaining)

    bound = ttl + float(hooks.LOCK_RETRY_MAX_SECONDS) + _BOX_BUILD_SECONDS
    assert worst[0] <= bound + 1e-6, (worst, bound)
    assert worst[0] <= 15.0, f"covered {worst[0]:.2f} s after the change (lock left {worst[1]:.2f} s)"


@pytest.mark.asyncio
async def test_n24_renewal_keeps_a_live_7s_build_lock_with_product_constants(monkeypatch) -> None:
    """The shorter TTL must still hold for a live build of the box's length (real time)."""
    redis_fake = TtlFakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis_fake)
    monkeypatch.setattr(database_mod, "background_leader_value", "sidecar-test")
    sb._snapshot_lock_holders.clear()
    assert sb._SNAPSHOT_BUILD_LOCK_RENEW_SECONDS < sb._SNAPSHOT_BUILD_LOCK_TTL_SECONDS / 2
    assert await sb._acquire_snapshot_build_lock("global")
    holder = sb._snapshot_lock_holders["global"]
    stop = asyncio.Event()
    renew = asyncio.create_task(sb._renew_snapshot_build_lock_loop("global", stop))
    try:
        t0 = time.monotonic()
        while time.monotonic() - t0 < _BOX_BUILD_SECONDS:
            assert await redis_fake.get(_LOCK_KEY) == holder
            await asyncio.sleep(0.25)
        assert await redis_fake.get(_LOCK_KEY) == holder
        assert not await redis_fake.set(_LOCK_KEY, "other:1", nx=True, ex=5)
    finally:
        stop.set()
        renew.cancel()
        with pytest.raises(asyncio.CancelledError):
            await renew
        await sb._release_snapshot_build_lock("global")
    sb._snapshot_lock_holders.clear()


# ---------------------------------------------------------------------------
# N25: lag per change number; no stale low value while Redis cannot be read
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_n25_stream_of_changes_lag_follows_oldest_uncovered_change(env, monkeypatch) -> None:
    """A change every 3 s, each covered 10 s later: the gauge must stay about 10 s, not climb."""
    redis_fake, _ = env
    clock = {"t": 1_700_000_000.0}
    monkeypatch.setattr(sb.time, "time", lambda: clock["t"])
    start = clock["t"]
    peak = 0.0
    last_gen = 25
    for second in range(0, 3 * last_gen + 12):
        clock["t"] = start + second
        if second % 3 == 0 and second // 3 + 1 <= last_gen:
            await redis_fake.incr(_GEN_KEY)
            await sb.note_pending_list_change("global")
        if second >= 10 and (second - 10) % 3 == 0 and (second - 10) // 3 + 1 <= last_gen:
            await sb.raise_covered_change_number("global", (second - 10) // 3 + 1)
        await sb.refresh_change_lag_metric("global")
        peak = max(peak, _lag())
    assert peak <= 10.5, peak
    assert peak >= 9.0, peak
    assert _lag() == pytest.approx(0.0, abs=0.01)


@pytest.mark.asyncio
async def test_n25_redis_outage_gauge_keeps_ageing_from_known_change(env, monkeypatch, breaker_closed) -> None:
    """Attempt 11 2d: change accepted, Redis stopped; the gauge sat at 0.0006 s for 90 s."""
    redis_fake, _ = env
    clock = {"t": 1_700_000_000.0}
    monkeypatch.setattr(sb.time, "time", lambda: clock["t"])
    await redis_fake.set(_GEN_KEY, "51")
    await sb.raise_covered_change_number("global", 50)

    # The worker that received the change notes it while Redis is up.
    await sb.note_pending_list_change("global")
    await sb.refresh_change_lag_metric("global")
    assert _lag() == pytest.approx(0.0, abs=0.01)

    redis_fake.down = True
    for _ in range(14):  # 70 s of 5 s ticks with Redis refusing every command
        clock["t"] += 5.0
        await sb.refresh_change_lag_metric("global")
    assert _lag() >= 70.0 - 0.01, _lag()

    # Redis back; the covering build lands: the gauge falls to 0.
    redis_fake.down = False
    breaker_closed()
    await sb.raise_covered_change_number("global", 51)
    await sb.refresh_change_lag_metric("global")
    assert _lag() == pytest.approx(0.0, abs=0.01)


@pytest.mark.asyncio
async def test_n25_outage_on_a_process_that_read_the_change_before(env, monkeypatch, breaker_closed) -> None:
    """The leader did not note the change but read it before Redis stopped: it keeps ageing too."""
    redis_fake, _ = env
    clock = {"t": 1_700_000_000.0}
    monkeypatch.setattr(sb.time, "time", lambda: clock["t"])
    await redis_fake.set(_GEN_KEY, "8")
    await sb.raise_covered_change_number("global", 7)
    await sb.note_pending_list_change("global")
    # Forget this process's own note: what remains is what it read from Redis.
    getattr(sb, "_lag_oldest_uncovered", {}).clear()
    clock["t"] += 3.0
    await sb.refresh_change_lag_metric("global")
    assert _lag() == pytest.approx(3.0, abs=0.01)

    redis_fake.down = True
    clock["t"] += 64.0
    await sb.refresh_change_lag_metric("global")
    assert _lag() == pytest.approx(67.0, abs=0.01)
    redis_fake.down = False
    breaker_closed()


@pytest.mark.asyncio
async def test_n25_outage_with_nothing_pending_does_not_invent_lag(env, monkeypatch, breaker_closed) -> None:
    redis_fake, _ = env
    clock = {"t": 1_700_000_000.0}
    monkeypatch.setattr(sb.time, "time", lambda: clock["t"])
    await redis_fake.set(_GEN_KEY, "5")
    await sb.raise_covered_change_number("global", 5)
    await sb.refresh_change_lag_metric("global")
    assert _lag() == pytest.approx(0.0, abs=0.01)
    redis_fake.down = True
    clock["t"] += 120.0
    await sb.refresh_change_lag_metric("global")
    assert _lag() == pytest.approx(0.0, abs=0.01)
    redis_fake.down = False
    breaker_closed()


# ---------------------------------------------------------------------------
# N23: categories follow the same entitlement decision as the category routes
# ---------------------------------------------------------------------------


def _lite_context() -> LicenseContext:
    """A Lite box: no licence payload in Redis (what attempt 11's VM ran)."""
    return LicenseContext(status=LicenseStatus.MISSING, message="No active license in Redis")


def _business_without_categories() -> LicenseContext:
    now = int(time.time())
    payload = LicensePayload(
        lic_id="lic-no-categories",
        deployment_id="dep-test",
        issued_at=now - 60,
        expires_at=now + 86400,
        max_users=50,
        enabled_features=[Feature.DLP_SCANNING.value],
        pack_type="business",
        jti="jti-no-categories",
    )
    return LicenseContext(status=LicenseStatus.ACTIVE, payload=payload, verified_at=now, message="active")


@pytest.fixture
def category_env(env, monkeypatch):
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)
    scheduled: list[str] = []
    monkeypatch.setattr(hooks, "schedule_edge_policy_rebuild", lambda tenant_id="global": scheduled.append(tenant_id))

    def use(ctx: LicenseContext) -> None:
        async def _ctx(*_a, **_k):
            return ctx

        monkeypatch.setattr(sb, "get_license_context", _ctx)
        monkeypatch.setattr(license_store, "resolve_license_context", _ctx)

    return env, use, scheduled


@pytest.mark.asyncio
async def test_n23_lite_category_block_is_in_snapshot_and_blocked_at_edge(category_env) -> None:
    """Attempt 11 2c: example.net (allow-listed, AllowExact) added to a block category on Lite."""
    (redis_fake, policy_dir), use, scheduled = category_env
    use(_lite_context())

    # The route's own decision lets the Lite box offer categories.
    checker = guard.require_feature(Feature.CATEGORY_BLOCKING)
    assert await checker(_lite_context()) is not None

    await sb.build_edge_policy_snapshot("global")
    assert rust_lookup_l1(policy_dir, "example.net")[0] == "Allow"

    await category_service.add_domains_to_category("global", "qa11cat", ["example.net", "qa11-c5.example"])
    assert scheduled == ["global"]
    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out

    assert "example.net" in _exact(policy_dir)["block"]
    assert rust_lookup_l1(policy_dir, "example.net") == ("Block", "BlockExact")
    assert rust_lookup_l1(policy_dir, "qa11-c5.example") == ("Block", "BlockExact")
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    assert current.get("premium", {}).get("category_blocking", {}).get("total_domains") == 2


@pytest.mark.asyncio
async def test_n23_edition_without_categories_neither_offers_nor_enforces(category_env) -> None:
    (redis_fake, policy_dir), use, _scheduled = category_env
    ctx = _business_without_categories()
    use(ctx)

    checker = guard.require_feature(Feature.CATEGORY_BLOCKING)
    with pytest.raises(Exception) as refused:
        await checker(ctx)
    assert getattr(refused.value, "status_code", None) == 403

    # Even if category data exists in Redis (left from an earlier edition), it is not enforced.
    await category_service.add_domains_to_category("global", "qa11cat", ["example.net"])
    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out
    assert "example.net" not in _exact(policy_dir)["block"]
    assert rust_lookup_l1(policy_dir, "example.net")[0] == "Allow"
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    assert "premium" not in current


def test_n23_one_entitlement_function_for_routes_and_edge() -> None:
    """The routes' guard and the snapshot builder call the same decision function."""
    assert hasattr(guard, "feature_entitled")
    assert "feature_entitled(" in inspect.getsource(guard.require_feature)
    builder_src = inspect.getsource(sb.build_edge_policy_snapshot)
    assert "feature_entitled(" in builder_src
    assert "has_feature(Feature.CATEGORY_BLOCKING)" not in builder_src


@pytest.mark.asyncio
async def test_n23_entitlement_decision_matches_editions(monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)
    assert guard.feature_entitled(_lite_context(), Feature.CATEGORY_BLOCKING) is True
    assert guard.feature_entitled(_business_without_categories(), Feature.CATEGORY_BLOCKING) is False


@pytest.mark.asyncio
async def test_n23_unreadable_categories_do_not_publish_a_snapshot_without_them(category_env, monkeypatch) -> None:
    """Fail closed: a category read error must not publish a snapshot that drops category blocks."""
    (redis_fake, policy_dir), use, _scheduled = category_env
    use(_lite_context())
    await category_service.add_domains_to_category("global", "qa11cat", ["example.net"])
    await sb.build_edge_policy_snapshot("global")
    assert rust_lookup_l1(policy_dir, "example.net")[0] == "Block"
    version_before = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))["version"]

    from sidecar.app.redis_call import RedisCircuitOpenError

    real_smembers = redis_fake.smembers

    async def smembers_breaker_open(key):
        if "category" in key:
            raise RedisCircuitOpenError("Redis circuit breaker is open")
        return await real_smembers(key)

    monkeypatch.setattr(redis_fake, "smembers", smembers_breaker_open)
    await redis_fake.incr(_GEN_KEY)
    try:
        await sb.build_edge_policy_snapshot("global")
    except Exception:
        pass  # the waiter retries (N22 a); what matters is what is live
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    assert current["version"] == version_before
    assert rust_lookup_l1(policy_dir, "example.net")[0] == "Block"


# ---------------------------------------------------------------------------
# W2-PF28 r3 review: lag honest after Redis returns with empty change_times
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r3_lag_stays_high_when_change_times_empty_but_still_uncovered(
    env, monkeypatch, breaker_closed
) -> None:
    """P2: after an outage Redis answers again with no change_times; lag must not snap to 0.

    Gen bumped, process aged lag while Redis was down, then change_times is empty (zadd failed
    or the set was lost) while covered still trails the change number.
    """
    redis_fake, _ = env
    clock = {"t": 1_700_000_000.0}
    monkeypatch.setattr(sb.time, "time", lambda: clock["t"])
    await redis_fake.set(_GEN_KEY, "51")
    await sb.raise_covered_change_number("global", 50)

    await sb.note_pending_list_change("global")
    await sb.refresh_change_lag_metric("global")
    assert _lag() == pytest.approx(0.0, abs=0.01)

    redis_fake.down = True
    for _ in range(14):
        clock["t"] += 5.0
        await sb.refresh_change_lag_metric("global")
    assert _lag() >= 70.0 - 0.01, _lag()

    redis_fake.down = False
    breaker_closed()
    # Redis answers, but the per-change sorted set is gone (restart / failed zadd after gen bump).
    redis_fake.zsets.clear()
    await sb.refresh_change_lag_metric("global")
    assert _lag() >= 70.0 - 0.01, f"lag snapped to {_lag()} while covered still trails gen"

    await sb.raise_covered_change_number("global", 51)
    await sb.refresh_change_lag_metric("global")
    assert _lag() == pytest.approx(0.0, abs=0.01)


@pytest.mark.asyncio
async def test_r3_lag_ages_when_zadd_fails_after_generation_bump(env, monkeypatch, breaker_closed) -> None:
    """P2 regression: zadd fails after the gen bump; lag still ages until raise_covered."""
    redis_fake, _ = env
    clock = {"t": 1_700_000_000.0}
    monkeypatch.setattr(sb.time, "time", lambda: clock["t"])
    await redis_fake.set(_GEN_KEY, "51")
    await sb.raise_covered_change_number("global", 50)

    real_zadd = redis_fake.zadd

    async def zadd_fail(key, mapping, nx=False):
        if "change_times" in key:
            raise redis.exceptions.ConnectionError("zadd refused")
        return await real_zadd(key, mapping, nx=nx)

    monkeypatch.setattr(redis_fake, "zadd", zadd_fail)
    await sb.note_pending_list_change("global")
    await sb.refresh_change_lag_metric("global")
    assert _lag() == pytest.approx(0.0, abs=0.01)

    clock["t"] += 40.0
    await sb.refresh_change_lag_metric("global")
    assert _lag() >= 40.0 - 0.01, _lag()

    monkeypatch.setattr(redis_fake, "zadd", real_zadd)
    breaker_closed()
    await sb.raise_covered_change_number("global", 51)
    await sb.refresh_change_lag_metric("global")
    assert _lag() == pytest.approx(0.0, abs=0.01)


@pytest.mark.asyncio
async def test_r4_lag_stays_high_when_covered_read_returns_none(
    env, monkeypatch, breaker_closed
) -> None:
    """P2 (r4): covered read returns None while still behind — lag must not snap to 0.

    Same honesty setup as ``test_r3_lag_stays_high_when_change_times_empty_but_still_uncovered``
    (lag ~70 s, empty change_times, gen still uncovered). Then ``read_covered_change_number``
    returns None (error / circuit). Lag must stay >= 70 and keep rising until a successful
    read shows covered >= change number.
    """
    redis_fake, _ = env
    clock = {"t": 1_700_000_000.0}
    monkeypatch.setattr(sb.time, "time", lambda: clock["t"])
    await redis_fake.set(_GEN_KEY, "51")
    await sb.raise_covered_change_number("global", 50)

    await sb.note_pending_list_change("global")
    await sb.refresh_change_lag_metric("global")
    assert _lag() == pytest.approx(0.0, abs=0.01)

    redis_fake.down = True
    for _ in range(14):
        clock["t"] += 5.0
        await sb.refresh_change_lag_metric("global")
    assert _lag() >= 70.0 - 0.01, _lag()

    redis_fake.down = False
    breaker_closed()
    redis_fake.zsets.clear()

    real_covered = sb.read_covered_change_number

    async def covered_none(tid="global"):
        return None

    monkeypatch.setattr(sb, "read_covered_change_number", covered_none)
    await sb.refresh_change_lag_metric("global")
    assert _lag() >= 70.0 - 0.01, f"lag snapped to {_lag()} when covered read returned None"
    remembered = getattr(sb, "_lag_oldest_uncovered", {}).get("global")
    assert remembered is not None, "unknown covered must not clear lag memory"

    clock["t"] += 10.0
    await sb.refresh_change_lag_metric("global")
    assert _lag() >= 80.0 - 0.01, f"lag stopped ageing under unknown covered: {_lag()}"

    monkeypatch.setattr(sb, "read_covered_change_number", real_covered)
    breaker_closed()
    await sb.raise_covered_change_number("global", 51)
    await sb.refresh_change_lag_metric("global")
    assert _lag() == pytest.approx(0.0, abs=0.01)


# ---------------------------------------------------------------------------
# W2-PF28 r3 review: cover_if_behind during the periodic rebuild
# ---------------------------------------------------------------------------


class _SimClock:
    """Discrete-event sleep so concurrent waits share one timeline (no double-counting)."""

    def __init__(self) -> None:
        self.t = 0.0
        self._seq = 0
        self._waiters: list[tuple[float, int, asyncio.Future]] = []

    async def sleep(self, delay: float) -> None:
        wake = self.t + max(0.0, float(delay))
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        self._seq += 1
        self._waiters.append((wake, self._seq, fut))
        self._waiters.sort(key=lambda item: (item[0], item[1]))
        await fut

    def advance(self) -> bool:
        if not self._waiters:
            return False
        wake, _, fut = self._waiters.pop(0)
        self.t = wake
        if not fut.done():
            fut.set_result(None)
        while self._waiters and self._waiters[0][0] <= wake + 1e-12:
            _, _, other = self._waiters.pop(0)
            if not other.done():
                other.set_result(None)
        return True


@pytest.mark.asyncio
async def test_r3_orphan_during_periodic_build_covered_within_15s(monkeypatch) -> None:
    """P2: orphaned gen bump while the leader's ~7.3 s periodic build runs must cover in 15 s.

    Simulated clock: periodic build holds for 7.3 s; a change is noted and the waiter vanishes
    mid-build. The 5 s coverage cadence (and/or cover-before-sleep) must still start a covering
    waiter so covered lands within 15 s of the change.
    """
    clock = _SimClock()
    state = {
        "gen": 10,
        # Already caught up before the periodic rebuild so the top-of-loop tick
        # does not start a waiter; the orphan appears mid-build.
        "covered": 10,
        "periodic_started": False,
        "periodic_done_at": None,
        "build_calls": 0,
        "orphan_at": 0.5,
        "orphaned": False,
        "covered_at": None,
    }

    def maybe_orphan() -> None:
        if (
            not state["orphaned"]
            and state["periodic_started"]
            and clock.t >= state["orphan_at"]
        ):
            state["orphaned"] = True
            state["gen"] = 11

    async def fake_sleep(delay):
        await clock.sleep(delay)
        maybe_orphan()

    async def fake_build(tid="global"):
        state["build_calls"] += 1
        call = state["build_calls"]
        if call == 1:
            state["periodic_started"] = True
            maybe_orphan()
            # Chunked so coverage ticks can run mid-build on the sim clock.
            left = _BOX_BUILD_SECONDS
            while left > 1e-9:
                step = min(0.5, left)
                await fake_sleep(step)
                left -= step
            state["covered"] = 10
            state["periodic_done_at"] = clock.t
            return {"version": 1, "change_number": 10}
        await fake_sleep(_BOX_BUILD_SECONDS)
        state["covered"] = max(state["covered"], state["gen"])
        state["covered_at"] = clock.t
        return {"version": call, "change_number": state["gen"]}

    async def change_number(tid="global"):
        return state["gen"]

    async def covered(tid="global"):
        return state["covered"]

    async def noop(tid="global"):
        return None

    async def sleep_as_leader(total, check_interval_seconds=5):
        await fake_sleep(total)
        return True

    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_SECONDS", 600)
    monkeypatch.setattr(edge_worker, "_LAG_REFRESH_SECONDS", 5.0)
    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(database_mod, "sleep_with_leader_check", sleep_as_leader)
    monkeypatch.setattr(hooks, "DEBOUNCE_SECONDS", 2.0)
    monkeypatch.setattr(hooks, "LOCK_RETRY_SECONDS", 0.5)
    monkeypatch.setattr(hooks, "LOCK_RETRY_MAX_SECONDS", 2.0, raising=False)
    monkeypatch.setattr(
        hooks,
        "asyncio",
        types.SimpleNamespace(sleep=fake_sleep, CancelledError=asyncio.CancelledError),
    )
    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build)
    monkeypatch.setattr(hooks, "read_change_number", change_number)
    monkeypatch.setattr(hooks, "read_covered_change_number", covered)
    monkeypatch.setattr(hooks, "note_pending_list_change", noop)
    monkeypatch.setattr(hooks, "refresh_change_lag_metric", noop)
    monkeypatch.setattr(edge_worker, "refresh_change_lag_metric", noop)
    monkeypatch.setattr(edge_worker, "run_edge_policy_snapshot_once", fake_build)
    hooks._pending.clear()
    hooks._rerun.clear()

    task = asyncio.create_task(edge_worker.edge_policy_snapshot_task())
    try:
        for _ in range(10_000):
            if state["covered"] >= 11 and state["orphaned"]:
                break
            if clock.t > 40.0:
                break
            # Let scheduled tasks reach their next sim-sleep, then advance the clock.
            for _ in range(20):
                await asyncio.sleep(0)
            if not clock.advance():
                await asyncio.sleep(0)
                if not clock.advance():
                    break
        assert state["orphaned"], (
            f"orphan never injected (t={clock.t}, started={state['periodic_started']})"
        )
        assert state["covered"] >= 11, (
            f"covered={state['covered']} at t={clock.t:.2f} "
            f"(periodic_done={state['periodic_done_at']})"
        )
        covered_at = state["covered_at"] if state["covered_at"] is not None else clock.t
        elapsed_from_change = covered_at - state["orphan_at"]
        assert elapsed_from_change <= 15.0, (
            f"covered {elapsed_from_change:.2f}s after orphan (t={covered_at:.2f})"
        )
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        for pending in list(hooks._pending.values()):
            pending.cancel()
        hooks._pending.clear()
        hooks._rerun.clear()


# ---------------------------------------------------------------------------
# W2-PF28 r3 review: post-outage multi-waiter stampede
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r3_four_waiters_after_outage_at_most_two_builds(monkeypatch) -> None:
    """P3: after an outage with 4 waiters, at most 1-2 full builds run before coverage."""
    builds = {"n": 0}
    covered = {"v": 0}
    gen = 7

    async def fake_sleep(delay):
        await asyncio.sleep(0)

    async def fake_build(tid):
        builds["n"] += 1
        await asyncio.sleep(0)
        covered["v"] = gen
        return {"version": builds["n"]}

    async def change_number(tid="global"):
        return gen

    async def read_covered(tid="global"):
        return covered["v"]

    async def noop(tid="global"):
        return None

    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(hooks, "DEBOUNCE_SECONDS", 0)
    monkeypatch.setattr(hooks, "LOCK_RETRY_SECONDS", 0.01)
    monkeypatch.setattr(hooks, "LOCK_RETRY_MAX_SECONDS", 0.02, raising=False)
    monkeypatch.setattr(hooks, "asyncio", types.SimpleNamespace(sleep=fake_sleep, CancelledError=asyncio.CancelledError))
    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build)
    monkeypatch.setattr(hooks, "read_change_number", change_number)
    monkeypatch.setattr(hooks, "read_covered_change_number", read_covered)
    monkeypatch.setattr(hooks, "note_pending_list_change", noop)
    monkeypatch.setattr(hooks, "refresh_change_lag_metric", noop)
    # No Redis: process-local covering marker still serialises the four waiters.
    monkeypatch.setattr(database_mod, "redis_client", None)
    sb._covering_local_holders.clear()
    sb._covering_local_expiry.clear()
    hooks._pending.clear()
    hooks._rerun.clear()

    # Four waiters on one tenant after an outage (production stampede shape).
    async def run_waiter():
        await hooks._build_with_lock_retry("global", gen, precheck=True)

    await asyncio.gather(*[run_waiter() for _ in range(4)])
    assert covered["v"] >= gen
    assert 1 <= builds["n"] <= 2, f"stampede: {builds['n']} builds"


@pytest.mark.asyncio
async def test_r4_renew_covering_does_not_steal_peer_marker(env) -> None:
    """P4: renew/clear must only touch this process's own covering marker (holder check)."""
    redis_fake, _ = env
    covering_key = sb._covering_key("global")
    # A claims, then B overwrites the Redis marker (as a peer claim after A's mid-build expiry).
    assert await sb.try_claim_covering_build("global")
    a_holder = sb._covering_local_holders["global"]
    b_holder = "peer-b:999:1"
    await redis_fake.set(covering_key, b_holder, ex=sb._covering_ttl_seconds())
    assert redis_fake.kv.get(covering_key) == b_holder

    await sb.renew_covering_build("global")
    assert redis_fake.kv.get(covering_key) == b_holder, "renew by A must not overwrite B's marker"
    # Local expiry may refresh, but Redis identity stays B's.
    assert a_holder == sb._covering_local_holders.get("global")

    await sb.clear_covering_build("global")
    assert redis_fake.kv.get(covering_key) == b_holder, "clear by A must not delete B's marker"
    assert "global" not in sb._covering_local_holders


@pytest.mark.asyncio
async def test_r4_covering_renewed_across_long_build_no_peer_full_build(monkeypatch) -> None:
    """P4/P3: 7.3 s claimer build (>5 s TTL) with 3 waiters — no second full build; marker renewed.

    Then kill the claimer mid-build: a peer must start a build within covering TTL + backoff.
    """
    clock = _SimClock()
    gen = 7
    state = {
        "covered": 0,
        "builds": 0,
        "full_builds": 0,
        "renews": 0,
        "claimer_started": False,
        "claimer_task": None,
        "killed": False,
        "peer_build_at": None,
        "coverage_at": None,
        "renew_after_ttl": False,
    }
    covering_ttl = float(sb._SNAPSHOT_BUILD_LOCK_TTL_SECONDS)  # 5 s product constant
    renew_every = float(sb._SNAPSHOT_BUILD_LOCK_RENEW_SECONDS)  # 1 s
    assert covering_ttl == 5.0
    assert renew_every == 1.0

    async def fake_sleep(delay):
        await clock.sleep(delay)

    real_renew = hooks.renew_covering_build

    async def counting_renew(tid="global"):
        state["renews"] += 1
        if clock.t > covering_ttl:
            state["renew_after_ttl"] = True
        await real_renew(tid)

    async def fake_build(tid="global"):
        state["builds"] += 1
        # First builder is the claimer: hold for a full box build on the sim clock.
        if not state["claimer_started"]:
            state["claimer_started"] = True
            state["full_builds"] += 1
            left = _BOX_BUILD_SECONDS
            while left > 1e-9:
                if state["killed"]:
                    raise asyncio.CancelledError()
                step = min(0.5, left)
                await fake_sleep(step)
                left -= step
            state["covered"] = gen
            state["coverage_at"] = clock.t
            return {"version": 1, "change_number": gen}
        # Peer builds after claimer death (or a stampede leak).
        state["full_builds"] += 1
        if state["peer_build_at"] is None:
            state["peer_build_at"] = clock.t
        await fake_sleep(0.1)
        state["covered"] = max(state["covered"], gen)
        state["coverage_at"] = clock.t
        return {"version": state["builds"], "change_number": gen}

    async def change_number(tid="global"):
        return gen

    async def read_covered(tid="global"):
        return state["covered"]

    async def noop(tid="global"):
        return None

    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(hooks, "DEBOUNCE_SECONDS", 0)
    monkeypatch.setattr(hooks, "LOCK_RETRY_SECONDS", 0.5)
    monkeypatch.setattr(hooks, "LOCK_RETRY_MAX_SECONDS", 2.0, raising=False)
    monkeypatch.setattr(
        hooks,
        "asyncio",
        types.SimpleNamespace(sleep=fake_sleep, CancelledError=asyncio.CancelledError),
    )
    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build)
    monkeypatch.setattr(hooks, "read_change_number", change_number)
    monkeypatch.setattr(hooks, "read_covered_change_number", read_covered)
    monkeypatch.setattr(hooks, "note_pending_list_change", noop)
    monkeypatch.setattr(hooks, "refresh_change_lag_metric", noop)
    monkeypatch.setattr(hooks, "renew_covering_build", counting_renew)
    # Process-local covering marker; expiry follows the sim clock via monotonic.
    monkeypatch.setattr(database_mod, "redis_client", None)
    monkeypatch.setattr(sb.time, "monotonic", lambda: clock.t)
    sb._covering_local_holders.clear()
    sb._covering_local_expiry.clear()
    hooks._pending.clear()
    hooks._rerun.clear()

    async def run_waiter():
        await hooks._build_with_lock_retry("global", gen, precheck=True)

    tasks = [asyncio.create_task(run_waiter()) for _ in range(4)]
    state["claimer_task"] = tasks[0]

    # Drive the sim clock through the long build; assert no peer full build before coverage.
    for _ in range(20_000):
        if state["covered"] >= gen and not state["killed"]:
            break
        if clock.t > 20.0:
            break
        for _ in range(30):
            await asyncio.sleep(0)
        if not clock.advance():
            await asyncio.sleep(0)
            if not clock.advance():
                # Kick waiters that have not yet reached a sim-sleep.
                for _ in range(30):
                    await asyncio.sleep(0)
                if not clock.advance():
                    break

    assert state["covered"] >= gen, f"never covered (t={clock.t}, builds={state['builds']})"
    assert state["full_builds"] == 1, f"stampede during long build: {state['full_builds']} full builds"
    assert state["renews"] >= 1, "covering marker must be renewed during the build"
    assert state["renew_after_ttl"] or state["renews"] >= int(covering_ttl), (
        f"expected renewals spanning past the {covering_ttl}s TTL; renews={state['renews']} t={clock.t}"
    )
    # Let the first wave finish.
    for t in tasks:
        if not t.done():
            t.cancel()
    for t in tasks:
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await t

    # Phase 2: claimer dies mid-build (stops renewing, leaves marker); peer builds within TTL+backoff.
    state["covered"] = 0
    state["builds"] = 0
    state["full_builds"] = 0
    state["claimer_started"] = False
    state["killed"] = False
    state["peer_build_at"] = None
    state["coverage_at"] = None
    state["renews"] = 0
    state["renew_after_ttl"] = False
    sb._covering_local_holders.clear()
    sb._covering_local_expiry.clear()
    kill_at = {"t": 2.0}

    async def counting_renew_until_death(tid="global"):
        if state["killed"]:
            return
        state["renews"] += 1
        await real_renew(tid)

    async def fake_build_then_die(tid="global"):
        state["builds"] += 1
        if not state["claimer_started"]:
            state["claimer_started"] = True
            state["full_builds"] += 1
            left = _BOX_BUILD_SECONDS
            while left > 1e-9:
                if clock.t >= kill_at["t"]:
                    state["killed"] = True
                    # Process death: marker remains until TTL; claimer stops renewing and hangs.
                    while True:
                        await fake_sleep(1.0)
                step = min(0.5, left)
                await fake_sleep(step)
                left -= step
            state["covered"] = gen
            return {"version": 1}
        state["full_builds"] += 1
        if state["peer_build_at"] is None:
            state["peer_build_at"] = clock.t
        await fake_sleep(0.1)
        state["covered"] = gen
        state["coverage_at"] = clock.t
        return {"version": state["builds"]}

    monkeypatch.setattr(hooks, "renew_covering_build", counting_renew_until_death)
    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build_then_die)
    clock.t = 0.0
    clock._waiters.clear()

    claimer = asyncio.create_task(run_waiter())
    peers = [asyncio.create_task(run_waiter()) for _ in range(3)]
    for _ in range(20_000):
        if state["covered"] >= gen and state["killed"]:
            break
        if clock.t > 20.0:
            break
        for _ in range(30):
            await asyncio.sleep(0)
        if not clock.advance():
            await asyncio.sleep(0)
            if not clock.advance():
                for _ in range(30):
                    await asyncio.sleep(0)
                if not clock.advance():
                    break

    assert state["killed"], f"claimer never died (t={clock.t})"
    assert state["peer_build_at"] is not None, f"no peer build after claimer death (t={clock.t})"
    # Peer waits out the leftover covering TTL (no renews after death) plus backoff ceiling.
    bound = covering_ttl + float(hooks.LOCK_RETRY_MAX_SECONDS)
    delay = state["peer_build_at"] - kill_at["t"]
    assert delay <= bound + 0.01, (
        f"peer build {delay:.2f}s after kill (bound TTL+backoff={bound})"
    )
    assert state["covered"] >= gen

    for t in [claimer, *peers]:
        if not t.done():
            t.cancel()
    for t in [claimer, *peers]:
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await t
    hooks._pending.clear()
    hooks._rerun.clear()
    sb._covering_local_holders.clear()
    sb._covering_local_expiry.clear()


# ---------------------------------------------------------------------------
# W2-PF28 r3 review: sorted-set prune + non-numeric write + license log
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r3_change_times_prune_drops_covered_before_uncovered(env, monkeypatch) -> None:
    """P4: when bounding the set, covered members are dropped before uncovered ones.

    A naive rank trim keeps the oldest member (often already covered) and drops middle
    uncovered times — understating lag. Prefer dropping covered first so the oldest
    uncovered survives.
    """
    redis_fake, _ = env
    monkeypatch.setattr(sb, "_CHANGE_TIMES_MAX", 3)
    times_key = sb._change_times_key("global")
    await redis_fake.set(_GEN_KEY, "10")
    await sb.raise_covered_change_number("global", 5)
    # Seed: covered 1..5 and uncovered 6..9; note then adds 10 and bounds to max=3.
    for n, ts in (
        (1, 100.0),
        (2, 101.0),
        (3, 102.0),
        (4, 103.0),
        (5, 104.0),
        (6, 105.0),
        (7, 106.0),
        (8, 107.0),
        (9, 108.0),
    ):
        await redis_fake.zadd(times_key, {str(n): ts})
    await sb.note_pending_list_change("global")
    members = {int(m) for m, _ in redis_fake.zsets.get(times_key, {}).items() if str(m).isdigit()}
    assert all(m > 5 for m in members), members
    assert 6 in members, f"oldest uncovered was dropped by rank trim: {members}"
    assert 10 in members
    assert len(members) <= 3


@pytest.mark.asyncio
async def test_r3_note_pending_ignores_non_numeric_change_member(env, monkeypatch) -> None:
    """P4: non-numeric members are not written into change_times."""
    redis_fake, _ = env
    times_key = sb._change_times_key("global")
    await redis_fake.set(_GEN_KEY, "not-a-number")
    await sb.note_pending_list_change("global")
    assert times_key not in redis_fake.zsets or "not-a-number" not in redis_fake.zsets.get(times_key, {})
    # Explicit garbage must also be refused by the write helper when present.
    if hasattr(sb, "record_change_time"):
        await sb.record_change_time("global", "junk", 1.0)
        assert "junk" not in redis_fake.zsets.get(times_key, {})


def test_r3_license_enforce_off_logs_once_at_startup(monkeypatch, caplog) -> None:
    """P4: with SWG_LICENSE_ENFORCE off, startup logs once (no behaviour change)."""
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", False)
    assert hasattr(guard, "log_license_enforce_off_once"), (
        "expected guard.log_license_enforce_off_once for a once-only startup warning"
    )
    monkeypatch.setattr(guard, "_LICENSE_ENFORCE_OFF_LOGGED", False, raising=False)
    with caplog.at_level("WARNING"):
        guard.log_license_enforce_off_once()
        guard.log_license_enforce_off_once()
    assert caplog.text.count("SWG_LICENSE_ENFORCE") == 1
    assert "off" in caplog.text.lower()
    main_src = Path("sidecar/app/main.py").read_text(encoding="utf-8")
    assert "log_license_enforce_off_once" in main_src
