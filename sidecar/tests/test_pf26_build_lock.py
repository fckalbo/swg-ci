"""W2-PF26 / F-331: a list change always reaches the proxy, even after a lost build lock.

Proof attempt 10: after R30 killed Redis mid-build, the Redis lock
``swg:edge_snapshot:build:global`` (TTL 300 s) was left behind; hooks gave up after
60 s; ``example.net`` stayed allowed on snapshot v65 for 85 s after a block-list add.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

import pytest
import yaml

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.edge_policy import hooks
from sidecar.app.edge_policy import snapshot_builder as sb


class TtlFakeRedis:
    """In-memory Redis with real key TTLs (monotonic), lock Lua, lists and overrides."""

    def __init__(self, *, allow=(), block=()):
        self.sets = {"allow": set(allow), "block": set(block)}
        self.hashes: dict[str, dict[str, str]] = {}
        self.kv: dict[str, str] = {}
        self.expiry: dict[str, float] = {}
        self.zsets: dict[str, dict[str, float]] = {}

    def _purge(self, key: str) -> None:
        exp = self.expiry.get(key)
        if exp is not None and time.monotonic() >= exp:
            self.kv.pop(key, None)
            self.expiry.pop(key, None)

    def _set_for(self, key: str) -> set:
        # Category sets are their own keys (empty unless a test seeds them), not the block list.
        if "category" in key:
            return self.sets.setdefault(key, set())
        return self.sets["allow" if "whitelist" in key else "block"]

    async def scard(self, key):
        return len(self._set_for(key))

    async def sscan(self, key, cursor=0, count=1000):
        return 0, sorted(self._set_for(key))

    async def smembers(self, key):
        return set(self._set_for(key))

    async def hgetall(self, key):
        return dict(self.hashes.get(key, {}))

    async def set(self, key, value, ex=None, nx=False, xx=False):
        self._purge(key)
        if nx and key in self.kv:
            return False
        if xx and key not in self.kv:
            return False
        self.kv[key] = str(value)
        if ex is not None:
            self.expiry[key] = time.monotonic() + float(ex)
        elif key in self.expiry:
            self.expiry.pop(key, None)
        return True

    async def get(self, key):
        self._purge(key)
        return self.kv.get(key)

    async def delete(self, *keys):
        n = 0
        for k in keys:
            self._purge(k)
            if k in self.kv or k in self.hashes:
                self.kv.pop(k, None)
                self.expiry.pop(k, None)
                self.hashes.pop(k, None)
                n += 1
        return n

    async def expire(self, key, seconds: int):
        self._purge(key)
        if key not in self.kv:
            return False
        self.expiry[key] = time.monotonic() + float(seconds)
        return True

    async def incr(self, key):
        self._purge(key)
        self.kv[key] = str(int(self.kv.get(key, "0")) + 1)
        return int(self.kv[key])

    # Sorted sets (W2-PF28: per-change times for the change-lag gauge).
    async def zadd(self, key, mapping, nx=False):
        z = self.zsets.setdefault(key, {})
        added = 0
        for member, score in mapping.items():
            m = str(member)
            if nx and m in z:
                continue
            if m not in z:
                added += 1
            z[m] = float(score)
        return added

    async def zrange(self, key, start, end, withscores=False):
        items = sorted(self.zsets.get(key, {}).items(), key=lambda kv: (kv[1], kv[0]))
        n = len(items)
        s = start if start >= 0 else n + start
        e = end if end >= 0 else n + end
        picked = items[max(0, s) : e + 1] if n else []
        return list(picked) if withscores else [m for m, _ in picked]

    async def zrem(self, key, *members):
        z = self.zsets.get(key, {})
        n = 0
        for m in members:
            if str(m) in z:
                del z[str(m)]
                n += 1
        return n

    async def zremrangebyrank(self, key, start, end):
        members = await self.zrange(key, start, end)
        return await self.zrem(key, *members) if members else 0

    async def eval(self, script, numkeys, *args):
        keys, argv = args[:numkeys], args[numkeys:]
        script_str = script if isinstance(script, str) else str(script)
        key = keys[0]
        self._purge(key)
        # Oldest-uncovered stamp: keep the minimum (PENDING_MIN_LUA).
        if "local now = tonumber(ARGV[1])" in script_str and "tonumber(cur) > now" in script_str:
            now = float(argv[0])
            cur = self.kv.get(key)
            if cur is None or float(cur) > now:
                self.kv[key] = str(argv[0])
                return 1
            return 0
        # Covered watermark: atomic max (COVERED_MAX_LUA).
        if "local n = tonumber(ARGV[1])" in script_str and "tonumber(cur) < n" in script_str:
            n = int(float(argv[0]))
            cur = self.kv.get(key)
            if cur is None or int(float(cur)) < n:
                self.kv[key] = str(n)
                return n
            return int(float(cur))
        if "redis.call('get', KEYS[1]) == ARGV[1]" in script_str and "expire" in script_str:
            if self.kv.get(key) == argv[0]:
                self.expiry[key] = time.monotonic() + float(argv[1])
                return 1
            return 0
        if "redis.call('get', KEYS[1]) == ARGV[1]" in script_str and "del" in script_str:
            if self.kv.get(key) == argv[0]:
                self.kv.pop(key, None)
                self.expiry.pop(key, None)
                return 1
            return 0
        # Compare-only hold check (no expire / del).
        if "redis.call('get', KEYS[1]) == ARGV[1]" in script_str:
            return 1 if self.kv.get(key) == argv[0] else 0
        raise AssertionError(f"unexpected script: {script_str[:80]}")


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 10)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)
    # Short lock bound for the suite (Redis EXPIRE is whole seconds; product default is 10).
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


async def _drain(tid: str = "global", timeout: float = 6.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        task = hooks._pending.get(tid)
        if task is None:
            return
        if task.done():
            hooks._pending.pop(tid, None)
            return
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=0.2)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            pass
    task = hooks._pending.get(tid)
    if task is not None and not task.done():
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):
            pass


def test_build_lock_ttl_well_under_fifteen_seconds() -> None:
    """Dead holders must not block the 15 s promise; product TTL stays well under it."""
    assert sb._SNAPSHOT_BUILD_LOCK_TTL_SECONDS < 15
    assert sb._SNAPSHOT_BUILD_LOCK_TTL_SECONDS <= 10


@pytest.mark.asyncio
async def test_orphaned_lock_stops_blocking_within_ttl_bound(env) -> None:
    """A lock left when release failed must not block a later build beyond the short TTL."""
    redis, _policy_dir = env
    lock_key = "swg:edge_snapshot:build:global"
    # Simulate a dead holder whose compare-and-delete release never ran (Redis was down).
    await redis.set(lock_key, "dead-sidecar:1", ex=sb._SNAPSHOT_BUILD_LOCK_TTL_SECONDS)
    sb._snapshot_lock_holders.clear()

    blocked = await sb.build_edge_policy_snapshot("global")
    assert blocked.get("reason") == "snapshot_build_lock_held"

    await asyncio.sleep(sb._SNAPSHOT_BUILD_LOCK_TTL_SECONDS + 0.15)
    built = await sb.build_edge_policy_snapshot("global")
    assert not built.get("skipped"), built
    assert built.get("version") >= 1


@pytest.mark.asyncio
async def test_live_holder_renews_lock_second_acquire_waits(env) -> None:
    """A holder still building renews the lock; a second acquire waits (no steal / no double hold)."""
    redis, _policy_dir = env
    assert await sb._acquire_snapshot_build_lock("global")
    stop = asyncio.Event()
    renew_task = asyncio.create_task(sb._renew_snapshot_build_lock_loop("global", stop))
    try:
        # Without renewal the short TTL would have lapsed.
        await asyncio.sleep(sb._SNAPSHOT_BUILD_LOCK_TTL_SECONDS + 0.25)
        assert await redis.get("swg:edge_snapshot:build:global"), "renewal must keep the lock alive"
        assert not await sb._acquire_snapshot_build_lock("global")
    finally:
        stop.set()
        renew_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await renew_task
        await sb._release_snapshot_build_lock("global")

    assert await sb._acquire_snapshot_build_lock("global")
    await sb._release_snapshot_build_lock("global")


@pytest.mark.asyncio
async def test_change_while_lock_held_builds_once_lock_frees(env, fast_hooks) -> None:
    """A list change made while the lock is held is built when the lock frees — no further change."""
    redis, policy_dir = env
    lock_key = "swg:edge_snapshot:build:global"
    await redis.set(lock_key, "other-worker:9", ex=1)
    sb._snapshot_lock_holders.clear()
    # Writers bump swg:policy_generation before schedule; coverage waits for covered >= N.
    await redis.set("tenant:global:swg:policy_generation", "1")

    redis.sets["block"].add("example.net")
    hooks.schedule_edge_policy_rebuild("global")
    # No further change after this; the pending rebuild must still run once the orphan expires.
    await _drain(timeout=6)
    assert (policy_dir / "current.json").is_file(), "rebuild must not give up while the lock is held"
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    exact = json.loads((policy_dir / current["files"]["exact"]).read_text(encoding="utf-8"))
    assert "example.net" in exact["block"]


@pytest.mark.asyncio
async def test_retry_keeps_going_past_old_budget_until_covered(env, fast_hooks, monkeypatch, caplog) -> None:
    """Never give up silently: keep retrying past the old 30-attempt budget until covered."""
    # Old hooks stopped after LOCK_RETRY_ATTEMPTS (30). Force a tiny budget so the
    # pre-fix behaviour would stop early; the new loop must continue until covered.
    redis, _policy_dir = env
    monkeypatch.setattr(hooks, "LOCK_RETRY_ATTEMPTS", 3, raising=False)
    builds: list[str] = []
    await redis.set("tenant:global:swg:policy_generation", "1")

    async def fake_build(tid: str):
        builds.append("attempt")
        if len(builds) < 8:
            return {"skipped": True, "reason": "snapshot_build_lock_held"}
        # Covering build: raise the watermark (absence of pending is never enough).
        await sb.raise_covered_change_number(tid, 1)
        return {"skipped": True, "reason": "content_unchanged", "version": 1}

    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build)
    with caplog.at_level("WARNING"):
        hooks.schedule_edge_policy_rebuild("global")
        await _drain(timeout=5)
    assert len(builds) >= 8, builds
    assert "gave up" not in caplog.text
    assert "Debounced edge policy rebuild failed" not in caplog.text
    assert hooks._pending == {}


@pytest.mark.asyncio
async def test_change_lag_metric_rises_past_60s_then_falls(env, monkeypatch) -> None:
    """Staleness lag rises while builds cannot run, and falls after a covering build."""
    clock = {"t": 1_700_000_000.0}
    monkeypatch.setattr(sb.time, "time", lambda: clock["t"])

    await sb.note_pending_list_change("global")
    await sb.refresh_change_lag_metric("global")
    assert sb.swg_edge_snapshot_change_lag_seconds._value.get() == pytest.approx(0.0, abs=0.01)

    clock["t"] += 61.0
    await sb.refresh_change_lag_metric("global")
    assert sb.swg_edge_snapshot_change_lag_seconds._value.get() >= 60.0

    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out
    await sb.refresh_change_lag_metric("global")
    assert sb.swg_edge_snapshot_change_lag_seconds._value.get() == pytest.approx(0.0, abs=0.01)


def test_alert_rule_names_change_lag_metric() -> None:
    """Prometheus rules file parses and names the change-lag metric (promtool not required)."""
    rules_path = Path(__file__).resolve().parents[2] / "monitoring" / "prometheus" / "alert-rules.yml"
    data = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    found = []
    for group in data.get("groups") or []:
        for rule in group.get("rules") or []:
            expr = str(rule.get("expr") or "")
            if "swg_edge_snapshot_change_lag_seconds" in expr:
                found.append(rule.get("alert") or rule.get("record"))
    assert found, "expected an alert/record on swg_edge_snapshot_change_lag_seconds"
    assert any(name == "EdgePolicyChangeLag" for name in found)
