"""W3-X r3: edge snapshot excludes expired exceptions at build time; rebuild on expiry.

Independent of the leader sweep: an expired allow/block/override must not appear in
the published snapshot, and a rebuild must run when the earliest expires_at passes.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rule_expiry
from sidecar.app.auth import get_tenant_key
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.edge_policy.bloom import BloomFilter
from sidecar.tests.test_pf21_override_edge_snapshot import OverrideAwareRedis


TENANT = "global"

# Bound the product must document (requirement 2).
EXPECTED_BOUND = (
    "≤ one edge snapshot build after earliest expires_at "
    "(timer armed by snapshot_builder; independent of sweep)"
)


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 50)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)
    monkeypatch.setattr(config_mod, "CDN_DEDICATED_SUFFIXES", set())
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", set())
    monkeypatch.setattr(config_mod, "CDN_SHARED_SUFFIXES", set())
    # Keep a permanent allow so empty-Redis guard never trips when the timed one expires.
    redis = OverrideAwareRedis(allow={"keep.example", "timed.example"})
    # OverrideAwareRedis lacks hget; rule_expiry.set_rule_expiry only needs hset/hdel,
    # but get_rule_expiry / map load use hgetall (present). Add hget for completeness.
    async def hget(key, field):
        return (redis.hashes.get(key) or {}).get(str(field))

    redis.hget = hget  # type: ignore[method-assign]
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(database_mod, "background_leader", False)
    rule_expiry._local_expiry.clear()
    # Cancel any leftover expiry waiter from a prior test.
    for tid, task in list(getattr(sb, "_expiry_rebuild_tasks", {}).items()):
        task.cancel()
        getattr(sb, "_expiry_rebuild_tasks", {}).pop(tid, None)
    yield redis, tmp_path
    for tid, task in list(getattr(sb, "_expiry_rebuild_tasks", {}).items()):
        task.cancel()
        getattr(sb, "_expiry_rebuild_tasks", {}).pop(tid, None)
    rule_expiry._local_expiry.clear()


def _exact(policy_dir: Path) -> dict:
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    return json.loads((policy_dir / current["files"]["exact"]).read_text(encoding="utf-8"))


def _allow_bloom(policy_dir: Path) -> BloomFilter:
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    bloom = BloomFilter(
        size_bits=config_mod.EDGE_POLICY_BLOOM_BITS,
        num_hashes=config_mod.EDGE_POLICY_BLOOM_HASHES,
    )
    bloom._bytes = bytearray((policy_dir / current["files"]["allow_bloom"]).read_bytes())
    return bloom


def _override_hosts(policy_dir: Path) -> set[str]:
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    files = current.get("files") or {}
    path = files.get("override_exact_bin")
    if not path:
        return set()
    raw = (policy_dir / path).read_bytes()
    if len(raw) < 4:
        return set()
    import struct

    n = struct.unpack_from("<I", raw, 0)[0]
    hosts: set[str] = set()
    off = 4
    for _ in range(n):
        if off + 2 > len(raw):
            break
        (ln,) = struct.unpack_from("<H", raw, off)
        off += 2
        hosts.add(raw[off : off + ln].decode("utf-8"))
        off += ln
    return hosts


async def _cancel_expiry_waiters() -> None:
    for tid, task in list(getattr(sb, "_expiry_rebuild_tasks", {}).items()):
        task.cancel()
        getattr(sb, "_expiry_rebuild_tasks", {}).pop(tid, None)
        with contextlib.suppress(asyncio.CancelledError):
            await task


@pytest.mark.asyncio
async def test_load_domain_sets_excludes_expired_allow_block_without_sweep(env, monkeypatch):
    """Requirement 1: _load_domain_sets drops past-expires_at members; Redis sets unchanged."""
    redis, _ = env
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(sb, "utc_now", lambda: now)
    monkeypatch.setattr(rule_expiry, "utc_now", lambda: now)

    redis.sets["block"].add("expired-block.example")
    await rule_expiry.set_rule_expiry(
        TENANT, "allow", "timed.example", now - timedelta(seconds=1)
    )
    await rule_expiry.set_rule_expiry(
        TENANT, "block", "expired-block.example", now - timedelta(seconds=1)
    )

    sweep = AsyncMock(return_value=[])
    monkeypatch.setattr(rule_expiry, "sweep_expired_rules", sweep)

    (
        allow_bloom,
        block_bloom,
        exact_allow,
        exact_block,
        _meta,
        _overrides,
    ) = await sb._load_domain_sets(TENANT)

    assert "timed.example" not in allow_bloom
    assert "timed.example" not in exact_allow
    assert "keep.example" in allow_bloom
    assert "expired-block.example" not in block_bloom
    assert "expired-block.example" not in exact_block
    # Still in Redis — sweep must not have run.
    assert "timed.example" in redis.sets["allow"]
    assert "expired-block.example" in redis.sets["block"]
    sweep.assert_not_awaited()


@pytest.mark.asyncio
async def test_load_override_hosts_excludes_expired_without_sweep(env, monkeypatch):
    """Requirement 1: _load_override_hosts drops past-expires_at overrides."""
    redis, _ = env
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(sb, "utc_now", lambda: now)
    monkeypatch.setattr(rule_expiry, "utc_now", lambda: now)

    okey = get_tenant_key("swg:overrides", tenant_id=TENANT)
    await redis.hset(okey, "expired-ov.example", "allow")
    await redis.hset(okey, "live-ov.example", "block")
    await rule_expiry.set_rule_expiry(
        TENANT, "override", "expired-ov.example", now - timedelta(seconds=5)
    )

    sweep = AsyncMock(return_value=[])
    monkeypatch.setattr(rule_expiry, "sweep_expired_rules", sweep)

    hosts = await sb._load_override_hosts(TENANT)
    assert "expired-ov.example" not in hosts
    assert "live-ov.example" in hosts
    assert "expired-ov.example" in redis.hashes[okey]
    sweep.assert_not_awaited()


@pytest.mark.asyncio
async def test_published_snapshot_omits_already_expired_allow(env, monkeypatch):
    """Build-time exclusion reaches the published exact/bloom artifacts."""
    redis, policy_dir = env
    now = datetime(2026, 6, 2, 9, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(sb, "utc_now", lambda: now)
    monkeypatch.setattr(rule_expiry, "utc_now", lambda: now)

    await rule_expiry.set_rule_expiry(
        TENANT, "allow", "timed.example", now - timedelta(minutes=1)
    )
    monkeypatch.setattr(rule_expiry, "sweep_expired_rules", AsyncMock(return_value=[]))

    out = await sb.build_edge_policy_snapshot(TENANT)
    assert not out.get("skipped"), out
    exact = _exact(policy_dir)
    assert "timed.example" not in exact["allow"]
    assert "keep.example" in exact["allow"]
    bloom = _allow_bloom(policy_dir)
    assert bloom.might_contain("timed.example") is False
    assert "timed.example" in redis.sets["allow"]


@pytest.mark.asyncio
async def test_allow_absent_from_next_snapshot_after_expiry_without_sweep(env, monkeypatch):
    """Requirement 2: when earliest expires_at passes, next published snapshot drops the allow.

    Bound: EDGE_EXPIRY_REBUILD_BOUND — one snapshot build after expiry, not the sweep.
    """
    redis, policy_dir = env
    t0 = datetime(2026, 7, 1, 10, 0, 0, tzinfo=timezone.utc)
    expires = t0 + timedelta(seconds=30)
    clock = {"now": t0}

    def _now():
        return clock["now"]

    monkeypatch.setattr(sb, "utc_now", _now)
    monkeypatch.setattr(rule_expiry, "utc_now", _now)

    await rule_expiry.set_rule_expiry(TENANT, "allow", "timed.example", expires)

    sweep = AsyncMock(return_value=[])
    monkeypatch.setattr(rule_expiry, "sweep_expired_rules", sweep)

    # Product must expose the bound constant.
    assert getattr(sb, "EDGE_EXPIRY_REBUILD_BOUND", None) == EXPECTED_BOUND

    out1 = await sb.build_edge_policy_snapshot(TENANT)
    assert not out1.get("skipped"), out1
    assert "timed.example" in _exact(policy_dir)["allow"]

    # Advance past expires_at; the armed timer must rebuild (sleep returns immediately
    # after advancing the fake clock by the requested delay).
    sleeps: list[float] = []

    async def _sleep(delay: float, *args, **kwargs):
        sleeps.append(float(delay))
        clock["now"] = clock["now"] + timedelta(seconds=float(delay))
        return None

    monkeypatch.setattr(sb.asyncio, "sleep", _sleep)

    # Re-arm after the first build (build finally should arm; call explicitly if missing
    # so the failing-before-fix commit still names the API under test).
    arm = getattr(sb, "arm_edge_expiry_rebuild", None)
    assert callable(arm), "snapshot_builder.arm_edge_expiry_rebuild required"
    arm(TENANT)

    task = sb._expiry_rebuild_tasks.get(TENANT)
    assert task is not None and not task.done()
    await asyncio.wait_for(asyncio.shield(task), timeout=5.0)
    # Waiter may have been replaced by re-arm after rebuild; wait for quiescence of build.
    await asyncio.sleep(0)
    # Drain any immediate re-arm waiter that sleeps again for a next expiry (none left).
    task2 = sb._expiry_rebuild_tasks.get(TENANT)
    if task2 is not None and not task2.done():
        await asyncio.wait_for(task2, timeout=5.0)

    exact2 = _exact(policy_dir)
    assert "timed.example" not in exact2["allow"]
    assert "keep.example" in exact2["allow"]
    assert "timed.example" in redis.sets["allow"], "sweep must not remove Redis membership"
    sweep.assert_not_awaited()
    assert sleeps, "timer must sleep until earliest expires_at"
    assert sleeps[0] == pytest.approx(30.0, abs=0.01)


class _FlakyExpiryRedis:
    """Wrap OverrideAwareRedis so ``swg:rule_expiry`` HGETALL can fail on demand."""

    def __init__(self, inner: OverrideAwareRedis):
        self._inner = inner
        self.fail_rule_expiry = False
        self.fail_rule_expiry_remaining = 0

    def __getattr__(self, name: str):
        return getattr(self._inner, name)

    async def hgetall(self, key):
        if "rule_expiry" in str(key):
            if self.fail_rule_expiry:
                raise ConnectionError("redis rule_expiry hash unreachable")
            if self.fail_rule_expiry_remaining > 0:
                self.fail_rule_expiry_remaining -= 1
                raise ConnectionError("redis rule_expiry hash unreachable once")
        return await self._inner.hgetall(key)


@pytest.mark.asyncio
async def test_rule_expiry_read_failure_does_not_publish_over_live_snapshot(env, monkeypatch, caplog):
    """W3-X r4: when swg:rule_expiry cannot be read, keep the last good snapshot (no fail-open).

    Treating unread meta as \"all permanent\" would republish expired allows into bloom/exact.
    """
    redis, policy_dir = env
    now = datetime(2026, 8, 1, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(sb, "utc_now", lambda: now)
    monkeypatch.setattr(rule_expiry, "utc_now", lambda: now)

    # Timed allow still in Redis set but past expires_at — a good build must omit it.
    await rule_expiry.set_rule_expiry(
        TENANT, "allow", "timed.example", now - timedelta(seconds=5)
    )
    monkeypatch.setattr(rule_expiry, "sweep_expired_rules", AsyncMock(return_value=[]))

    good = await sb.build_edge_policy_snapshot(TENANT)
    assert not good.get("skipped"), good
    assert "timed.example" not in _exact(policy_dir)["allow"]
    previous_version = good["version"]
    previous_built_at = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))[
        "built_at"
    ]

    flaky = _FlakyExpiryRedis(redis)
    flaky.fail_rule_expiry = True
    monkeypatch.setattr(database_mod, "redis_client", flaky)

    # Force a rebuild that would otherwise re-admit timed.example if meta were treated empty.
    monkeypatch.setattr(
        "sidecar.app.edge_policy.version_rule.publish_new_version",
        lambda *a, **k: True,
    )

    with caplog.at_level("ERROR"):
        skipped = await sb.build_edge_policy_snapshot(TENANT)

    assert skipped.get("skipped") is True
    assert skipped.get("reason") == "rule_expiry_unreadable"
    assert skipped.get("previous_version") == previous_version

    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    assert current["version"] == previous_version
    assert current["built_at"] == previous_built_at
    # Last good snapshot must still omit the expired allow (not republished as permanent).
    assert "timed.example" not in _exact(policy_dir)["allow"]
    assert "keep.example" in _exact(policy_dir)["allow"]
    assert "rule_expiry" in caplog.text.lower() or "unreadable" in caplog.text.lower()

    # Metric must record the unread-meta skip (name fixed for ops / report).
    metric = getattr(sb, "swg_edge_rule_expiry_unreadable_total", None)
    assert metric is not None, "swg_edge_rule_expiry_unreadable_total required"
    assert metric._value.get() >= 1  # type: ignore[attr-defined]


@pytest.mark.asyncio
async def test_rule_expiry_read_failure_without_previous_snapshot_still_skips(env, monkeypatch):
    """No on-disk snapshot yet: still must not publish treating unread expiry as permanent."""
    redis, policy_dir = env
    flaky = _FlakyExpiryRedis(redis)
    flaky.fail_rule_expiry = True
    monkeypatch.setattr(database_mod, "redis_client", flaky)

    out = await sb.build_edge_policy_snapshot(TENANT)
    assert out.get("skipped") is True
    assert out.get("reason") == "rule_expiry_unreadable"
    assert not (policy_dir / "current.json").is_file()


@pytest.mark.asyncio
async def test_expiry_waiter_retries_build_after_rule_expiry_unreadable(env, monkeypatch):
    """W3-X r5 P3: one HGETALL failure on the expiry-timed rebuild must not end the waiter.

    After skip ``rule_expiry_unreadable``, sleep ``_EXPIRY_META_RETRY_SECONDS`` and retry the
    build — never exit on a subsequent ``earliest is None`` while last-good still holds the
    timed allow.
    """
    redis, policy_dir = env
    t0 = datetime(2026, 9, 1, 10, 0, 0, tzinfo=timezone.utc)
    expires = t0 + timedelta(seconds=30)
    clock = {"now": t0}

    def _now():
        return clock["now"]

    monkeypatch.setattr(sb, "utc_now", _now)
    monkeypatch.setattr(rule_expiry, "utc_now", _now)
    await rule_expiry.set_rule_expiry(TENANT, "allow", "timed.example", expires)
    monkeypatch.setattr(rule_expiry, "sweep_expired_rules", AsyncMock(return_value=[]))

    out1 = await sb.build_edge_policy_snapshot(TENANT)
    assert not out1.get("skipped"), out1
    assert "timed.example" in _exact(policy_dir)["allow"]
    await _cancel_expiry_waiters()

    flaky = _FlakyExpiryRedis(redis)
    monkeypatch.setattr(database_mod, "redis_client", flaky)

    sleeps: list[float] = []
    fail_armed = {"done": False}

    async def _sleep(delay: float, *args, **kwargs):
        sleeps.append(float(delay))
        clock["now"] = clock["now"] + timedelta(seconds=float(delay))
        # After the due-expiry sleep, the next HGETALL (rebuild) fails once, then recovers.
        if clock["now"] >= expires and not fail_armed["done"]:
            flaky.fail_rule_expiry_remaining = 1
            fail_armed["done"] = True
        return None

    monkeypatch.setattr(sb.asyncio, "sleep", _sleep)

    retry = getattr(sb, "_EXPIRY_META_RETRY_SECONDS", None)
    assert retry is not None and float(retry) > 0

    sb.arm_edge_expiry_rebuild(TENANT)
    task = sb._expiry_rebuild_tasks.get(TENANT)
    assert task is not None and not task.done()
    await asyncio.wait_for(asyncio.shield(task), timeout=5.0)
    # Drain any re-armed follow-up waiter.
    await asyncio.sleep(0)
    task2 = sb._expiry_rebuild_tasks.get(TENANT)
    if task2 is not None and not task2.done():
        await asyncio.wait_for(task2, timeout=5.0)

    exact2 = _exact(policy_dir)
    assert "timed.example" not in exact2["allow"], (
        "waiter must retry the build after rule_expiry_unreadable; "
        "must not exit on None earliest while last-good still holds the timed allow"
    )
    assert "keep.example" in exact2["allow"]
    assert "timed.example" in redis.sets["allow"], "sweep must not remove Redis membership"
    assert sleeps and sleeps[0] == pytest.approx(30.0, abs=0.01)
    assert any(s == pytest.approx(float(retry), abs=0.01) for s in sleeps[1:]), (
        f"must sleep _EXPIRY_META_RETRY_SECONDS={retry} before retrying the build; sleeps={sleeps}"
    )
    assert fail_armed["done"] is True


@pytest.mark.asyncio
async def test_expiry_waiter_retries_when_earliest_meta_unreadable(env, monkeypatch):
    """W3-X r5 P4: when earliest_future_expires_at cannot read meta, sleep and retry."""
    redis, policy_dir = env
    t0 = datetime(2026, 10, 1, 10, 0, 0, tzinfo=timezone.utc)
    expires = t0 + timedelta(seconds=20)
    clock = {"now": t0}

    def _now():
        return clock["now"]

    monkeypatch.setattr(sb, "utc_now", _now)
    monkeypatch.setattr(rule_expiry, "utc_now", _now)
    await rule_expiry.set_rule_expiry(TENANT, "allow", "timed.example", expires)
    monkeypatch.setattr(rule_expiry, "sweep_expired_rules", AsyncMock(return_value=[]))

    out1 = await sb.build_edge_policy_snapshot(TENANT)
    assert not out1.get("skipped"), out1
    assert "timed.example" in _exact(policy_dir)["allow"]
    await _cancel_expiry_waiters()

    flaky = _FlakyExpiryRedis(redis)
    # Fail the first earliest read; recover for scheduling + rebuild.
    flaky.fail_rule_expiry_remaining = 1
    monkeypatch.setattr(database_mod, "redis_client", flaky)

    sleeps: list[float] = []

    async def _sleep(delay: float, *args, **kwargs):
        sleeps.append(float(delay))
        clock["now"] = clock["now"] + timedelta(seconds=float(delay))
        return None

    monkeypatch.setattr(sb.asyncio, "sleep", _sleep)

    retry = float(sb._EXPIRY_META_RETRY_SECONDS)
    sb.arm_edge_expiry_rebuild(TENANT)
    task = sb._expiry_rebuild_tasks.get(TENANT)
    assert task is not None and not task.done()
    await asyncio.wait_for(asyncio.shield(task), timeout=5.0)
    await asyncio.sleep(0)
    task2 = sb._expiry_rebuild_tasks.get(TENANT)
    if task2 is not None and not task2.done():
        await asyncio.wait_for(task2, timeout=5.0)

    exact2 = _exact(policy_dir)
    assert "timed.example" not in exact2["allow"]
    assert sleeps, "waiter must sleep"
    assert sleeps[0] == pytest.approx(retry, abs=0.01), (
        f"first sleep must be meta-retry backoff, got {sleeps}"
    )
    # After the meta-retry sleep, remaining delay to expires_at is shortened by that backoff.
    remaining = 20.0 - retry
    assert any(s == pytest.approx(remaining, abs=0.01) for s in sleeps[1:]), sleeps
