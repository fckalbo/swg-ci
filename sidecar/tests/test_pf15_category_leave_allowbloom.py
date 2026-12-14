"""W3 pf15-D: a block-category host must leave AllowBloom / allow exact.

Diag attempt16 item5: allow-listed ``example.net`` added to a block category kept
``local=Allow hit=AllowBloom`` after the new bundle, so CONNECT deferred to sidecar
classify (~+5 s after bundle load). Unlisted category hosts already BlockExact fast.

The snapshot builder must exclude category-block hosts from allow bloom and allow
exact (and keep them on block exact) so Wasm L1 blocks without the allow→classify
detour.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.categories import service as category_service
from sidecar.app.edge_policy import hooks
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.edge_policy.bloom import BloomFilter
from sidecar.app.licensing import guard
from sidecar.app.licensing import store as license_store
from sidecar.app.licensing.schema import Feature, LicenseContext, LicenseStatus
from sidecar.tests.test_pf23_override_suffix_roundtrip import rust_lookup_l1
from sidecar.tests.test_pf28_edge_coverage import OutageRedis, _exact


def _lite_context() -> LicenseContext:
    return LicenseContext(status=LicenseStatus.MISSING, message="No active license in Redis")


def _allow_bloom(policy_dir: Path) -> BloomFilter:
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    bloom = BloomFilter(
        size_bits=int(current.get("bloom_bits") or 4096),
        num_hashes=int(current.get("bloom_hashes") or 5),
    )
    bloom._bytes = bytearray((policy_dir / current["files"]["allow_bloom"]).read_bytes())
    return bloom


@pytest.fixture
def breaker_closed():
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
def category_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, breaker_closed):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 10)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)
    monkeypatch.setattr(config_mod, "CDN_DEDICATED_SUFFIXES", set())
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", set())
    monkeypatch.setattr(config_mod, "CDN_SHARED_SUFFIXES", set())
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)
    monkeypatch.setattr(sb, "_SNAPSHOT_BUILD_LOCK_TTL_SECONDS", 1)
    monkeypatch.setattr(sb, "_SNAPSHOT_BUILD_LOCK_RENEW_SECONDS", 0.25, raising=False)
    redis_fake = OutageRedis(allow={"good.test", "example.net"})
    monkeypatch.setattr(database_mod, "redis_client", redis_fake)
    monkeypatch.setattr(database_mod, "background_leader_value", "sidecar-test")
    sb._snapshot_lock_holders.clear()
    sb._rebuild_lock = asyncio.Lock()
    getattr(sb, "_lag_oldest_uncovered", {}).clear()
    getattr(sb, "_lag_first_seen_behind", {}).clear()
    getattr(sb, "_covering_local_holders", {}).clear()
    getattr(sb, "_covering_local_expiry", {}).clear()

    scheduled: list[str] = []
    monkeypatch.setattr(
        hooks, "schedule_edge_policy_rebuild", lambda tenant_id="global": scheduled.append(tenant_id)
    )

    def use(ctx: LicenseContext) -> None:
        async def _ctx(*_a, **_k):
            return ctx

        monkeypatch.setattr(sb, "get_license_context", _ctx)
        monkeypatch.setattr(license_store, "resolve_license_context", _ctx)

    yield (redis_fake, tmp_path), use, scheduled

    sb._snapshot_lock_holders.clear()
    getattr(sb, "_lag_oldest_uncovered", {}).clear()
    getattr(sb, "_lag_first_seen_behind", {}).clear()
    getattr(sb, "_covering_local_holders", {}).clear()
    getattr(sb, "_covering_local_expiry", {}).clear()


@pytest.mark.asyncio
async def test_pf15d_category_block_host_leaves_allow_sets(category_env) -> None:
    """Allow-listed host in a block category must not stay on the allow path."""
    (redis_fake, policy_dir), use, scheduled = category_env
    use(_lite_context())

    checker = guard.require_feature(Feature.CATEGORY_BLOCKING)
    assert await checker(_lite_context()) is not None

    await sb.build_edge_policy_snapshot("global")
    assert rust_lookup_l1(policy_dir, "example.net")[0] == "Allow"
    assert "example.net" in _exact(policy_dir)["allow"]
    assert _allow_bloom(policy_dir).might_contain("example.net") is True

    await category_service.add_domains_to_category(
        "global", "qa16lat", ["example.net", "qa16-unlisted.example"]
    )
    assert scheduled == ["global"]
    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out

    exact = _exact(policy_dir)
    assert "example.net" in exact["block"]
    assert "qa16-unlisted.example" in exact["block"]
    # Binding: leave the allow path so L1 cannot answer AllowBloom / AllowExact.
    assert "example.net" not in exact["allow"], exact["allow"]
    assert _allow_bloom(policy_dir).might_contain("example.net") is False
    assert rust_lookup_l1(policy_dir, "example.net") == ("Block", "BlockExact")
    assert rust_lookup_l1(policy_dir, "qa16-unlisted.example") == ("Block", "BlockExact")


@pytest.mark.asyncio
async def test_pf15d_unlisted_category_host_still_block_exact(category_env) -> None:
    """Unlisted category hosts must keep the fast BlockExact path (no regression)."""
    (_redis_fake, policy_dir), use, _scheduled = category_env
    use(_lite_context())

    await category_service.add_domains_to_category(
        "global", "qa16only", ["qa16-lat-only.example"]
    )
    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out
    assert "qa16-lat-only.example" in _exact(policy_dir)["block"]
    assert rust_lookup_l1(policy_dir, "qa16-lat-only.example") == ("Block", "BlockExact")
    # Never present on allow sets.
    assert "qa16-lat-only.example" not in _exact(policy_dir)["allow"]
    assert _allow_bloom(policy_dir).might_contain("qa16-lat-only.example") is False


@pytest.mark.asyncio
async def test_pf15d_generation_moved_during_build_schedules_cover(category_env, monkeypatch) -> None:
    """Attempt16 run3 skew: covered raised to start-gen while gen moved → schedule cover now.

    Without this, coverage waits for the leader's 5 s cover_if_behind tick
    ("change 35 not covered (covered=33)").
    """
    (redis_fake, _policy_dir), use, scheduled = category_env
    use(_lite_context())
    await redis_fake.set("tenant:global:swg:policy_generation", "33")

    real_read = sb._read_policy_generation
    calls = {"n": 0}

    async def read_then_bump(tenant_id: str = "global"):
        gen = await real_read(tenant_id)
        calls["n"] += 1
        # After the build has read start-gen once, concurrent writes bump the counter.
        if calls["n"] == 1:
            await redis_fake.set("tenant:global:swg:policy_generation", "35")
        return gen

    monkeypatch.setattr(sb, "_read_policy_generation", read_then_bump)
    # Clear the schedule mock's list of category-route schedules; we want build-time covers.
    scheduled.clear()
    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out
    covered = await sb.read_covered_change_number("global")
    assert covered == 33
    assert "global" in scheduled, "build must schedule a covering rebuild when gen moved"


@pytest.mark.asyncio
async def test_pf15d_covering_at_latest_generation_schedules_nothing(category_env) -> None:
    """Stable gen after a covering build: no second schedule and no debounce waiter left.

    Gate/review residual for pf15-category: a covering rebuild that already reached the
    latest generation must not queue ``edge_policy_debounce`` (no extra rebuild / loop).
    """
    (redis_fake, _policy_dir), use, scheduled = category_env
    use(_lite_context())
    await redis_fake.set("tenant:global:swg:policy_generation", "7")
    await sb.raise_covered_change_number("global", 7)

    scheduled.clear()
    hooks._pending.clear()
    hooks._rerun.clear()
    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out
    covered = await sb.read_covered_change_number("global")
    assert covered == 7
    assert scheduled == [], scheduled
    assert hooks._pending == {}
    assert hooks._rerun == set()

    # Direct helper: start-gen already equals latest → still nothing.
    latest = await sb._schedule_rebuild_if_generation_moved("global", 7)
    assert latest == 7
    assert scheduled == []
    assert hooks._pending == {}
