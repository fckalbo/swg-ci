"""W2-PF26 round 3: close r2 review — fence TOCTOU, category writers, lag gauge, bell category."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
import yaml

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.categories import service as category_service
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.notifications import preferences
from sidecar.tests.test_pf26_build_lock import TtlFakeRedis


class CategoryFakeRedis(TtlFakeRedis):
    """TtlFakeRedis plus generic set ops for category block keys."""

    def __init__(self, *, allow=(), block=()):
        super().__init__(allow=allow, block=block)
        self._generic_sets: dict[str, set[str]] = {}

    def _bucket(self, key: str) -> set[str]:
        if "whitelist" in key or "blocklist" in key:
            return self._set_for(key)
        return self._generic_sets.setdefault(key, set())

    async def sadd(self, key, *members):
        bucket = self._bucket(key)
        before = len(bucket)
        bucket.update(str(m) for m in members)
        return len(bucket) - before

    async def srem(self, key, *members):
        bucket = self._generic_sets.get(key) or self._bucket(key)
        n = 0
        for m in members:
            if str(m) in bucket:
                bucket.discard(str(m))
                n += 1
        return n

    async def scard(self, key):
        if key in self._generic_sets:
            return len(self._generic_sets[key])
        return await super().scard(key)

    async def smembers(self, key):
        if key in self._generic_sets:
            return set(self._generic_sets[key])
        return await super().smembers(key)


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


async def _set_generation(redis: TtlFakeRedis, n: int, tenant: str = "global") -> None:
    await redis.set(f"tenant:{tenant}:swg:policy_generation", str(n))


def _write_live_manifest(policy_dir: Path, *, generation: int, version: int, marker: str) -> None:
    """Simulate another builder's published current.json (newer generation/version)."""
    policy_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "tenant_id": "global",
        "version": version,
        "policy_generation": generation,
        "content_hash": f"marker-{marker}",
        "built_at": "2099-01-01T00:00:00+00:00",
        "files": {"exact": f"global-v{version}.exact.json"},
        "marker": marker,
    }
    (policy_dir / "current.json").write_text(json.dumps(payload), encoding="utf-8")
    (policy_dir / f"global-v{version}.exact.json").write_text(
        json.dumps({"tenant_id": "global", "version": version, "allow": [], "block": [marker]}),
        encoding="utf-8",
    )


# ---- P2 fence TOCTOU ----


@pytest.mark.asyncio
async def test_stale_builder_does_not_overwrite_newer_disk_after_lock_expires(env, monkeypatch) -> None:
    """Expire the Redis lock between the fence check and the write while a second
    builder's newer generation is already on disk; the first must not overwrite it
    and must not raise ``covered``.
    """
    redis, policy_dir = env
    await _set_generation(redis, 2)
    await sb.raise_covered_change_number("global", 1)

    real_holds = sb._holds_snapshot_build_lock
    raced = {"done": False}

    async def holds_then_second_builder_publishes(tid: str) -> bool:
        ok = await real_holds(tid)
        if ok and not raced["done"]:
            raced["done"] = True
            # Lock expires / is stolen after the fence check returned true.
            await redis.delete(f"{sb._SNAPSHOT_BUILD_LOCK_PREFIX}{tid}")
            sb._snapshot_lock_holders.clear()
            # Second builder publishes a newer generation onto disk and covers it.
            _write_live_manifest(policy_dir, generation=5, version=50, marker="from-builder-b")
            await sb.raise_covered_change_number(tid, 5)
        return ok

    monkeypatch.setattr(sb, "_holds_snapshot_build_lock", holds_then_second_builder_publishes)

    out = await sb.build_edge_policy_snapshot("global")
    assert out.get("skipped") is True, out
    assert out.get("reason") in {"snapshot_build_lock_lost", "stale_behind_disk"}, out

    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    assert current.get("marker") == "from-builder-b"
    assert current.get("policy_generation") == 5
    assert current.get("version") == 50
    assert await sb.read_covered_change_number("global") == 5


@pytest.mark.asyncio
async def test_content_unchanged_heartbeat_does_not_overwrite_newer_disk(env, monkeypatch) -> None:
    """Heartbeat write for content_unchanged must also refuse a newer on-disk snapshot."""
    redis, policy_dir = env
    # Seed a live snapshot so content can be "unchanged".
    await _set_generation(redis, 3)
    first = await sb.build_edge_policy_snapshot("global")
    assert not first.get("skipped"), first
    covered_before = await sb.read_covered_change_number("global")
    assert covered_before == 3

    real_holds = sb._holds_snapshot_build_lock
    raced = {"done": False}

    async def holds_then_newer_on_disk(tid: str) -> bool:
        ok = await real_holds(tid)
        # Only race on the post-baseline heartbeat path (current.json already live).
        if ok and not raced["done"] and (policy_dir / "current.json").is_file():
            raced["done"] = True
            await redis.delete(f"{sb._SNAPSHOT_BUILD_LOCK_PREFIX}{tid}")
            sb._snapshot_lock_holders.clear()
            _write_live_manifest(policy_dir, generation=9, version=99, marker="newer-heartbeat")
            await sb.raise_covered_change_number(tid, 9)
        return ok

    monkeypatch.setattr(sb, "_holds_snapshot_build_lock", holds_then_newer_on_disk)
    # Same lists / same generation → content_unchanged path.
    out = await sb.build_edge_policy_snapshot("global")
    assert out.get("skipped") is True, out
    assert out.get("reason") == "stale_behind_disk", out
    # Must not have heartbeated over builder B, and must not lower covered.
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    assert current.get("marker") == "newer-heartbeat"
    assert current.get("policy_generation") == 9
    assert await sb.read_covered_change_number("global") == 9
    assert raced["done"] is True


def test_live_snapshot_outranks_helper() -> None:
    """Disk with higher generation, or same generation with higher version, outranks."""
    assert hasattr(sb, "_live_snapshot_outranks")
    assert sb._live_snapshot_outranks({"policy_generation": 5, "version": 1}, generation=4, version=99) is True
    assert sb._live_snapshot_outranks({"policy_generation": 5, "version": 10}, generation=5, version=9) is True
    assert sb._live_snapshot_outranks({"policy_generation": 5, "version": 10}, generation=5, version=10) is False
    assert sb._live_snapshot_outranks({"policy_generation": 5, "version": 10}, generation=6, version=1) is False
    assert sb._live_snapshot_outranks({}, generation=1, version=1) is False


def test_live_snapshot_outranks_unknown_candidate_generation() -> None:
    """Disk with a known generation outranks a candidate whose generation is None (W2-PF26 r5)."""
    # Known-gen disk must not be overwritten by an unknown-gen candidate, even at a higher version.
    assert sb._live_snapshot_outranks(
        {"policy_generation": 10, "version": 50}, generation=None, version=51
    ) is True
    assert sb._live_snapshot_outranks(
        {"policy_generation": 10, "version": 50}, generation=None, version=1
    ) is True
    # No disk generation → fall back to version-only comparison.
    assert sb._live_snapshot_outranks({"version": 50}, generation=None, version=49) is True
    assert sb._live_snapshot_outranks({"version": 50}, generation=None, version=51) is False
    assert sb._live_snapshot_outranks({}, generation=None, version=1) is False


@pytest.mark.asyncio
async def test_unknown_generation_build_does_not_overwrite_known_disk_gen(env, monkeypatch) -> None:
    """When ``_read_policy_generation`` fails, refuse publish over a disk that already has a gen.

    Must return ``stale_behind_disk`` (waiter keeps retrying) and must not raise covered.
    """
    redis, policy_dir = env
    await sb.raise_covered_change_number("global", 9)
    _write_live_manifest(policy_dir, generation=10, version=50, marker="known-gen-disk")

    async def gen_read_fails(_tid: str) -> int | None:
        raise RuntimeError("simulated policy generation GET failure")

    # ``_read_policy_generation`` catches and returns None; patch at the call site used by build.
    async def read_returns_none(tid: str) -> int | None:
        try:
            await gen_read_fails(tid)
        except Exception:
            return None
        return None

    monkeypatch.setattr(sb, "_read_policy_generation", read_returns_none)

    out = await sb.build_edge_policy_snapshot("global")
    assert out.get("skipped") is True, out
    assert out.get("reason") == "stale_behind_disk", out

    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    assert current.get("marker") == "known-gen-disk"
    assert current.get("policy_generation") == 10
    assert current.get("version") == 50
    assert await sb.read_covered_change_number("global") == 9


def test_compile_and_write_snapshot_files_does_not_publish_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Compile writes versioned artifacts only; live pointers require the fenced helper."""
    import inspect

    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)
    sig = inspect.signature(sb._compile_and_write_snapshot_files)
    assert "publish_live" not in sig.parameters

    out_dir = tmp_path / "global"
    manifest = sb._compile_and_write_snapshot_files(
        tid="global",
        version=7,
        content_hash="hash-r5",
        prefix="global-v7",
        out_dir=out_dir,
        allow_bloom_domains=["a.example"],
        block_bloom_domains=["b.example"],
        exact_allow=["a.example"],
        exact_block=["b.example"],
        scan_meta={
            "allow_total": 1,
            "block_total": 1,
            "allow_bloom_count": 1,
            "block_bloom_count": 1,
            "allow_scanned": 1,
            "block_scanned": 1,
            "snapshot_cap": 100,
            "allow_truncated": False,
            "block_truncated": False,
        },
        tenant_wildcard_bases=set(),
        policy_generation=3,
    )
    assert (out_dir / "global-v7.json").is_file()
    assert not (out_dir / "current.json").exists()
    assert not (out_dir / "wasm_plugin_config.json").exists()
    assert manifest.get("version") == 7


# ---- P2 category writers ----


@pytest.mark.asyncio
async def test_category_add_and_clear_bump_generation_and_schedule(monkeypatch) -> None:
    """Category add/clear must invalidate (generation bump) then schedule edge rebuild."""
    redis = CategoryFakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(category_service, "get_active_lic_id", AsyncMock(return_value="lic-test"))

    scheduled: list[str] = []

    def _sched(tenant_id: str = "global") -> None:
        scheduled.append(tenant_id)

    monkeypatch.setattr(
        "sidecar.app.edge_policy.hooks.schedule_edge_policy_rebuild",
        _sched,
    )

    gen_key = "tenant:global:swg:policy_generation"
    assert await redis.get(gen_key) is None

    scheduled.clear()
    out = await category_service.add_domains_to_category("global", "gambling", ["bad.example"])
    assert out["added"] >= 1
    assert await redis.get(gen_key) == "1"
    assert "global" in scheduled

    scheduled.clear()
    await category_service.clear_category("global", "gambling")
    assert await redis.get(gen_key) == "2"
    assert "global" in scheduled


@pytest.mark.asyncio
async def test_category_routes_add_clear_bump_and_schedule(monkeypatch) -> None:
    """Routes POST domains / DELETE category follow the same bump+schedule contract."""
    from sidecar.app.auth import Identity
    from sidecar.app.routes import categories as cat_routes

    redis = CategoryFakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(category_service, "get_active_lic_id", AsyncMock(return_value="lic-test"))
    # W10 A18: the routes write the admin trail first and refuse without it; give them one.
    from fastapi import Request

    from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta

    monkeypatch.setattr(database_mod, "admin_audit_collection", MemColl())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", MemMeta())
    request = Request({"type": "http", "headers": [], "client": ("203.0.113.5", 50123)})

    scheduled: list[str] = []
    monkeypatch.setattr(
        "sidecar.app.edge_policy.hooks.schedule_edge_policy_rebuild",
        lambda tenant_id="global": scheduled.append(tenant_id),
    )

    principal = Identity(user_id="admin", tenant_id="global", claims={}, roles=["policy_editor"])
    body = cat_routes.CategoryDomainsBody(domains=["cat-block.example"])
    await cat_routes.add_category_domains("phishing", body, request=request, principal=principal, _lic=object())  # type: ignore[arg-type]
    assert await redis.get("tenant:global:swg:policy_generation") == "1"
    assert "global" in scheduled

    scheduled.clear()
    await cat_routes.clear_category("phishing", request=request, principal=principal, _lic=object())  # type: ignore[arg-type]
    assert await redis.get("tenant:global:swg:policy_generation") == "2"
    assert "global" in scheduled


# ---- P2 lag / age gauge multiprocess + alert expr ----


def test_edge_snapshot_gauges_use_livemax_multiprocess_mode() -> None:
    """Dead gunicorn workers must not stick lag/age series (match other sidecar gauges)."""
    assert getattr(sb.swg_edge_snapshot_change_lag_seconds, "_multiprocess_mode", None) == "livemax"
    assert getattr(sb.swg_edge_snapshot_age_seconds, "_multiprocess_mode", None) == "livemax"


def test_edge_snapshot_alert_exprs_drop_pid_label() -> None:
    """Alert expressions must be independent of the multiproc ``pid`` label."""
    rules_path = Path(__file__).resolve().parents[2] / "monitoring" / "prometheus" / "alert-rules.yml"
    data = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    by_name: dict[str, str] = {}
    for group in data.get("groups") or []:
        for rule in group.get("rules") or []:
            name = rule.get("alert") or rule.get("record")
            if name:
                by_name[str(name)] = str(rule.get("expr") or "")
    lag = by_name["EdgePolicyChangeLag"]
    age = by_name["EdgePolicySnapshotStale"]
    assert "max without (pid)" in lag.replace(" ", "") or "max without (pid)" in lag
    assert "swg_edge_snapshot_change_lag_seconds" in lag
    assert "max without (pid)" in age.replace(" ", "") or "max without (pid)" in age
    assert "swg_edge_snapshot_age_seconds" in age


# ---- P3 bell category ----


def test_edge_policy_change_lag_is_locked_system_category() -> None:
    """EdgePolicyChangeLag must map next to EnvoyRestarted in the locked system category."""
    assert preferences.category_for("EnvoyRestarted", "critical") == "system"
    assert preferences.category_for("EdgePolicyChangeLag", "warning") == "system"
    assert preferences._NAME_CATEGORY["EdgePolicyChangeLag"] == "system"


# ---- Writer walk (report table source) ----


def test_category_service_writers_include_invalidate_and_schedule() -> None:
    """Static check: add/clear bodies mention invalidate + schedule (no silent edge miss)."""
    import inspect

    add_src = inspect.getsource(category_service.add_domains_to_category)
    clear_src = inspect.getsource(category_service.clear_category)
    for src, label in ((add_src, "add"), (clear_src, "clear")):
        assert "invalidate_domain_cache_pattern" in src, label
        assert "schedule_edge_policy_rebuild" in src, label
