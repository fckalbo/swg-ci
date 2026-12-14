"""W2-D fix round 1: reload stamps the pre-scan generation only (mid-scan bump stays stale)."""

from __future__ import annotations

import pytest

from sidecar.app import blocklist_local, config, database
from sidecar.app.policy.cache_invalidation import invalidate_domain_cache_pattern
from sidecar.tests.test_f108_list_replica_refresh import _ScanRedis, _reset_blocklist


@pytest.mark.asyncio
async def test_generation_bump_during_sscan_leaves_replica_stale(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", True)
    monkeypatch.setattr(config, "BLOCKLIST_LOAD_TIMEOUT_SECONDS", 5.0)
    tenant = "global"
    bl_key = f"tenant:{tenant}:swg:blocklist"
    redis = _ScanRedis()
    monkeypatch.setattr(database, "redis_client", redis)
    monkeypatch.setattr(blocklist_local.database, "redis_client", redis)
    _reset_blocklist(monkeypatch)

    await redis.sadd(bl_key, "old.example")
    blocklist_local._bulk[tenant] = frozenset({"old.example"})
    blocklist_local._loaded_generation[tenant] = 1
    await redis.set(f"tenant:{tenant}:swg:policy_generation", "2")

    # Mid-scan: generation advances and a new member appears (once).
    original_sscan = redis.sscan
    bumped = {"done": False}

    async def sscan_with_bump(key: str, cursor: int = 0, count: int = 100, match: str | None = None):
        if not bumped["done"]:
            bumped["done"] = True
            await redis.sadd(bl_key, "new.example")
            await invalidate_domain_cache_pattern(tenant, "new.example")
        return await original_sscan(key, cursor=cursor, count=count, match=match)

    monkeypatch.setattr(redis, "sscan", sscan_with_bump)

    await blocklist_local.refresh_tenant_from_redis(tenant)
    # Stamped for the generation observed before the scan (2), while current is 3.
    assert blocklist_local._loaded_generation.get(tenant) == 2
    assert await redis.get(f"tenant:{tenant}:swg:policy_generation") == "3"
    assert blocklist_local._replica_is_stale(tenant, 3) is True

    # Next request reloads and sees the change.
    await blocklist_local.ensure_tenant_loaded(tenant)
    assert blocklist_local.is_domain_blocklisted(tenant, "new.example") is True
    assert blocklist_local._replica_is_stale(tenant, 3) is False
