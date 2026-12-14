"""F-108: every worker refreshes in-memory block/allow list replicas (not only the leader).

Bound: before answering classify, a worker whose replica generation is older than
``swg:policy_generation`` reloads from Redis (one generation GET + optional SSCAN).
Pub/Sub also runs on every worker so typical lag is well under that bound.
"""

from __future__ import annotations

from typing import Any

import pytest

from sidecar.app import blocklist_local, config, database, whitelist_local
from sidecar.app.policy.cache_invalidation import invalidate_domain_cache_pattern
from sidecar.tests.coalesce_fakes import ClockRedis


class _ScanRedis(ClockRedis):
    """ClockRedis plus the set commands list reload uses."""

    def __init__(self) -> None:
        super().__init__()
        self._sets: dict[str, set[str]] = {}

    async def sadd(self, key: str, *members: str) -> int:
        bucket = self._sets.setdefault(key, set())
        before = len(bucket)
        bucket.update(str(m) for m in members)
        return len(bucket) - before

    async def srem(self, key: str, *members: str) -> int:
        bucket = self._sets.get(key)
        if not bucket:
            return 0
        n = 0
        for m in members:
            if str(m) in bucket:
                bucket.discard(str(m))
                n += 1
        return n

    async def sscan(
        self, key: str, cursor: int = 0, count: int = 100, match: str | None = None
    ) -> tuple[int, list[str]]:
        members = sorted(self._sets.get(key, set()))
        return 0, members


@pytest.fixture
def scan_redis(monkeypatch: pytest.MonkeyPatch) -> _ScanRedis:
    r = _ScanRedis()
    monkeypatch.setattr(database, "redis_client", r)
    monkeypatch.setattr(blocklist_local.database, "redis_client", r)
    monkeypatch.setattr(whitelist_local.database, "redis_client", r)
    return r


def _reset_blocklist(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(blocklist_local, "_bulk", {})
    monkeypatch.setattr(blocklist_local, "_overlay", {})
    monkeypatch.setattr(blocklist_local, "_poll_tenants", set())
    monkeypatch.setattr(blocklist_local, "_tenant_init_locks", {})
    if hasattr(blocklist_local, "_loaded_generation"):
        monkeypatch.setattr(blocklist_local, "_loaded_generation", {})


def _reset_whitelist(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(whitelist_local, "_bulk", {})
    monkeypatch.setattr(whitelist_local, "_overlay", {})
    monkeypatch.setattr(whitelist_local, "_poll_tenants", set())
    monkeypatch.setattr(whitelist_local, "_tenant_init_locks", {})
    if hasattr(whitelist_local, "_loaded_generation"):
        monkeypatch.setattr(whitelist_local, "_loaded_generation", {})


@pytest.mark.asyncio
async def test_f108_two_workers_follower_reloads_blocklist_before_answer(
    monkeypatch: pytest.MonkeyPatch, scan_redis: _ScanRedis
) -> None:
    """Two workers share Redis. After the leader removes a domain and bumps the generation,
    the follower must not keep blocking it on the next ``ensure_tenant_loaded``."""
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", True)
    monkeypatch.setattr(config, "BLOCKLIST_LOAD_TIMEOUT_SECONDS", 5.0)
    domain = "untrusted.example"
    tenant = "global"
    bl_key = f"tenant:{tenant}:swg:blocklist"

    # Both workers started with the domain loaded (leader already removed it from Redis).
    await scan_redis.sadd(bl_key, domain)
    _reset_blocklist(monkeypatch)
    blocklist_local._bulk[tenant] = frozenset({domain})
    blocklist_local._poll_tenants.add(tenant)
    if hasattr(blocklist_local, "_loaded_generation"):
        blocklist_local._loaded_generation[tenant] = 0

    # Leader path: remove from Redis, bump generation, local remove.
    await scan_redis.srem(bl_key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    assert await scan_redis.get(f"tenant:{tenant}:swg:policy_generation") == "1"

    # Follower is not the background leader and still holds the stale bulk snapshot.
    monkeypatch.setattr(database, "background_leader", False)
    monkeypatch.setattr(blocklist_local.database, "background_leader", False)
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is True

    # Next classify on the follower must reload before answering.
    await blocklist_local.ensure_tenant_loaded(tenant)
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is False


@pytest.mark.asyncio
async def test_f108_two_workers_follower_reloads_allowlist_before_answer(
    monkeypatch: pytest.MonkeyPatch, scan_redis: _ScanRedis
) -> None:
    """Same for the allow list: generation bump forces follower reload before answer."""
    monkeypatch.setattr(config, "WHITELIST_LOCAL_ENABLED", True)
    monkeypatch.setattr(config, "WHITELIST_LOAD_TIMEOUT_SECONDS", 5.0)
    domain = "trusted.example"
    tenant = "global"
    wl_key = f"tenant:{tenant}:swg:whitelist"

    await scan_redis.sadd(wl_key, domain)
    _reset_whitelist(monkeypatch)
    whitelist_local._bulk[tenant] = frozenset({domain})
    whitelist_local._poll_tenants.add(tenant)
    if hasattr(whitelist_local, "_loaded_generation"):
        whitelist_local._loaded_generation[tenant] = 0

    await scan_redis.srem(wl_key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)

    monkeypatch.setattr(database, "background_leader", False)
    assert whitelist_local.is_domain_whitelisted(tenant, domain) is True

    await whitelist_local.ensure_tenant_loaded(tenant)
    assert whitelist_local.is_domain_whitelisted(tenant, domain) is False


@pytest.mark.asyncio
async def test_f108_blocklist_pubsub_runs_on_follower_workers() -> None:
    """Pub/Sub must not gate on ``background_leader`` (followers need reload events)."""
    import inspect

    src = inspect.getsource(blocklist_local._pubsub_loop)
    assert "while not database.background_leader" not in src


@pytest.mark.asyncio
async def test_f108_publish_reload_bumps_policy_generation(
    monkeypatch: pytest.MonkeyPatch, scan_redis: _ScanRedis
) -> None:
    """Bulk reload hooks bump ``swg:policy_generation`` via ``publish_reload``."""
    monkeypatch.setattr(config, "EDGE_POLICY_ENABLED", False)
    await blocklist_local.publish_reload("global")
    assert await scan_redis.get("tenant:global:swg:policy_generation") == "1"
    await whitelist_local.publish_reload("global")
    assert await scan_redis.get("tenant:global:swg:policy_generation") == "2"
