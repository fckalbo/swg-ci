"""W2-PF22 (proof attempt 8, N10 + P4) + round-2 restamp / stamp-0.

Redis is the truth. After a reload, a worker's local replica must not keep blocking (or
allowing) a host that Redis no longer holds. QA saw the other worker keep answering
``block|block_list`` for 62–133 s because ``refresh_tenant_from_redis`` retained overlay
hosts absent from the new SSCAN as "pending", and ``note_local_remove`` ran only in the
writer worker.

P4: a single allow-list remove must be incremental (no full million-member SSCAN).
Round 2: incremental remove may restamp only when the replica was current and the
generation moved by exactly this change; unknown overlay stamps must not drop on reload.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock

import pytest

from sidecar.app import blocklist_local, config, database, whitelist_local
from sidecar.app.policy.cache_invalidation import invalidate_domain_cache_pattern
from sidecar.tests.conftest import FakeRedis


class _WorkerMem:
    """One gunicorn worker's in-process replica (module globals are per-process)."""

    def __init__(self) -> None:
        self.bulk: dict[str, frozenset[str]] = {}
        self.overlay: dict[str, Any] = {}
        self.loaded_generation: dict[str, int] = {}
        self.poll_tenants: set[str] = set()
        self.tenant_init_locks: dict[str, Any] = {}


def _install(mod: Any, mem: _WorkerMem, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mod, "_bulk", mem.bulk)
    monkeypatch.setattr(mod, "_overlay", mem.overlay)
    monkeypatch.setattr(mod, "_loaded_generation", mem.loaded_generation)
    monkeypatch.setattr(mod, "_poll_tenants", mem.poll_tenants)
    monkeypatch.setattr(mod, "_tenant_init_locks", mem.tenant_init_locks)


@pytest.fixture
def shared_redis(monkeypatch: pytest.MonkeyPatch) -> FakeRedis:
    r = FakeRedis()
    monkeypatch.setattr(database, "redis_client", r)
    monkeypatch.setattr(blocklist_local.database, "redis_client", r)
    monkeypatch.setattr(whitelist_local.database, "redis_client", r)
    # policy_set_scan reads database.redis_client for SSCAN
    from sidecar.app import policy_set_scan

    monkeypatch.setattr(policy_set_scan.database, "redis_client", r)
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", True)
    monkeypatch.setattr(config, "WHITELIST_LOCAL_ENABLED", True)
    monkeypatch.setattr(config, "BLOCKLIST_LOAD_TIMEOUT_SECONDS", 5.0)
    monkeypatch.setattr(config, "WHITELIST_LOAD_TIMEOUT_SECONDS", 5.0)
    monkeypatch.setattr(config, "EDGE_POLICY_ENABLED", False)
    monkeypatch.setattr(config, "BLOCKLIST_PUBSUB_ENABLED", True)
    monkeypatch.setattr(config, "WHITELIST_PUBSUB_ENABLED", True)
    return r


def _bl_key(tenant: str = "global") -> str:
    return f"tenant:{tenant}:swg:blocklist"


def _wl_key(tenant: str = "global") -> str:
    return f"tenant:{tenant}:swg:whitelist"


def _redis_has(redis: FakeRedis, key: str, domain: str) -> bool:
    return domain in redis.sets.get(key, set())


async def _deliver_blocklist(msg: dict[str, Any]) -> None:
    await blocklist_local._handle_pub_message(json.dumps(msg))


async def _deliver_whitelist(msg: dict[str, Any]) -> None:
    await whitelist_local._handle_pub_message(json.dumps(msg))


# ---------------------------------------------------------------------------
# Block list: three required cases
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pf22_block_add_on_a_remove_on_a_b_clear_after_reload(
    monkeypatch: pytest.MonkeyPatch, shared_redis: FakeRedis
) -> None:
    """Add on A, remove on A; after one reload B must not block."""
    tenant, domain = "global", "qa-n10-a.example"
    a, b = _WorkerMem(), _WorkerMem()
    key = _bl_key(tenant)

    _install(blocklist_local, a, monkeypatch)
    await shared_redis.sadd(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    blocklist_local.note_local_add(tenant, domain)
    add_msg = {"v": 1, "op": "add", "tenant_id": tenant, "domain": domain}

    _install(blocklist_local, b, monkeypatch)
    await _deliver_blocklist(add_msg)
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is True

    _install(blocklist_local, a, monkeypatch)
    await shared_redis.srem(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    blocklist_local.note_local_remove(tenant, domain)
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is False
    remove_msg = {"v": 1, "op": "remove", "tenant_id": tenant, "domain": domain}

    _install(blocklist_local, b, monkeypatch)
    assert hasattr(blocklist_local, "publish_remove")
    await _deliver_blocklist(remove_msg)
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is False
    assert _redis_has(shared_redis, key, domain) is False


@pytest.mark.asyncio
async def test_pf22_block_add_on_a_remove_on_b_both_clear(
    monkeypatch: pytest.MonkeyPatch, shared_redis: FakeRedis
) -> None:
    """Add on A, remove on B; both workers match Redis (not blocked)."""
    tenant, domain = "global", "qa-n10-b.example"
    a, b = _WorkerMem(), _WorkerMem()
    key = _bl_key(tenant)

    _install(blocklist_local, a, monkeypatch)
    await shared_redis.sadd(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    blocklist_local.note_local_add(tenant, domain)

    _install(blocklist_local, b, monkeypatch)
    await _deliver_blocklist({"v": 1, "op": "add", "tenant_id": tenant, "domain": domain})
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is True

    # Remove lands on B (the peer that only ever saw the add via Pub/Sub).
    await shared_redis.srem(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    blocklist_local.note_local_remove(tenant, domain)
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is False
    remove_msg = {"v": 1, "op": "remove", "tenant_id": tenant, "domain": domain}

    _install(blocklist_local, a, monkeypatch)
    assert hasattr(blocklist_local, "publish_remove")
    await _deliver_blocklist(remove_msg)
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is False

    _install(blocklist_local, b, monkeypatch)
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is False


@pytest.mark.asyncio
async def test_pf22_block_add_remove_readd(
    monkeypatch: pytest.MonkeyPatch, shared_redis: FakeRedis
) -> None:
    """Add → remove → re-add: both workers end matching Redis (blocked)."""
    tenant, domain = "global", "qa-n10-c.example"
    a, b = _WorkerMem(), _WorkerMem()
    key = _bl_key(tenant)

    _install(blocklist_local, a, monkeypatch)
    await shared_redis.sadd(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    blocklist_local.note_local_add(tenant, domain)

    _install(blocklist_local, b, monkeypatch)
    await _deliver_blocklist({"v": 1, "op": "add", "tenant_id": tenant, "domain": domain})

    _install(blocklist_local, a, monkeypatch)
    await shared_redis.srem(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    blocklist_local.note_local_remove(tenant, domain)
    remove_msg = {"v": 1, "op": "remove", "tenant_id": tenant, "domain": domain}

    _install(blocklist_local, b, monkeypatch)
    assert hasattr(blocklist_local, "publish_remove")
    await _deliver_blocklist(remove_msg)
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is False

    _install(blocklist_local, a, monkeypatch)
    await shared_redis.sadd(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    blocklist_local.note_local_add(tenant, domain)

    _install(blocklist_local, b, monkeypatch)
    await _deliver_blocklist({"v": 1, "op": "add", "tenant_id": tenant, "domain": domain})
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is True

    _install(blocklist_local, a, monkeypatch)
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is True
    assert _redis_has(shared_redis, key, domain) is True


# ---------------------------------------------------------------------------
# Allow list: the same three
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pf22_allow_add_on_a_remove_on_a_b_clear_after_reload(
    monkeypatch: pytest.MonkeyPatch, shared_redis: FakeRedis
) -> None:
    tenant, domain = "global", "qa-n10-wl-a.example"
    a, b = _WorkerMem(), _WorkerMem()
    key = _wl_key(tenant)

    _install(whitelist_local, a, monkeypatch)
    await shared_redis.sadd(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    whitelist_local.note_local_add(tenant, domain)

    _install(whitelist_local, b, monkeypatch)
    await _deliver_whitelist({"v": 1, "op": "add", "tenant_id": tenant, "domain": domain})
    assert whitelist_local.is_domain_whitelisted(tenant, domain) is True

    _install(whitelist_local, a, monkeypatch)
    await shared_redis.srem(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    assert hasattr(whitelist_local, "note_local_remove"), "allow-list remove must be incremental"
    whitelist_local.note_local_remove(tenant, domain)
    assert whitelist_local.is_domain_whitelisted(tenant, domain) is False

    _install(whitelist_local, b, monkeypatch)
    assert hasattr(whitelist_local, "publish_remove")
    await _deliver_whitelist({"v": 1, "op": "remove", "tenant_id": tenant, "domain": domain})
    assert whitelist_local.is_domain_whitelisted(tenant, domain) is False


@pytest.mark.asyncio
async def test_pf22_allow_add_on_a_remove_on_b_both_clear(
    monkeypatch: pytest.MonkeyPatch, shared_redis: FakeRedis
) -> None:
    tenant, domain = "global", "qa-n10-wl-b.example"
    a, b = _WorkerMem(), _WorkerMem()
    key = _wl_key(tenant)

    _install(whitelist_local, a, monkeypatch)
    await shared_redis.sadd(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    whitelist_local.note_local_add(tenant, domain)

    _install(whitelist_local, b, monkeypatch)
    await _deliver_whitelist({"v": 1, "op": "add", "tenant_id": tenant, "domain": domain})

    await shared_redis.srem(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    assert hasattr(whitelist_local, "note_local_remove")
    whitelist_local.note_local_remove(tenant, domain)

    _install(whitelist_local, a, monkeypatch)
    assert hasattr(whitelist_local, "publish_remove")
    await _deliver_whitelist({"v": 1, "op": "remove", "tenant_id": tenant, "domain": domain})
    assert whitelist_local.is_domain_whitelisted(tenant, domain) is False

    _install(whitelist_local, b, monkeypatch)
    assert whitelist_local.is_domain_whitelisted(tenant, domain) is False


@pytest.mark.asyncio
async def test_pf22_allow_add_remove_readd(
    monkeypatch: pytest.MonkeyPatch, shared_redis: FakeRedis
) -> None:
    tenant, domain = "global", "qa-n10-wl-c.example"
    a, b = _WorkerMem(), _WorkerMem()
    key = _wl_key(tenant)

    _install(whitelist_local, a, monkeypatch)
    await shared_redis.sadd(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    whitelist_local.note_local_add(tenant, domain)

    _install(whitelist_local, b, monkeypatch)
    await _deliver_whitelist({"v": 1, "op": "add", "tenant_id": tenant, "domain": domain})

    _install(whitelist_local, a, monkeypatch)
    await shared_redis.srem(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    assert hasattr(whitelist_local, "note_local_remove")
    whitelist_local.note_local_remove(tenant, domain)

    _install(whitelist_local, b, monkeypatch)
    assert hasattr(whitelist_local, "publish_remove")
    await _deliver_whitelist({"v": 1, "op": "remove", "tenant_id": tenant, "domain": domain})

    _install(whitelist_local, a, monkeypatch)
    await shared_redis.sadd(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    whitelist_local.note_local_add(tenant, domain)

    _install(whitelist_local, b, monkeypatch)
    await _deliver_whitelist({"v": 1, "op": "add", "tenant_id": tenant, "domain": domain})
    assert whitelist_local.is_domain_whitelisted(tenant, domain) is True

    _install(whitelist_local, a, monkeypatch)
    assert whitelist_local.is_domain_whitelisted(tenant, domain) is True


# ---------------------------------------------------------------------------
# Burst + incremental remove
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pf22_burst_30_interleaved_both_workers_match_redis(
    monkeypatch: pytest.MonkeyPatch, shared_redis: FakeRedis
) -> None:
    """30 interleaved add/remove across two workers; both match Redis exactly at the end."""
    tenant = "global"
    a, b = _WorkerMem(), _WorkerMem()
    bl_key, wl_key = _bl_key(tenant), _wl_key(tenant)
    hosts = [f"qa-burst-{i}.example" for i in range(15)]

    assert hasattr(blocklist_local, "publish_remove")
    assert hasattr(whitelist_local, "publish_remove")

    async def fanout_bl(op: str, domain: str) -> None:
        msg = {"v": 1, "op": op, "tenant_id": tenant, "domain": domain}
        if op == "reload":
            msg = {"v": 1, "op": "reload", "tenant_id": tenant}
        other = b if blocklist_local._bulk is a.bulk else a
        here = a if blocklist_local._bulk is a.bulk else b
        _install(blocklist_local, other, monkeypatch)
        await _deliver_blocklist(msg if op != "reload" else {"v": 1, "op": "reload", "tenant_id": tenant})
        _install(blocklist_local, here, monkeypatch)

    async def fanout_wl(op: str, domain: str) -> None:
        other = b if whitelist_local._bulk is a.bulk else a
        here = a if whitelist_local._bulk is a.bulk else b
        _install(whitelist_local, other, monkeypatch)
        if op == "remove":
            await _deliver_whitelist({"v": 1, "op": "remove", "tenant_id": tenant, "domain": domain})
        elif op == "add":
            await _deliver_whitelist({"v": 1, "op": "add", "tenant_id": tenant, "domain": domain})
        else:
            await _deliver_whitelist({"v": 1, "op": "reload", "tenant_id": tenant})
        _install(whitelist_local, here, monkeypatch)

    # Seed empty replicas on both workers.
    _install(blocklist_local, a, monkeypatch)
    await blocklist_local.refresh_tenant_from_redis(tenant)
    _install(blocklist_local, b, monkeypatch)
    await blocklist_local.refresh_tenant_from_redis(tenant)
    _install(whitelist_local, a, monkeypatch)
    await whitelist_local.refresh_tenant_from_redis(tenant)
    _install(whitelist_local, b, monkeypatch)
    await whitelist_local.refresh_tenant_from_redis(tenant)

    ops: list[tuple[str, str, str]] = []
    for i, host in enumerate(hosts):
        # 15 block add/remove pairs interleaved with allow add/remove → 30 changes.
        if i % 2 == 0:
            ops.append(("block", "add", host))
            ops.append(("block", "remove", host))
        else:
            ops.append(("allow", "add", host))
            ops.append(("allow", "remove", host))
    assert len(ops) == 30

    for n, (kind, op, host) in enumerate(ops):
        writer = a if n % 2 == 0 else b
        if kind == "block":
            _install(blocklist_local, writer, monkeypatch)
            if op == "add":
                await shared_redis.sadd(bl_key, host)
                await invalidate_domain_cache_pattern(tenant, host)
                blocklist_local.note_local_add(tenant, host)
                await fanout_bl("add", host)
            else:
                await shared_redis.srem(bl_key, host)
                await invalidate_domain_cache_pattern(tenant, host)
                blocklist_local.note_local_remove(tenant, host)
                await fanout_bl("remove", host)
        else:
            _install(whitelist_local, writer, monkeypatch)
            if op == "add":
                await shared_redis.sadd(wl_key, host)
                await invalidate_domain_cache_pattern(tenant, host)
                whitelist_local.note_local_add(tenant, host)
                await fanout_wl("add", host)
            else:
                await shared_redis.srem(wl_key, host)
                await invalidate_domain_cache_pattern(tenant, host)
                assert hasattr(whitelist_local, "note_local_remove")
                whitelist_local.note_local_remove(tenant, host)
                await fanout_wl("remove", host)

    redis_block = set(shared_redis.sets.get(bl_key, set()))
    redis_allow = set(shared_redis.sets.get(wl_key, set()))

    for mem in (a, b):
        _install(blocklist_local, mem, monkeypatch)
        for host in hosts:
            assert blocklist_local.is_domain_blocklisted(tenant, host) is (host in redis_block)
        _install(whitelist_local, mem, monkeypatch)
        for host in hosts:
            assert whitelist_local.is_domain_whitelisted(tenant, host) is (host in redis_allow)

    assert redis_block == set()
    assert redis_allow == set()


@pytest.mark.asyncio
async def test_pf22_allow_single_remove_skips_full_loader(
    monkeypatch: pytest.MonkeyPatch, shared_redis: FakeRedis
) -> None:
    """A single allow-list remove must not SSCAN / full-refresh the set (P4 + ensure path)."""
    tenant, domain = "global", "qa-p4-wl.example"
    key = _wl_key(tenant)
    a = _WorkerMem()
    _install(whitelist_local, a, monkeypatch)

    # Pretend a large set is already loaded locally (no need to materialise 1e6 members).
    big = frozenset({f"seed-{i}.example" for i in range(1000)} | {domain})
    whitelist_local._bulk[tenant] = big
    await shared_redis.sadd(key, *list(big)[:50], domain)
    # Stamp replica current at gen 0, then one remove bumps to 1.
    whitelist_local._loaded_generation[tenant] = 0
    await shared_redis.set(f"tenant:{tenant}:swg:policy_generation", "0")

    refresh = AsyncMock(wraps=whitelist_local.refresh_tenant_from_redis)
    monkeypatch.setattr(whitelist_local, "refresh_tenant_from_redis", refresh)
    scan = AsyncMock(return_value=frozenset(x for x in big if x != domain))
    monkeypatch.setattr("sidecar.app.whitelist_local.scan_set_members", scan)
    monkeypatch.setattr("sidecar.app.policy_set_scan.scan_set_members", scan)

    await shared_redis.srem(key, domain)
    gen_before = 0
    await invalidate_domain_cache_pattern(tenant, domain)
    gen_after = int(await shared_redis.get(f"tenant:{tenant}:swg:policy_generation"))
    assert hasattr(whitelist_local, "note_local_remove")
    assert hasattr(whitelist_local, "publish_remove")
    whitelist_local.note_local_remove(tenant, domain, gen_before=gen_before, gen_after=gen_after)
    await whitelist_local.publish_remove(
        tenant, domain, gen_before=gen_before, gen_after=gen_after
    )

    assert whitelist_local.is_domain_whitelisted(tenant, domain) is False
    # Incremental path: domain gone from bulk without a full reload.
    assert domain not in whitelist_local._bulk.get(tenant, frozenset())
    refresh.assert_not_awaited()
    scan.assert_not_awaited()

    # Round-2 P3: next ensure must not SSCAN when this remove alone bumped the generation.
    await whitelist_local.ensure_tenant_loaded(tenant)
    refresh.assert_not_awaited()
    scan.assert_not_awaited()
    assert whitelist_local._loaded_generation.get(tenant) == gen_after


@pytest.mark.asyncio
async def test_pf22_block_reload_drops_removed_overlay_not_in_redis(
    monkeypatch: pytest.MonkeyPatch, shared_redis: FakeRedis
) -> None:
    """The exact N10 path: peer overlay from ``add``, then ``reload`` after Redis SREM.

    Before the fix, ``refresh_tenant_from_redis`` kept the host as pending and still blocked.
    """
    tenant, domain = "global", "www.wikipedia.org"
    b = _WorkerMem()
    key = _bl_key(tenant)

    await shared_redis.sadd(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)

    _install(blocklist_local, b, monkeypatch)
    await blocklist_local.refresh_tenant_from_redis(tenant)
    await _deliver_blocklist({"v": 1, "op": "add", "tenant_id": tenant, "domain": domain})
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is True

    await shared_redis.srem(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    # Peer only receives reload (writer's note_local_remove never runs here).
    await _deliver_blocklist({"v": 1, "op": "reload", "tenant_id": tenant})
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is False


# ---------------------------------------------------------------------------
# Round 2: restamp after incremental remove; unknown overlay stamp
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pf22_block_single_remove_restamps_no_sscan_on_ensure(
    monkeypatch: pytest.MonkeyPatch, shared_redis: FakeRedis
) -> None:
    """Current replica + this remove's own bump → restamp; next ensure skips SSCAN."""
    tenant, domain = "global", "qa-r2-bl-restamp.example"
    key = _bl_key(tenant)
    mem = _WorkerMem()
    _install(blocklist_local, mem, monkeypatch)

    seed = frozenset({domain, "other.example"})
    blocklist_local._bulk[tenant] = seed
    await shared_redis.sadd(key, domain, "other.example")
    await shared_redis.set(f"tenant:{tenant}:swg:policy_generation", "5")
    blocklist_local._loaded_generation[tenant] = 5

    scan = AsyncMock(return_value=frozenset({"other.example"}))
    monkeypatch.setattr("sidecar.app.blocklist_local.scan_set_members", scan)
    monkeypatch.setattr("sidecar.app.policy_set_scan.scan_set_members", scan)

    await shared_redis.srem(key, domain)
    gen_before = 5
    await invalidate_domain_cache_pattern(tenant, domain)
    gen_after = int(await shared_redis.get(f"tenant:{tenant}:swg:policy_generation"))
    assert gen_after == gen_before + 1
    blocklist_local.note_local_remove(tenant, domain, gen_before=gen_before, gen_after=gen_after)

    assert blocklist_local.is_domain_blocklisted(tenant, domain) is False
    assert blocklist_local._loaded_generation.get(tenant) == gen_after

    await blocklist_local.ensure_tenant_loaded(tenant)
    scan.assert_not_awaited()


@pytest.mark.asyncio
async def test_pf22_block_remove_leaves_stale_when_second_writer_bumps(
    monkeypatch: pytest.MonkeyPatch, shared_redis: FakeRedis
) -> None:
    """Another writer's add between gen_before and gen_after → leave stale; SSCAN enforces the add."""
    tenant = "global"
    removed, added = "qa-r2-removed.example", "qa-r2-added.example"
    key = _bl_key(tenant)
    mem = _WorkerMem()
    _install(blocklist_local, mem, monkeypatch)

    blocklist_local._bulk[tenant] = frozenset({removed})
    await shared_redis.sadd(key, removed)
    await shared_redis.set(f"tenant:{tenant}:swg:policy_generation", "10")
    blocklist_local._loaded_generation[tenant] = 10

    await shared_redis.srem(key, removed)
    gen_before = 10
    await invalidate_domain_cache_pattern(tenant, removed)  # 10 → 11
    # Second writer adds another host and bumps again (11 → 12).
    await shared_redis.sadd(key, added)
    await invalidate_domain_cache_pattern(tenant, added)
    gen_after = int(await shared_redis.get(f"tenant:{tenant}:swg:policy_generation"))
    assert gen_after == gen_before + 2

    blocklist_local.note_local_remove(tenant, removed, gen_before=gen_before, gen_after=gen_after)
    assert tenant not in blocklist_local._loaded_generation  # left stale

    scan = AsyncMock(return_value=frozenset({added}))
    monkeypatch.setattr("sidecar.app.blocklist_local.scan_set_members", scan)
    monkeypatch.setattr("sidecar.app.policy_set_scan.scan_set_members", scan)

    await blocklist_local.ensure_tenant_loaded(tenant)
    scan.assert_awaited()
    assert blocklist_local.is_domain_blocklisted(tenant, added) is True
    assert blocklist_local.is_domain_blocklisted(tenant, removed) is False


@pytest.mark.asyncio
async def test_pf22_block_remove_leaves_stale_when_generation_unreadable(
    monkeypatch: pytest.MonkeyPatch, shared_redis: FakeRedis
) -> None:
    """Unreadable generation around remove → leave stale so the next ensure SSCANs."""
    tenant, domain = "global", "qa-r2-gen-unreadable.example"
    key = _bl_key(tenant)
    mem = _WorkerMem()
    _install(blocklist_local, mem, monkeypatch)

    blocklist_local._bulk[tenant] = frozenset({domain})
    await shared_redis.sadd(key, domain)
    await shared_redis.set(f"tenant:{tenant}:swg:policy_generation", "3")
    blocklist_local._loaded_generation[tenant] = 3

    await shared_redis.srem(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    # Writer could not read gen_after (Redis error) → pass None.
    blocklist_local.note_local_remove(tenant, domain, gen_before=3, gen_after=None)
    assert tenant not in blocklist_local._loaded_generation

    scan = AsyncMock(return_value=frozenset())
    monkeypatch.setattr("sidecar.app.blocklist_local.scan_set_members", scan)
    monkeypatch.setattr("sidecar.app.policy_set_scan.scan_set_members", scan)
    # Make generation readable again for ensure's freshness check.
    await shared_redis.set(f"tenant:{tenant}:swg:policy_generation", "4")

    await blocklist_local.ensure_tenant_loaded(tenant)
    scan.assert_awaited()


@pytest.mark.asyncio
async def test_pf22_pubsub_remove_restamps_peer_when_gens_carried(
    monkeypatch: pytest.MonkeyPatch, shared_redis: FakeRedis
) -> None:
    """Pub/Sub remove carrying gen_before/gen_after restamps a current peer (no SSCAN)."""
    tenant, domain = "global", "qa-r2-peer-restamp.example"
    key = _bl_key(tenant)
    peer = _WorkerMem()
    _install(blocklist_local, peer, monkeypatch)

    blocklist_local._bulk[tenant] = frozenset({domain, "keep.example"})
    await shared_redis.sadd(key, domain, "keep.example")
    await shared_redis.set(f"tenant:{tenant}:swg:policy_generation", "7")
    blocklist_local._loaded_generation[tenant] = 7

    await shared_redis.srem(key, domain)
    await invalidate_domain_cache_pattern(tenant, domain)  # 7 → 8

    scan = AsyncMock(return_value=frozenset({"keep.example"}))
    monkeypatch.setattr("sidecar.app.blocklist_local.scan_set_members", scan)

    await _deliver_blocklist(
        {
            "v": 1,
            "op": "remove",
            "tenant_id": tenant,
            "domain": domain,
            "gen_before": 7,
            "gen_after": 8,
        }
    )
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is False
    assert blocklist_local._loaded_generation.get(tenant) == 8

    await blocklist_local.ensure_tenant_loaded(tenant)
    scan.assert_not_awaited()


@pytest.mark.asyncio
async def test_pf22_pubsub_add_unknown_gen_survives_missed_sscan(
    monkeypatch: pytest.MonkeyPatch, shared_redis: FakeRedis
) -> None:
    """Pub/Sub add with generation read failing: keep overlay across a missed SSCAN; clear when Redis has it."""
    tenant, domain = "global", "qa-r2-unknown-stamp.example"
    key = _bl_key(tenant)
    mem = _WorkerMem()
    _install(blocklist_local, mem, monkeypatch)

    blocklist_local._bulk[tenant] = frozenset()
    await shared_redis.set(f"tenant:{tenant}:swg:policy_generation", "2")
    blocklist_local._loaded_generation[tenant] = 2

    # Generation unreadable at add time.
    async def _gen_fail(_tid: str) -> int | None:
        return None

    monkeypatch.setattr(blocklist_local, "_current_policy_generation", _gen_fail)
    await _deliver_blocklist({"v": 1, "op": "add", "tenant_id": tenant, "domain": domain})
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is True

    # Concurrent reload whose SSCAN missed the host (Redis eventually-consistent / race).
    async def _gen_ok(_tid: str) -> int | None:
        return 2

    monkeypatch.setattr(blocklist_local, "_current_policy_generation", _gen_ok)
    monkeypatch.setattr(
        "sidecar.app.blocklist_local.scan_set_members",
        AsyncMock(return_value=frozenset()),  # missed
    )
    await blocklist_local.refresh_tenant_from_redis(tenant)
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is True, (
        "unknown stamp must survive a reload that missed the host"
    )

    # Next good reload sees the host in Redis → overlay cleared.
    await shared_redis.sadd(key, domain)
    monkeypatch.setattr(
        "sidecar.app.blocklist_local.scan_set_members",
        AsyncMock(return_value=frozenset({domain})),
    )
    await blocklist_local.refresh_tenant_from_redis(tenant)
    assert blocklist_local.is_domain_blocklisted(tenant, domain) is True
    assert domain not in (blocklist_local._overlay.get(tenant) or {})
