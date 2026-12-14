"""W3-X: exception / rule expiry — removed through the normal path (F-053 part).

Fake clock: an expired allow/block/override is removed, an admin trail row is written,
and policy generation is bumped. Appeal approvals default to a 7-day expiry.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import admin, admin_appeals, config, database
from sidecar.app.auth import Identity, get_tenant_key
from sidecar.tests.coalesce_fakes import ClockRedis

APP_TENANT = "global"


class _SetRedis(ClockRedis):
    def __init__(self) -> None:
        super().__init__()
        self._sets: dict[str, set[str]] = {}
        self._hashes: dict[str, dict[str, str]] = {}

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

    async def sismember(self, key: str, member: str) -> bool:
        return str(member) in self._sets.get(key, set())

    async def smembers(self, key: str):
        return set(self._sets.get(key, set()))

    async def scard(self, key: str) -> int:
        return len(self._sets.get(key, set()))

    async def hset(self, key: str, field: str = None, value: str = None, mapping=None) -> int:
        h = self._hashes.setdefault(key, {})
        if mapping:
            h.update({str(k): str(v) for k, v in mapping.items()})
            return len(mapping)
        h[str(field)] = str(value)
        return 1

    async def hget(self, key: str, field: str):
        return (self._hashes.get(key) or {}).get(str(field))

    async def hgetall(self, key: str):
        return dict(self._hashes.get(key) or {})

    async def hdel(self, key: str, *fields: str) -> int:
        h = self._hashes.get(key) or {}
        n = 0
        for f in fields:
            if str(f) in h:
                del h[str(f)]
                n += 1
        return n

    async def publish(self, *_a, **_k) -> int:
        return 1


@pytest.fixture
def redis(monkeypatch):
    r = _SetRedis()
    monkeypatch.setattr(database, "redis_client", r)
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config, "EDGE_POLICY_ENABLED", False)
    return r


def _principal() -> Identity:
    return Identity(user_id="editor", tenant_id=APP_TENANT, claims={}, roles=["admin", "policy_editor"])


async def _bump(redis, tenant, _domain):
    key = get_tenant_key("swg:policy_generation", tenant_id=tenant)
    cur = int((await redis.get(key)) or "0")
    await redis.set(key, str(cur + 1))


@pytest.mark.asyncio
async def test_expired_allow_removed_trail_and_generation(monkeypatch, redis):
    """Fake clock past expires_at: allow entry removed, trail written, generation bumped."""
    from sidecar.app import admin_whitelist, rule_expiry

    audit = AsyncMock()
    monkeypatch.setattr(admin_whitelist, "write_audit_entry", audit)
    monkeypatch.setattr(admin_whitelist, "whitelist_manager", MagicMock())
    monkeypatch.setattr(admin_whitelist.whitelist_manager, "note_manual_whitelist", AsyncMock())
    wl_local = MagicMock()
    wl_local.note_local_remove = MagicMock()
    wl_local.publish_remove = AsyncMock()
    wl_local._current_policy_generation = AsyncMock(return_value=0)
    monkeypatch.setattr(admin_whitelist, "whitelist_local", wl_local)

    async def bump(tenant, domain):
        await _bump(redis, tenant, domain)

    monkeypatch.setattr(admin_whitelist, "invalidate_domain_cache_pattern", bump)

    domain = "temp-allow.example"
    await redis.sadd(get_tenant_key("swg:whitelist", tenant_id=APP_TENANT), domain)
    past = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    await rule_expiry.set_rule_expiry(APP_TENANT, "allow", domain, past + timedelta(minutes=2))

    removed = await rule_expiry.sweep_expired_rules(now=past + timedelta(minutes=3))
    assert any(r.get("domain") == domain and r.get("kind") == "allow" for r in removed)
    assert domain not in redis._sets.get(get_tenant_key("swg:whitelist", tenant_id=APP_TENANT), set())
    assert await redis.get(get_tenant_key("swg:policy_generation", tenant_id=APP_TENANT)) == "1"
    assert audit.await_count >= 1
    docs = [c.args[2] for c in audit.await_args_list if len(c.args) >= 3]
    assert docs, "expected write_audit_entry(coll, meta, doc)"
    assert any(
        d.get("user_id") == "system" or "remove" in str(d.get("action", "")).lower()
        for d in docs
    )


@pytest.mark.asyncio
async def test_expired_block_and_override_removed(monkeypatch, redis):
    from sidecar.app import rule_expiry

    audit = AsyncMock()
    monkeypatch.setattr(admin, "write_audit_entry", audit)

    async def bump(tenant, domain):
        await _bump(redis, tenant, domain)

    monkeypatch.setattr(admin, "invalidate_domain_cache_pattern", bump)

    now = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)
    await redis.sadd(get_tenant_key("swg:blocklist", tenant_id=APP_TENANT), "bad.example")
    await redis.hset(get_tenant_key("swg:overrides", tenant_id=APP_TENANT), "force.example", "allow")
    await rule_expiry.set_rule_expiry(APP_TENANT, "block", "bad.example", now - timedelta(seconds=1))
    await rule_expiry.set_rule_expiry(APP_TENANT, "override", "force.example", now - timedelta(seconds=1))

    removed = await rule_expiry.sweep_expired_rules(now=now)
    kinds = {(r["kind"], r["domain"]) for r in removed}
    assert ("block", "bad.example") in kinds
    assert ("override", "force.example") in kinds
    assert "bad.example" not in redis._sets.get(get_tenant_key("swg:blocklist", tenant_id=APP_TENANT), set())
    assert "force.example" not in redis._hashes.get(get_tenant_key("swg:overrides", tenant_id=APP_TENANT), {})
    assert int(await redis.get(get_tenant_key("swg:policy_generation", tenant_id=APP_TENANT)) or "0") >= 2


@pytest.mark.asyncio
async def test_unexpired_rule_kept(monkeypatch, redis):
    from sidecar.app import rule_expiry

    now = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)
    await redis.sadd(get_tenant_key("swg:whitelist", tenant_id=APP_TENANT), "keep.example")
    await rule_expiry.set_rule_expiry(APP_TENANT, "allow", "keep.example", now + timedelta(days=1))
    removed = await rule_expiry.sweep_expired_rules(now=now)
    assert removed == []
    assert "keep.example" in redis._sets.get(get_tenant_key("swg:whitelist", tenant_id=APP_TENANT), set())


@pytest.mark.asyncio
async def test_appeal_approve_defaults_seven_day_expiry(monkeypatch, redis):
    """Access-request approval from the appeal queue defaults to 7 days."""
    from bson import ObjectId

    from sidecar.app import rule_expiry
    from sidecar.app.models import AppealIdRequest

    oid = ObjectId()
    doc = {
        "_id": oid,
        "status": "pending",
        "tenant_id": APP_TENANT,
        "wildcard_pattern": "*.temp.example",
    }

    class _Appeals:
        async def find_one(self, q):
            return None

        async def find_one_and_update(self, q, update, return_document=None):
            return dict(doc)

        async def update_one(self, *_a, **_k):
            return MagicMock()

    monkeypatch.setattr(admin_appeals, "_require_appeals_coll", lambda: None)
    monkeypatch.setattr(database, "appeals_collection", _Appeals())
    monkeypatch.setattr(database, "sync_active_wildcard_bases", AsyncMock())
    monkeypatch.setattr(admin_appeals, "_audit", AsyncMock())
    await redis.sadd(get_tenant_key("swg:suggested_wildcards", tenant_id=APP_TENANT), "*.temp.example")

    fixed_now = datetime(2026, 3, 10, 8, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(rule_expiry, "utc_now", lambda: fixed_now)

    await admin_appeals.appeals_approve(AppealIdRequest(appeal_id=str(oid)), _principal())
    exp = await rule_expiry.get_rule_expiry(APP_TENANT, "wildcard", "*.temp.example")
    assert exp is not None
    assert exp == fixed_now + timedelta(days=7)


@pytest.mark.asyncio
async def test_blocklist_add_accepts_expires_at(monkeypatch, redis):
    """Blocklist add stores expires_at for the sweeper (owned admin.py path)."""
    from sidecar.app import rule_expiry

    monkeypatch.setattr(admin, "write_audit_entry", AsyncMock())
    monkeypatch.setattr(admin, "invalidate_domain_cache_pattern", AsyncMock())

    req_cls = getattr(admin, "BlocklistAddRequest", None)
    assert req_cls is not None, "admin.BlocklistAddRequest with optional expires_at is required"
    await admin.add_blocklist(
        req_cls(domain="brief.example", expires_at="2026-12-10T12:00:00+00:00"),
        _principal(),
    )
    assert "brief.example" in redis._sets.get(get_tenant_key("swg:blocklist", tenant_id=APP_TENANT), set())
    exp = await rule_expiry.get_rule_expiry(APP_TENANT, "block", "brief.example")
    assert exp == datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)


# --- W3-X r2: expiry at decision time (independent of sweep / leader) ---

# Bound documented for tests and report: next policy lookup consults swg:rule_expiry
# (one Redis HGET or the local replica's expiry overlay). Not the leader sweep.
DECISION_TIME_BOUND = "next policy lookup (≤ one Redis HGET of swg:rule_expiry)"


@pytest.mark.asyncio
async def test_expired_allow_not_honoured_when_sweep_stopped(monkeypatch, redis):
    """(a) Allow with expires_at in the past is not honoured even if the sweep never runs."""
    from sidecar.app import rule_expiry, whitelist_local
    from sidecar.app.policy import repository

    monkeypatch.setattr(config, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", False)

    domain = "expired-allow.example"
    past = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    await redis.sadd(get_tenant_key("swg:whitelist", tenant_id=APP_TENANT), domain)
    await rule_expiry.set_rule_expiry(APP_TENANT, "allow", domain, past)
    # Sweep deliberately not called — entry remains in swg:whitelist.
    assert domain in redis._sets.get(get_tenant_key("swg:whitelist", tenant_id=APP_TENANT), set())

    monkeypatch.setattr(rule_expiry, "utc_now", lambda: past + timedelta(minutes=5))

    # Local replica path must also refuse (CTO checklist named whitelist_local).
    whitelist_local._bulk[APP_TENANT] = frozenset({domain})
    whitelist_local._overlay.pop(APP_TENANT, None)
    assert whitelist_local.is_domain_whitelisted(APP_TENANT, domain) is False

    assert await repository.is_whitelisted(f"https://{domain}/", tenant_id=APP_TENANT) is False


@pytest.mark.asyncio
async def test_allow_stops_applying_when_expires_during_test(monkeypatch, redis):
    """(b) An allow that expires during the test stops applying within DECISION_TIME_BOUND."""
    from sidecar.app import rule_expiry
    from sidecar.app.policy import repository

    monkeypatch.setattr(config, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", False)

    domain = "soon-expire.example"
    t0 = datetime(2026, 4, 1, 10, 0, 0, tzinfo=timezone.utc)
    expires = t0 + timedelta(seconds=30)
    await redis.sadd(get_tenant_key("swg:whitelist", tenant_id=APP_TENANT), domain)
    await rule_expiry.set_rule_expiry(APP_TENANT, "allow", domain, expires)

    clock = {"now": t0}

    def _now():
        return clock["now"]

    monkeypatch.setattr(rule_expiry, "utc_now", _now)

    assert await repository.is_whitelisted(f"https://{domain}/", tenant_id=APP_TENANT) is True

    # Advance past expires_at; next lookup must refuse (bound = next policy lookup).
    clock["now"] = expires + timedelta(seconds=1)
    assert rule_expiry.DECISION_TIME_BOUND == DECISION_TIME_BOUND
    assert await repository.is_whitelisted(f"https://{domain}/", tenant_id=APP_TENANT) is False
    # Entry may still sit in Redis until the sweep cleans up.
    assert domain in redis._sets.get(get_tenant_key("swg:whitelist", tenant_id=APP_TENANT), set())


@pytest.mark.asyncio
async def test_expired_override_and_block_not_honoured_without_sweep(monkeypatch, redis):
    """Expired block/override must not apply on the verdict path while still in Redis."""
    from sidecar.app import rule_expiry
    from sidecar.app.policy import repository

    monkeypatch.setattr(config, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", False)

    now = datetime(2026, 5, 1, 8, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(rule_expiry, "utc_now", lambda: now)

    await redis.sadd(get_tenant_key("swg:blocklist", tenant_id=APP_TENANT), "expired-block.example")
    await redis.hset(
        get_tenant_key("swg:overrides", tenant_id=APP_TENANT),
        "expired-override.example",
        "allow",
    )
    await rule_expiry.set_rule_expiry(
        APP_TENANT, "block", "expired-block.example", now - timedelta(seconds=1)
    )
    await rule_expiry.set_rule_expiry(
        APP_TENANT, "override", "expired-override.example", now - timedelta(seconds=1)
    )

    assert await repository.is_blocklisted("https://expired-block.example/", tenant_id=APP_TENANT) is False
    assert await repository.get_override("https://expired-override.example/", tenant_id=APP_TENANT) in (
        None,
        False,
        "",
    )


@pytest.mark.asyncio
async def test_allow_fail_closed_when_expiry_meta_unreadable(monkeypatch, redis):
    """W3-X r4: if swg:rule_expiry cannot be read for an allow, the allow must not apply."""
    from sidecar.app import rule_expiry
    from sidecar.app.policy import repository

    monkeypatch.setattr(config, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", False)

    domain = "allow-meta-down.example"
    await redis.sadd(get_tenant_key("swg:whitelist", tenant_id=APP_TENANT), domain)
    # Seed a future expiry so a successful read would still honour the allow; then break reads.
    future = datetime(2099, 1, 1, tzinfo=timezone.utc)
    await rule_expiry.set_rule_expiry(APP_TENANT, "allow", domain, future)
    rule_expiry._local_expiry.clear()  # force Redis HGET on the next decision

    async def _boom(key, field):
        if "rule_expiry" in str(key):
            raise ConnectionError("redis rule_expiry hget unreachable")
        return await redis.__class__.hget(redis, key, field)

    monkeypatch.setattr(redis, "hget", _boom)

    assert await repository.is_whitelisted(f"https://{domain}/", tenant_id=APP_TENANT) is False
    # Helper contract: allow/wildcard inactive when meta unread.
    assert await rule_expiry.is_rule_active(APP_TENANT, "allow", domain) is False


@pytest.mark.asyncio
async def test_block_may_stay_when_expiry_meta_unreadable(monkeypatch, redis):
    """W3-X r4: blocks may keep applying when expiry meta cannot be read (allows fail closed)."""
    from sidecar.app import rule_expiry
    from sidecar.app.policy import repository

    monkeypatch.setattr(config, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", False)

    domain = "block-meta-down.example"
    await redis.sadd(get_tenant_key("swg:blocklist", tenant_id=APP_TENANT), domain)
    future = datetime(2099, 1, 1, tzinfo=timezone.utc)
    await rule_expiry.set_rule_expiry(APP_TENANT, "block", domain, future)
    rule_expiry._local_expiry.clear()

    async def _boom(key, field):
        if "rule_expiry" in str(key):
            raise ConnectionError("redis rule_expiry hget unreachable")
        return await redis.__class__.hget(redis, key, field)

    monkeypatch.setattr(redis, "hget", _boom)

    assert await repository.is_blocklisted(f"https://{domain}/", tenant_id=APP_TENANT) is True
    assert await rule_expiry.is_rule_active(APP_TENANT, "block", domain) is True


@pytest.mark.asyncio
async def test_wildcard_fail_closed_when_expiry_meta_unreadable(monkeypatch, redis):
    """W3-X r5 P4: if swg:rule_expiry cannot be read for a wildcard, the wildcard must not apply."""
    from sidecar.app import rule_expiry
    from sidecar.app.policy import repository

    monkeypatch.setattr(config, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", False)

    base = "wc-meta-down.example"
    pattern = f"*.{base}"
    await redis.sadd(get_tenant_key("swg:active_wildcard_bases", tenant_id=APP_TENANT), base)
    future = datetime(2099, 1, 1, tzinfo=timezone.utc)
    await rule_expiry.set_rule_expiry(APP_TENANT, "wildcard", pattern, future)
    rule_expiry._local_expiry.clear()

    async def _boom(key, field):
        if "rule_expiry" in str(key):
            raise ConnectionError("redis rule_expiry hget unreachable")
        return await redis.__class__.hget(redis, key, field)

    monkeypatch.setattr(redis, "hget", _boom)

    assert await repository.is_whitelisted(f"https://host.{base}/", tenant_id=APP_TENANT) is False
    assert await rule_expiry.is_rule_active(APP_TENANT, "wildcard", pattern) is False
