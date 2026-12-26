"""Redis and MongoDB clients, tenant collections, and HA background leader lock."""

import asyncio
import os
import secrets
import socket
from datetime import datetime, timezone
from typing import Any, Sequence

import redis.asyncio as aioredis
import motor.motor_asyncio
import logging
from pymongo.errors import DuplicateKeyError
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError
from prometheus_client import Counter

from . import config
from .auth import get_tenant_key, get_tenant_id
from .redis_client import create_async_redis_client

logger = logging.getLogger(__name__)


def _index_key_dict(keys: str | Sequence[tuple[str, int]] | dict[str, Any]) -> dict[str, Any]:
    if isinstance(keys, str):
        return {keys: 1}
    if isinstance(keys, dict):
        return dict(keys)
    return {str(field): int(direction) for field, direction in keys}


async def ensure_ttl_index(
    coll,
    *,
    keys: str | Sequence[tuple[str, int]],
    expire_after_seconds: int,
    name: str | None = None,
    keep_existing_ttl: bool = False,
) -> None:
    """Create a TTL index; if a non-TTL index already covers the same key, drop and recreate it.

    A TTL index with another day count is changed in place with ``collMod`` (or left as it is
    with ``keep_existing_ttl``). Fail closed: never drop ``_id`` or a unique index that shares
    the key pattern.
    """
    key_dict = _index_key_dict(keys)
    index_name = name or ("_".join(f"{k}_{v}" for k, v in key_dict.items()))
    existing_name: str | None = None
    existing_ttl: int | None = None
    existing_unique = False
    try:
        cursor = coll.list_indexes()
        if hasattr(cursor, "__aiter__"):
            async for idx in cursor:
                idx_key = idx.get("key") or {}
                if dict(idx_key) != key_dict:
                    continue
                existing_name = str(idx.get("name") or index_name)
                existing_unique = bool(idx.get("unique"))
                if "expireAfterSeconds" in idx:
                    try:
                        existing_ttl = int(idx["expireAfterSeconds"])
                    except (TypeError, ValueError):
                        existing_ttl = None
                else:
                    existing_ttl = None
                break
        elif asyncio.iscoroutine(cursor):
            # Test spies may return a bare coroutine; drain it and treat as no indexes.
            await cursor
    except Exception:
        logger.warning(
            "Could not list indexes on %s before TTL ensure; creating anyway",
            getattr(coll, "name", "?"),
            exc_info=True,
        )
    if existing_name is not None and existing_ttl == int(expire_after_seconds):
        return
    if existing_name is not None and existing_ttl is not None and keep_existing_ttl:
        return
    if existing_name is not None and existing_ttl is not None:
        # BE-02: a TTL index whose day count changed is moved in place with collMod: no window
        # without the index, no rebuild, nothing dropped.
        logger.info(
            "Updating Mongo TTL index %s on %s: expireAfterSeconds %s -> %s (collMod)",
            existing_name,
            getattr(coll, "name", "?"),
            existing_ttl,
            expire_after_seconds,
        )
        await coll.database.command(
            "collMod",
            coll.name,
            index={"name": existing_name, "expireAfterSeconds": int(expire_after_seconds)},
        )
        return
    if existing_name is not None:
        is_id = (
            existing_name in ("_id_", "_id")
            or list(key_dict.keys()) == ["_id"]
            or index_name in ("_id_", "_id")
        )
        if is_id or existing_unique:
            logger.error(
                "Refusing to drop protected Mongo index %s on %s for TTL "
                "(unique=%s, key=%s); fail closed",
                existing_name,
                getattr(coll, "name", "?"),
                existing_unique,
                key_dict,
            )
            raise RuntimeError(
                f"Refusing to replace protected index {existing_name!r} on "
                f"{getattr(coll, 'name', '?')} with a TTL index"
            )
        logger.info(
            "Replacing Mongo index %s on %s with TTL expireAfterSeconds=%s (was ttl=%s)",
            existing_name,
            getattr(coll, "name", "?"),
            expire_after_seconds,
            existing_ttl,
        )
        await coll.drop_index(existing_name)
    await coll.create_index(
        keys,
        expireAfterSeconds=int(expire_after_seconds),
        name=index_name,
    )

swg_leader_lock_renewal_failures_total = Counter(
    "swg_leader_lock_renewal_failures_total",
    "Renewal of the background leader Redis lock failed after all retries (split-brain guard triggered)",
)


class LeaderLockRenewalFailed(RuntimeError):
    """Raised when the leader lock could not be renewed; process should wind down background work."""


_LEADER_RENEW_BACKOFF_SEC = (1.0, 2.0, 4.0)
_ACQUIRE_LOCK_BACKOFF_SEC = (0.5, 1.0)
_LEADER_RENEW_LUA = """
if redis.call('get', KEYS[1]) == ARGV[1] then
  return redis.call('expire', KEYS[1], ARGV[2])
else
  return 0
end
"""
_LEADER_RELEASE_LUA = """
if redis.call('get', KEYS[1]) == ARGV[1] then
  return redis.call('del', KEYS[1])
else
  return 0
end
"""

redis_client: aioredis.Redis = None
mongo_collection = None
mongo_client: motor.motor_asyncio.AsyncIOMotorClient | None = None
admin_audit_collection = None
admin_audit_meta_collection = None
offline_heavy_actions_collection = None
siem_dead_letter_collection = None
script_executions_collection = None
admin_users_collection = None
user_preferences_collection = None
backups_meta_collection = None
acknowledged_logs_collection = None
appeals_collection = None
rbi_sessions_collection = None
dlp_events_collection = None
dlp_custom_rules_collection = None
dlp_cases_collection = None
investigation_cases_collection = None
ztna_apps_collection = None
casb_rules_collection = None
policy_packs_collection = None
audit_bundles_collection = None
report_artifacts_collection = None
report_schedules_collection = None
directory_groups_collection = None
access_groups_collection = None
access_grants_collection = None
saas_posture_connectors_collection = None
saas_posture_inventory_collection = None
saas_posture_findings_collection = None
identity_rules_collection = None
identity_rules_rev_collection = None
identity_rule_writes_collection = None
identity_rule_exceptions_collection = None
logger = logging.getLogger(__name__)

background_leader = False


def _new_leader_token() -> str:
    """Unique per container + worker. gunicorn preload_app imports this module once in the master
    (pid 1 in every container), so a pid-only token was the same everywhere: any replica's shutdown
    release deleted the live leader's lock and the old leader kept renewing it — two leaders."""
    return f"{socket.gethostname()}-{os.getpid()}-{secrets.token_hex(4)}"


background_leader_value = _new_leader_token()


def reset_leader_token() -> str:
    """Call once per worker after fork (app lifespan), before leader election."""
    global background_leader_value
    background_leader_value = _new_leader_token()
    return background_leader_value
background_leader_renew_task = None

# Set on app startup; signaled on process shutdown (lifespan teardown), not on leader demotion.
shutdown_event: asyncio.Event | None = None


def reset_shutdown_signal() -> None:
    """Create a fresh Event for this process (call once at startup)."""
    global shutdown_event
    shutdown_event = asyncio.Event()


# ---------- Connection lifecycle ----------
# How long the sidecar's start-up PING may take before it starts without Redis. The client's own
# connect timeout is 5 s with retries; this bounds the whole answer so an unreachable host cannot hold
# a booting worker near gunicorn's --timeout.
REDIS_START_PING_TIMEOUT_SECONDS = 5.0
# What "Redis does not answer" looks like: refused/unresolvable host, auth or loading errors (all
# redis ConnectionError), timeouts. A ResponseError (wrong type, bad script) is a bug, not an outage.
_PING_OUTAGE_ERRORS = (RedisConnectionError, RedisTimeoutError, OSError, asyncio.TimeoutError)


async def redis_ping_problem(*, timeout: float = REDIS_START_PING_TIMEOUT_SECONDS) -> str | None:
    """PING the shared client: ``None`` when Redis answered, else a short reason. Never raises on an outage."""
    client = redis_client
    if client is None:
        return "no Redis client"
    try:
        await asyncio.wait_for(client.ping(), timeout=timeout)
    except _PING_OUTAGE_ERRORS as exc:
        return f"{type(exc).__name__}: {exc}"[:200]
    return None


async def init_redis(*, tolerate_outage: bool = False) -> bool:
    """Create the global async Redis client and PING it.

    The client is created first and kept: redis-py opens connections per command, so the same
    client serves again as soon as Redis answers, without a restart.

    Args:
        tolerate_outage: The sidecar's lifespan passes True. A PING that fails is logged once at
            warning and the call returns False instead of raising: a uvicorn worker whose start-up
            raises makes gunicorn halt with exit 3, and Docker then restarts the whole sidecar in a
            loop until Redis is back (proof33 Lite run 5, diag18), taking Health, alerts and the
            fail-closed classify answers with it. The caller defers what needs Redis. Content
            workers and tooling keep the default and still fail fast.

    Returns:
        True when Redis answered PING; False when it did not (only with ``tolerate_outage``).

    Side effects:
        Sets module-global ``redis_client``; prints status to stdout.

    Raises:
        Client construction errors (bad ``REDIS_URL`` / ``REDIS_SENTINEL_HOSTS``) always.
        Redis connection errors unless ``tolerate_outage``.
    """
    global redis_client
    redis_client = create_async_redis_client()
    if not tolerate_outage:
        await redis_client.ping()
        print("✅ Redis connected")
        return True
    problem = await redis_ping_problem()
    if problem is None:
        print("✅ Redis connected")
        return True
    logger.warning(
        "Redis did not answer at start (%s); starting without it. Classify fails closed meanwhile, "
        "and the start-up steps that need Redis run once it answers.",
        problem,
    )
    return False


_WILDCARD_SYNC_ATTEMPTS = 20


class WildcardBasesChange:
    """What ``sync_active_wildcard_bases`` changed in ``swg:active_wildcard_bases``."""

    __slots__ = ("tenant_id", "added", "removed")

    def __init__(self, tenant_id: str, added: set[str], removed: set[str]) -> None:
        self.tenant_id = tenant_id
        self.added = added
        self.removed = removed

    def __bool__(self) -> bool:
        return bool(self.added or self.removed)


class WildcardBasesSyncConflict(RuntimeError):
    """The active wildcards kept changing under the sync; the bases set was not replaced."""


def _member_text(m: Any) -> str:
    return m.decode("utf-8") if isinstance(m, (bytes, bytearray)) else str(m)


def wildcard_bases_for(wildcards: Any) -> set[str]:
    """The bases set that exactly matches ``wildcards`` (``*.x`` -> ``x``; a bare name is its own base)."""
    bases: set[str] = set()
    for raw in wildcards or ():
        w = _member_text(raw).strip()
        base = w[2:] if w.startswith("*.") else w
        if base:
            bases.add(base)
    return bases


async def sync_active_wildcard_bases(
    tenant_id: str | None = None, *, all_tenants: bool = False
) -> "WildcardBasesChange | list[WildcardBasesChange]":
    """Make ``swg:active_wildcard_bases`` exactly match ``swg:active_wildcards`` for ``tenant_id``.

    BE-01: classify (``policy/repository.py``) and the edge suffix rules allow a whole site when
    its base is in this set, so a base whose wildcard was removed or expired must go. The set is
    replaced in one MULTI under WATCH of both keys (DEL, then SADD of the derived bases): readers
    never see it half-built, and a wildcard added or removed meanwhile makes EXEC abort and the
    sync start again. No wildcard left: the key is deleted. Returns what was added and removed
    (callers bump the policy generation and rebuild the edge snapshot when anything changed).
    Raises ``WildcardBasesSyncConflict`` when the wildcards keep changing for every attempt.

    ``all_tenants=True`` (start-up repair) syncs every tenant: see ``sync_all_active_wildcard_bases``.
    """
    if all_tenants:
        return await sync_all_active_wildcard_bases()
    resolved = (tenant_id or get_tenant_id() or "global").strip() or "global"
    return await _sync_tenant_wildcard_bases(resolved)


async def remove_active_wildcard(wildcard: str, *, tenant_id: str) -> WildcardBasesChange | None:
    """Remove ``wildcard`` from the active set, its ``wildcard_meta`` entry and its base, atomically.

    Round 2 (review P2): the SREM, the HDEL and the bases replace are one WATCH/MULTI, so a swap
    that fails leaves the wildcard and its base both in place (still listed, so the remove can be
    retried) instead of a gone wildcard whose base keeps allowing the site. Returns None when the
    wildcard is not active (nothing changed).
    """
    resolved = (tenant_id or "global").strip() or "global"
    return await _sync_tenant_wildcard_bases(resolved, remove=wildcard)


async def _sync_tenant_wildcard_bases(resolved: str, *, remove: str | None = None) -> WildcardBasesChange | None:
    """One tenant's exact replace (see ``sync_active_wildcard_bases``); with ``remove``, also the removal."""
    from redis.exceptions import WatchError

    tenant_key = get_tenant_key("swg:active_wildcards", tenant_id=resolved)
    base_key = get_tenant_key("swg:active_wildcard_bases", tenant_id=resolved)
    meta_key = get_tenant_key("swg:wildcard_meta", tenant_id=resolved)
    for _attempt in range(_WILDCARD_SYNC_ATTEMPTS):
        async with redis_client.pipeline(transaction=True) as pipe:
            try:
                await pipe.watch(tenant_key, base_key)
                wildcards = {_member_text(m) for m in (await pipe.smembers(tenant_key) or ())}
                if remove is not None:
                    if remove not in wildcards:
                        await pipe.unwatch()
                        return None
                    wildcards.discard(remove)
                current = {_member_text(m) for m in (await pipe.smembers(base_key) or ())}
                want = wildcard_bases_for(wildcards)
                if remove is None and want == current:
                    await pipe.unwatch()
                    return WildcardBasesChange(resolved, set(), set())
                pipe.multi()
                if remove is not None:
                    pipe.srem(tenant_key, remove)
                    pipe.hdel(meta_key, remove)
                if want != current:
                    pipe.delete(base_key)
                    if want:
                        pipe.sadd(base_key, *sorted(want))
                await pipe.execute()
                return WildcardBasesChange(resolved, want - current, current - want)
            except WatchError:
                continue
    raise WildcardBasesSyncConflict(
        f"active wildcards for tenant {resolved!r} changed during {_WILDCARD_SYNC_ATTEMPTS} sync attempts"
    )


_WILDCARD_KEY_SUFFIXES = (":swg:active_wildcards", ":swg:active_wildcard_bases")


async def sync_all_active_wildcard_bases() -> list[WildcardBasesChange]:
    """Start-up repair: sync the bases set of every tenant that has wildcards or bases.

    Boxes that ran the add-only sync hold bases of removed wildcards; this drops them. For each
    tenant whose set changed, the policy generation is bumped (classify caches) and the edge
    snapshot rebuild is scheduled.
    """
    tenants: set[str] = {"global"}
    for suffix in _WILDCARD_KEY_SUFFIXES:
        async for raw in redis_client.scan_iter(match=f"tenant:*{suffix}", count=500):
            key = _member_text(raw)
            if key.startswith("tenant:") and key.endswith(suffix):
                tid = key[len("tenant:") : -len(suffix)]
                if tid:
                    tenants.add(tid)
    changes: list[WildcardBasesChange] = []
    for tid in sorted(tenants):
        change = await _sync_tenant_wildcard_bases(tid)
        if not change:
            continue
        logger.warning(
            "Wildcard bases repaired tenant=%s removed=%s added=%s",
            tid,
            sorted(change.removed),
            sorted(change.added),
        )
        from .policy.cache_invalidation import invalidate_domain_cache_pattern

        await invalidate_domain_cache_pattern(tid, "*")
        if config.EDGE_POLICY_ENABLED:
            from .edge_policy.hooks import schedule_edge_policy_rebuild

            schedule_edge_policy_rebuild(tid)
        changes.append(change)
    return changes


async def _connect_mongo():
    """Connect the Motor client, bind the collection handles, and ping. Returns the swg database.

    Shared by init_mongo (sidecar) and init_mongo_worker (content workers): no index, no migration.
    """
    global mongo_collection, mongo_client, admin_audit_collection, admin_audit_meta_collection
    global offline_heavy_actions_collection, siem_dead_letter_collection
    global script_executions_collection, admin_users_collection, user_preferences_collection, backups_meta_collection
    global acknowledged_logs_collection, appeals_collection, rbi_sessions_collection, dlp_events_collection, dlp_custom_rules_collection
    global dlp_cases_collection, investigation_cases_collection, ztna_apps_collection
    global casb_rules_collection, policy_packs_collection, audit_bundles_collection
    global report_artifacts_collection, report_schedules_collection
    global directory_groups_collection, access_groups_collection, access_grants_collection
    global saas_posture_connectors_collection, saas_posture_inventory_collection
    global saas_posture_findings_collection
    global identity_rules_collection, identity_rules_rev_collection, identity_rule_writes_collection
    global identity_rule_exceptions_collection
    mongo_client = motor.motor_asyncio.AsyncIOMotorClient(config.MONGODB_URI, tz_aware=True)
    db = mongo_client["swg"]
    mongo_collection = db["requests"]
    admin_audit_collection = db["admin_audit"]
    admin_audit_meta_collection = db["admin_audit_meta"]
    offline_heavy_actions_collection = db["offline_heavy_actions"]
    siem_dead_letter_collection = db["siem_dead_letter"]
    script_executions_collection = db["script_executions"]
    admin_users_collection = db["admin_users"]
    user_preferences_collection = db["user_preferences"]
    backups_meta_collection = db["backups_meta"]
    acknowledged_logs_collection = db["acknowledged_logs"]
    appeals_collection = db["appeals"]
    rbi_sessions_collection = db["rbi_sessions"]
    dlp_events_collection = db["dlp_events"]
    dlp_custom_rules_collection = db["dlp_custom_rules"]
    dlp_cases_collection = db["dlp_cases"]
    investigation_cases_collection = db["investigation_cases"]
    ztna_apps_collection = db["ztna_apps"]
    casb_rules_collection = db["casb_rules"]
    policy_packs_collection = db["policy_packs"]
    audit_bundles_collection = db["audit_bundles"]
    report_artifacts_collection = db["report_artifacts"]
    report_schedules_collection = db["report_schedules"]
    directory_groups_collection = db["directory_groups"]
    access_groups_collection = db["access_groups"]
    access_grants_collection = db["access_grants"]
    saas_posture_connectors_collection = db["saas_posture_connectors"]
    saas_posture_inventory_collection = db["saas_posture_inventory"]
    saas_posture_findings_collection = db["saas_posture_findings"]
    # W11 s4: person and group web rules, and their per-tenant write revision (identity/rules.py).
    identity_rules_collection = db["identity_rules"]
    identity_rules_rev_collection = db["identity_rules_rev"]
    # W11 s4 round 2a: one receipt per rule write, in the write's own transaction (the store-timeout fence).
    identity_rule_writes_collection = db["identity_rule_writes"]
    # W11 s4 round 2b: D1 "more than their group" exceptions, written in the rule write's own transaction.
    identity_rule_exceptions_collection = db["identity_rule_exceptions"]
    await mongo_client.admin.command("ping")
    return db


async def init_mongo_worker():
    """Content workers (dlp-engine, dlp-worker, saas-posture-worker, mail-engine): connect and bind.

    Builds no index and runs no migration: those are the sidecar's (init_mongo). Each worker
    signs in with its own account, which holds only what its own code uses (W3-K r5,
    scripts/runtime/mongo-rs-init-compose.sh): no createIndex on the appliance's collections,
    no read of rbi_sessions.

    Raises:
        Propagates ping errors.
    """
    await _connect_mongo()
    print("✅ MongoDB connected (content worker: no index build, no migration)")


async def init_mongo():
    """Connect Motor client, bind collections, and ensure MongoDB indexes.

    Side effects:
        Sets module-global Mongo handles; prints status to stdout.

    Raises:
        Propagates ping or index-creation errors.
    """
    db = await _connect_mongo()
    await mongo_collection.create_index([("timestamp", -1)])
    await mongo_collection.create_index([("verdict", 1), ("timestamp", -1)])
    await mongo_collection.create_index([("verdict", 1), ("timestamp", -1), ("url", 1)])
    await mongo_collection.create_index([("user_id", 1), ("timestamp", -1)])
    await mongo_collection.create_index([("tenant_id", 1), ("timestamp", -1)])
    await db["learner_actions"].create_index([("timestamp", -1)])
    await db["offline_heavy_actions"].create_index([("timestamp", -1)])
    await db["threat_feed_ingestion"].create_index([("timestamp", -1)])
    # TTL only — a prior non-TTL create_index on the same key causes IndexOptionsConflict (85)
    # on second start / upgrade once the TTL index already exists.
    # BE-02: created at the install value only when missing. A TTL already there may carry the
    # day count saved in Settings > Retention: the start-up step (retention_settings) moves it to
    # the saved value once Redis answers, and it is never reset to the install value here.
    await ensure_ttl_index(
        db["admin_auth_log"],
        keys=[("timestamp", -1)],
        expire_after_seconds=config.ADMIN_AUTH_LOG_RETENTION_DAYS * 86400,
        name="timestamp_1",
        keep_existing_ttl=True,
    )
    await script_executions_collection.create_index([("started_at", -1)])
    await script_executions_collection.create_index([("script_name", 1), ("started_at", -1)])
    await admin_audit_collection.create_index("seq", unique=True)
    await admin_audit_collection.create_index([("tenant_id", 1), ("timestamp", -1)])
    await admin_users_collection.create_index("username", unique=True)
    await user_preferences_collection.create_index("username", unique=True)
    await backups_meta_collection.create_index([("created_at", -1)])
    await acknowledged_logs_collection.create_index(
        [("tenant_id", 1), ("service", 1), ("time_range.start", -1)]
    )
    await acknowledged_logs_collection.create_index([("created_by", 1), ("created_at", -1)])
    # TTL only — same IndexOptionsConflict risk as admin_auth_log on second start.
    await ensure_ttl_index(
        siem_dead_letter_collection,
        keys=[("failed_at", -1)],
        expire_after_seconds=config.SIEM_DEAD_LETTER_RETENTION_DAYS * 86400,
        name="failed_at_-1",
    )
    await dlp_events_collection.create_index([("tenant_id", 1), ("timestamp", -1)])
    await ensure_ttl_index(
        dlp_events_collection,
        keys=[("timestamp", -1)],
        expire_after_seconds=config.DLP_EVENTS_RETENTION_DAYS * 86400,
        name="timestamp_-1_ttl",
    )
    await dlp_events_collection.create_index("correlation_id", unique=True)
    await db["ai_event_chain"].create_index("seq", unique=True)
    await db["ai_event_chain"].create_index("event_id", unique=True)
    await db["ai_event_chain"].create_index([("received_at", 1)])
    # One checkpoint may follow a given predecessor: two concurrent seals of the same rows cannot both land.
    await db["ai_chain_checkpoints"].create_index("checkpoint.seq_from", unique=True)
    await dlp_events_collection.create_index([("triggered_rule", 1), ("timestamp", -1)])
    await dlp_events_collection.create_index([("tenant_id", 1), ("channel", 1), ("timestamp", -1)])
    await dlp_events_collection.create_index([("tenant_id", 1), ("file_hash", 1)])
    await dlp_events_collection.create_index([("tenant_id", 1), ("dest_class", 1), ("timestamp", -1)])
    # Wave 1b Compliance filters (violations / path / identity).
    await dlp_events_collection.create_index([("tenant_id", 1), ("risk_action", 1), ("timestamp", -1)])
    await dlp_events_collection.create_index([("tenant_id", 1), ("scan_path", 1), ("timestamp", -1)])
    await dlp_events_collection.create_index([("tenant_id", 1), ("user_id", 1), ("timestamp", -1)])
    await dlp_events_collection.create_index([("tenant_id", 1), ("device_id", 1), ("timestamp", -1)])
    await dlp_events_collection.create_index(
        [("tenant_id", 1), ("sensitivity_class", 1), ("timestamp", -1)]
    )
    await dlp_custom_rules_collection.create_index([("tenant_id", 1), ("updated_at", -1)])
    await dlp_custom_rules_collection.create_index("rule_id", unique=True)
    await dlp_custom_rules_collection.create_index([("tenant_id", 1), ("is_active", 1)])
    # E2: SOC case workflow (immutable dlp_events ledger stays separate).
    await dlp_cases_collection.create_index(
        [("tenant_id", 1), ("correlation_id", 1)], unique=True
    )
    await dlp_cases_collection.create_index([("tenant_id", 1), ("case_status", 1), ("updated_at", -1)])
    await ensure_ttl_index(
        dlp_cases_collection,
        keys=[("updated_at", -1)],
        expire_after_seconds=config.DLP_CASES_RETENTION_DAYS * 86400,
        name="updated_at_-1_ttl",
    )
    # M2 One story — correlator-only upserts
    await investigation_cases_collection.create_index(
        [("tenant_id", 1), ("trace_id", 1)], unique=True
    )
    await investigation_cases_collection.create_index(
        [("tenant_id", 1), ("status", 1), ("updated_at", -1)]
    )
    await investigation_cases_collection.create_index([("tenant_id", 1), ("updated_at", -1)])
    # M2 PR8 — Pomerium private apps catalog
    await ztna_apps_collection.create_index(
        [("tenant_id", 1), ("app_id", 1)], unique=True
    )
    await ztna_apps_collection.create_index([("tenant_id", 1), ("updated_at", -1)])
    # Access Control hub — AD group mirrors + grants (no access_systems cache)
    await directory_groups_collection.create_index([("tenant_id", 1), ("sid", 1)])
    await directory_groups_collection.create_index([("tenant_id", 1), ("object_guid", 1)])
    await directory_groups_collection.create_index([("tenant_id", 1), ("cn", 1)])
    await access_groups_collection.create_index(
        [("tenant_id", 1), ("group_id", 1)], unique=True
    )
    await access_grants_collection.create_index(
        [("tenant_id", 1), ("grant_id", 1)], unique=True
    )
    await access_grants_collection.create_index(
        [("tenant_id", 1), ("system_ref.kind", 1), ("system_ref.id", 1)]
    )
    # W11 s4: person and group web rules. One rule per (scope, subject, target): a duplicate is 409
    # duplicate_rule. Round 3's drafts carry no target, so they stay out of the unique index.
    await identity_rules_collection.create_index(
        [
            ("tenant_id", 1),
            ("scope", 1),
            ("subject", 1),
            ("target.kind", 1),
            ("target.value", 1),
            ("target.subdomains", 1),
        ],
        unique=True,
        partialFilterExpression={"target.kind": {"$exists": True}},
        name="identity_rules_one_per_target",
    )
    await identity_rules_collection.create_index([("tenant_id", 1), ("target.value", 1)])
    await identity_rules_collection.create_index([("tenant_id", 1), ("scope", 1), ("subject", 1)])
    # The receipts and the fence's markers carry created_at as a BSON date: a TTL index expires only dates.
    await identity_rule_writes_collection.create_index(
        [("created_at", 1)], expireAfterSeconds=86_400, name="identity_rule_writes_ttl"
    )
    # D1 exceptions (identity/more_than_group.py): slice 8's group-page list, the sweep's expiries and its
    # pending projections. No TTL: an exception is kept with the admin trail (no retention window there).
    await identity_rule_exceptions_collection.create_index(
        [("tenant_id", 1), ("groups.ref", 1)], name="identity_rule_exceptions_by_group"
    )
    await identity_rule_exceptions_collection.create_index(
        [("ended_at", 1), ("until", 1)], name="identity_rule_exceptions_due"
    )
    await identity_rule_exceptions_collection.create_index(
        [("inbox_pending", 1)], name="identity_rule_exceptions_pending"
    )
    # SaaS Data Posture (M365) — separate from casb_rules / access_grants
    await saas_posture_connectors_collection.create_index(
        [("tenant_id", 1)], unique=True
    )
    await saas_posture_inventory_collection.create_index(
        [("tenant_id", 1), ("item_id", 1)], unique=True
    )
    await saas_posture_inventory_collection.create_index(
        [("tenant_id", 1), ("owner_upn", 1), ("updated_at", -1)]
    )
    await saas_posture_findings_collection.create_index(
        [("tenant_id", 1), ("finding_id", 1)], unique=True
    )
    await saas_posture_findings_collection.create_index(
        [("tenant_id", 1), ("status", 1), ("owner_upn", 1), ("updated_at", -1)]
    )
    # M3 PR9 — CASB-lite / packs / audit bundle meta
    await casb_rules_collection.create_index(
        [("tenant_id", 1), ("rule_id", 1)], unique=True
    )
    await casb_rules_collection.create_index([("tenant_id", 1), ("host", 1)])
    await policy_packs_collection.create_index(
        [("tenant_id", 1), ("pack_id", 1)], unique=True
    )
    await audit_bundles_collection.create_index([("tenant_id", 1), ("created_at", -1)])
    await report_artifacts_collection.create_index([("tenant_id", 1), ("created_at", -1)])
    await report_artifacts_collection.create_index([("job_id", 1)], unique=True)
    await report_artifacts_collection.create_index(
        [("tenant_id", 1), ("dedupe_key", 1), ("status", 1)]
    )
    await report_artifacts_collection.create_index(
        [("tenant_id", 1), ("artifact_kind", 1), ("report_id", 1), ("period", 1), ("created_at", -1)]
    )
    await report_schedules_collection.create_index(
        [("tenant_id", 1), ("report_id", 1)], unique=True
    )
    await db["dlp_exceptions"].create_index([("tenant_id", 1), ("active", 1)])
    await db["dlp_fingerprints"].create_index([("tenant_id", 1), ("file_hash", 1)], unique=True)
    await db["dlp_policies"].create_index("tenant_id", unique=True)
    await siem_dead_letter_collection.create_index([("siem_event.source.collection", 1), ("failed_at", -1)])
    await appeals_collection.create_index([("tenant_id", 1), ("status", 1), ("created_at", -1)])
    await appeals_collection.create_index([("status", 1), ("created_at", -1)])
    await ensure_ttl_index(
        appeals_collection,
        keys=[("created_at", -1)],
        expire_after_seconds=config.APPEALS_RETENTION_DAYS * 86400,
        name="created_at_-1_ttl",
    )
    await rbi_sessions_collection.create_index("kasm_id", unique=True)
    await rbi_sessions_collection.create_index([("status", 1), ("expires_at", 1)])
    await rbi_sessions_collection.create_index([("tenant_id", 1), ("created_at", -1)])
    await ensure_ttl_index(
        rbi_sessions_collection,
        keys=[("created_at", -1)],
        expire_after_seconds=config.RBI_SESSIONS_RETENTION_DAYS * 86400,
        name="created_at_-1_ttl",
    )
    await db["pilot_endpoints"].create_index("device_id", unique=True)
    await db["pilot_endpoints"].create_index([("tenant_id", 1), ("status", 1), ("last_heartbeat", -1)])
    await db["pilot_enrollment_codes"].create_index("code_id", unique=True)
    await db["pilot_enrollment_codes"].create_index("code_hash", unique=True)
    # W4-RO: refuse-enrolment rows — absolute expires_at + unique hourly rate_limited key.
    # expireAfterSeconds=0 deletes when the document's expires_at datetime is reached.
    # Prune-on-write in pilot.store remains; this is the idle-store bound.
    await ensure_ttl_index(
        db["pilot_enroll_refusals"],
        keys=[("expires_at", 1)],
        expire_after_seconds=0,
        name="expires_at_1_ttl",
    )
    await db["pilot_enroll_refusals"].create_index(
        [("tenant_id", 1), ("reason", 1), ("source_ip", 1), ("window_start", 1)],
        unique=True,
        # Non-rate_limited rows omit window_start; without a partial filter they would
        # collide on null. Only rate_limited hourly aggregates need uniqueness.
        partialFilterExpression={"reason": "rate_limited"},
        name="tenant_reason_ip_window_unique",
    )
    await db["directory_sync_policy"].create_index("tenant_id", unique=True)
    await db["directory_sync_snapshot"].create_index("tenant_id", unique=True)
    await db["browser_packages"].create_index([("tenant_id", 1), ("browser_id", 1)], unique=True)
    # W7 AS-2: endpoint activity store (design §3.10). One row per (tenant, device, event_id); the TTL on
    # occurred_at_box follows Settings > Retention (collMod at save and at every start), so a restart
    # keeps the saved value here and the start-up step moves it.
    activity = db["endpoint_activity"]
    await activity.create_index(
        [("tenant_id", 1), ("device_id", 1), ("event_id", 1)], unique=True, name="tenant_device_event_unique"
    )
    await activity.create_index([("tenant_id", 1), ("person", 1), ("occurred_at_box", -1)])
    await activity.create_index([("tenant_id", 1), ("device_id", 1), ("occurred_at_box", -1)])
    await activity.create_index([("tenant_id", 1), ("program.sha256", 1)])
    await activity.create_index([("tenant_id", 1), ("file.sha256", 1)])
    await ensure_ttl_index(
        activity,
        keys=[("occurred_at_box", 1)],
        expire_after_seconds=30 * 86400,
        name="occurred_at_box_1_ttl",
        keep_existing_ttl=True,
    )
    from .rbi.migrations import migrate_legacy_rbi_session_ids

    await migrate_legacy_rbi_session_ids(rbi_sessions_collection)
    print("✅ MongoDB connected and indexes created")


def authenticated_collection(name: str):
    """Return a named collection from the shared authenticated Motor client pool."""
    if mongo_client is None:
        return None
    if not name or not str(name).strip():
        return None
    return mongo_client["swg"][str(name).strip()]


async def authenticated_aggregate(
    collection_name: str,
    pipeline: list[dict],
) -> list[dict]:
    """Run a Mongo aggregation using the authenticated app ``mongo_client``."""
    coll = authenticated_collection(collection_name)
    if coll is None:
        raise RuntimeError("MongoDB not available")
    if not isinstance(pipeline, list):
        raise ValueError("pipeline must be a list")
    if config.MONGODB_ROOT_PASSWORD or "@" in (config.MONGODB_URI or ""):
        await asyncio.wait_for(mongo_client.admin.command("ping"), timeout=5.0)

    cursor = coll.aggregate(pipeline)
    try:
        async def _collect() -> list[dict]:
            out: list[dict] = []
            async for doc in cursor:
                out.append(doc)
            return out

        return await asyncio.wait_for(_collect(), timeout=8.0)
    except asyncio.TimeoutError:
        raise
    finally:
        closer = getattr(cursor, "close", None) or getattr(cursor, "aclose", None)
        if closer is not None:
            await closer()


async def ensure_bootstrap_admin_user():
    """Seed Mongo admin_users from env when empty (first boot / empty DB)."""
    if admin_users_collection is None:
        return
    existing = await admin_users_collection.find_one({"username": config.ADMIN_USERNAME})
    if existing:
        if not os.getenv("ADMIN_PASSWORD_HASH"):
            await admin_users_collection.update_one(
                {"username": config.ADMIN_USERNAME},
                {"$set": {"password_hash": config.ADMIN_PASSWORD_HASH}},
            )
        return
    count = await admin_users_collection.count_documents({})
    if count > 0:
        return
    now = datetime.now(timezone.utc)
    try:
        await admin_users_collection.insert_one(
            {
                "username": config.ADMIN_USERNAME,
                "password_hash": config.ADMIN_PASSWORD_HASH,
                "roles": ["superadmin"],
                "created_by": "bootstrap",
                "created_at": now,
            }
        )
    except DuplicateKeyError:
        # Multiple gunicorn workers can run lifespan concurrently on an empty DB.
        return
    print(f"✅ Bootstrapped admin_users with username={config.ADMIN_USERNAME!r} (superadmin)")


# ---------- Background leader lock (HA) ----------
async def _acquire_background_leader_lock_attempt() -> bool:
    """Single Redis SET NX attempt for the HA background leader lock."""
    acquired = await redis_client.set(
        config.BACKGROUND_LEADER_LOCK_KEY,
        background_leader_value,
        ex=config.BACKGROUND_LEADER_LOCK_TTL_SECONDS,
        nx=True,
    )
    return bool(acquired)


async def acquire_background_leader_lock() -> bool:
    """Try to take the leader lock with Redis retries (2 retries = 3 attempts)."""
    last_exc: Exception | None = None
    for attempt in range(3):
        try:
            return await _acquire_background_leader_lock_attempt()
        except (aioredis.RedisError, asyncio.TimeoutError, OSError) as exc:
            last_exc = exc
            logger.warning(
                "Background leader lock acquire attempt %s/3 failed: %s",
                attempt + 1,
                exc,
            )
            if attempt < 2:
                await asyncio.sleep(_ACQUIRE_LOCK_BACKOFF_SEC[attempt])
    if not (last_exc is not None):

        raise RuntimeError("leader lock assertion failed: last_exc is not None")
    logger.error("Failed to acquire background leader lock after retries: %s", last_exc)
    raise last_exc


async def _leader_renew_redis_tick() -> bool:
    """
    Single renew tick: atomically extend TTL only if we still hold the lock.
    Return False if we lost the lock (another holder or key missing).
    """
    renewed = await redis_client.eval(
        _LEADER_RENEW_LUA,
        1,
        config.BACKGROUND_LEADER_LOCK_KEY,
        background_leader_value,
        str(config.BACKGROUND_LEADER_LOCK_TTL_SECONDS),
    )
    return bool(renewed)


async def _fatal_leader_renewal_failure(exc: Exception) -> None:
    """Redis renew exhausted: demote this worker so the election loop can re-acquire."""
    global background_leader
    background_leader = False
    logger.critical(
        "Background leader lock renewal exhausted retries; demoting worker for re-election: %s",
        exc,
        exc_info=True,
    )
    swg_leader_lock_renewal_failures_total.inc()
    await release_background_leader_lock(swallow_errors=True)
    raise LeaderLockRenewalFailed(
        "Redis leader lock renewal failed after retries; background workers should stop"
    ) from exc


async def _renew_leader_tick_with_retries() -> bool:
    """
    Run one renew tick with up to 3 attempts and backoff 1s / 2s / 4s between failures.
    Returns False if leadership was lost cleanly; raises LeaderLockRenewalFailed on Redis hard failure.
    """
    last_exc: Exception | None = None
    for attempt in range(3):
        try:
            return await _leader_renew_redis_tick()
        except (aioredis.RedisError, asyncio.TimeoutError, OSError) as exc:
            last_exc = exc
            logger.warning(
                "Leader lock renew attempt %s/3 failed (Redis): %s",
                attempt + 1,
                exc,
            )
            if attempt < 2:
                await asyncio.sleep(_LEADER_RENEW_BACKOFF_SEC[attempt])
    if not (last_exc is not None):

        raise RuntimeError("leader lock assertion failed: last_exc is not None")
    await _fatal_leader_renewal_failure(last_exc)


async def renew_background_leader_lock():
    """Background loop: extend leader lock TTL until leadership is lost or renewal fails.

    Side effects:
        Updates ``background_leader`` and may set ``shutdown_event`` on loss/fatal renew.

    Raises:
        LeaderLockRenewalFailed: When Redis renew exhausts retries (split-brain guard).
    """
    global background_leader
    while background_leader:
        try:
            still_leader = await _renew_leader_tick_with_retries()
            if not still_leader:
                background_leader = False
                logger.warning(
                    "Background leader lock lost (TTL expired or taken by peer); demoting for re-election"
                )
                break
        except LeaderLockRenewalFailed:
            raise
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Unexpected error in background leader lock renewal loop")
            background_leader = False
            break
        await asyncio.sleep(max(5, config.BACKGROUND_LEADER_LOCK_TTL_SECONDS // 3))


async def release_background_leader_lock(*, swallow_errors: bool = False):
    """Delete the leader lock key when this worker still holds it.

    Args:
        swallow_errors: Log and return instead of raising on Redis errors.

    Raises:
        Propagates Redis errors when ``swallow_errors`` is False.
    """
    try:
        await redis_client.eval(
            _LEADER_RELEASE_LUA,
            1,
            config.BACKGROUND_LEADER_LOCK_KEY,
            background_leader_value,
        )
    except (aioredis.RedisError, asyncio.TimeoutError, OSError) as exc:
        if swallow_errors:
            logger.warning("Best-effort leader lock release after error: %s", exc)
            return
        logger.error("Failed to release background leader lock: %s", exc)
        raise


async def sleep_with_leader_check(total_seconds: int, check_interval_seconds: int = 5) -> bool:
    """Sleep in chunks while ``background_leader`` remains true.

    Returns:
        False if leadership was lost during the sleep; True if the full duration elapsed as leader.
    """
    remaining = total_seconds
    while remaining > 0:
        if not background_leader:
            return False
        sleep_for = min(check_interval_seconds, remaining)
        await asyncio.sleep(sleep_for)
        remaining -= sleep_for
    return background_leader


def tenant_collection(name: str, *, tenant_id: str | None = None):
    """Return ``tenant_{id}_{name}`` Motor collection on the shared database."""
    resolved_tenant = tenant_id or get_tenant_id()
    return mongo_collection.database[f"tenant_{resolved_tenant}_{name}"]
