"""In-memory replica of per-tenant Redis blocklist sets for /classify fast path."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from typing import Any

import redis.asyncio as aioredis

from . import config, database
from .async_runtime import create_tracked_task
from .auth import get_tenant_key
from .classifier_utils import www_alias_hosts
from .policy_set_scan import scan_set_members

try:
    from ..circuit_breaker import CIRCUIT_OPEN, circuit_breaker
except ImportError:
    from circuit_breaker import CIRCUIT_OPEN, circuit_breaker

logger = logging.getLogger(__name__)

BLOCKLIST_LOAD_FAILED_SENTINEL = "__SWG_BLOCKLIST_LOAD_FAILED__"
# Overlay stamp when the policy generation could not be read at add time.
# Kept across reloads until Redis SSCAN shows the host (never drop as "old").
OVERLAY_GEN_UNKNOWN = -1

_bulk: dict[str, frozenset[str]] = {}
# tenant -> {domain: policy generation when the overlay add was recorded}.
# On reload, entries with generation <= the scanned generation that are absent
# from Redis are dropped (Redis is truth; N10 / W2-PF22). Entries stamped after
# the scanned generation may be kept until a later reload sees them in Redis.
# OVERLAY_GEN_UNKNOWN is kept until Redis has the host.
_overlay: dict[str, dict[str, int]] = {}
_poll_tenants: set[str] = set()
_tenant_init_locks: dict[str, asyncio.Lock] = {}
# Policy generation observed when the replica for a tenant was last loaded (F-108).
_loaded_generation: dict[str, int] = {}
_background_tasks: list[asyncio.Task[Any]] = []
_pubsub_client: aioredis.Redis | None = None

# Bound for F-108: a worker whose replica generation is older than swg:policy_generation
# reloads from Redis before answering (one GET + optional SSCAN on that request).
REPLICA_FRESHNESS_BOUND = "next classify after generation bump (GET + SSCAN)"


def _norm_tenant(tenant_id: str | None) -> str:
    return (tenant_id or "global").strip() or "global"


async def _current_policy_generation(tenant_id: str) -> int | None:
    """Return the tenant's policy generation, or None when it cannot be verified."""
    if database.redis_client is None:
        return None
    gen_key = get_tenant_key("swg:policy_generation", tenant_id=tenant_id)
    try:
        raw = await database.redis_client.get(gen_key)
        if raw is None:
            return 0
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode()
        return int(str(raw))
    except Exception as exc:
        logger.warning("blocklist replica generation read failed tenant=%s: %s", tenant_id, exc)
        return None


async def _mark_loaded(tenant_id: str) -> None:
    gen = await _current_policy_generation(tenant_id)
    if gen is None:
        _loaded_generation.pop(tenant_id, None)
        return
    _loaded_generation[tenant_id] = gen


def _replica_is_stale(tenant_id: str, current_gen: int | None) -> bool:
    """True when the in-memory copy must be reloaded before it may answer."""
    if tenant_id not in _bulk:
        return True
    if current_gen is None:
        # Cannot verify freshness: treat as stale (never pass a check we cannot make).
        return True
    loaded = _loaded_generation.get(tenant_id)
    if loaded is None:
        return True
    return current_gen > loaded


async def _invalidate_stale_replica(tenant_id: str) -> None:
    """Drop a replica we could not refresh so classify falls through to live Redis."""
    _bulk[tenant_id] = frozenset({BLOCKLIST_LOAD_FAILED_SENTINEL})
    _overlay.pop(tenant_id, None)
    # Stamp the generation we observed so we do not retry on every request until the next bump.
    await _mark_loaded(tenant_id)


def requires_live_redis(tenant_id: str) -> bool:
    """True when local bulk load failed and lookups must use live Redis SISMEMBER."""
    tid = _norm_tenant(tenant_id)
    snap = _bulk.get(tid)
    return bool(snap and BLOCKLIST_LOAD_FAILED_SENTINEL in snap)


def is_domain_blocklisted(tenant_id: str, domain: str) -> bool:
    """O(1) CPU-only check after ``await ensure_tenant_loaded``.

    W3-X r2: a block past ``expires_at`` is treated as absent (process-local
    expiry overlay from ``rule_expiry``).
    """
    from . import rule_expiry

    tid = _norm_tenant(tenant_id)
    ov = _overlay.get(tid)
    snap = _bulk.get(tid)
    for d in www_alias_hosts(domain):
        hit = bool((ov and d in ov) or (snap and d in snap))
        if not hit:
            continue
        if rule_expiry.is_expired_sync(tid, "block", d):
            continue
        return True
    return False


def _merge_domain_into_bulk(tid: str, domain: str) -> None:
    """Keep in-process bulk in sync when another worker publishes an add."""
    d = (domain or "").lower().strip()
    if not d:
        return
    snap = _bulk.get(tid)
    if snap is None or BLOCKLIST_LOAD_FAILED_SENTINEL in snap or d in snap:
        return
    _bulk[tid] = frozenset(set(snap) | {d})


def _overlay_keep_after_reload(
    prev_overlay: dict[str, int],
    new_bulk: frozenset[str],
    gen_before: int | None,
) -> dict[str, int]:
    """Drop overlay hosts Redis no longer holds once a reload at their generation (or later) has run.

    An overlay add stamped at generation G is only retained across a reload that
    scanned generation ``gen_before`` when ``G > gen_before`` (added after the
    scan's generation stamp — Redis may still be catching up). Otherwise Redis
    is truth: absent from ``new_bulk`` means removed, not "pending".
    ``OVERLAY_GEN_UNKNOWN`` is kept until Redis shows the host (never treat as old).
    """
    kept: dict[str, int] = {}
    for domain, added_gen in prev_overlay.items():
        if domain in new_bulk:
            continue
        if int(added_gen) == OVERLAY_GEN_UNKNOWN:
            kept[domain] = OVERLAY_GEN_UNKNOWN
            continue
        if gen_before is not None and int(added_gen) > int(gen_before):
            kept[domain] = int(added_gen)
    return kept


async def refresh_tenant_from_redis(tenant_id: str) -> None:
    tid = _norm_tenant(tenant_id)
    key = get_tenant_key("swg:blocklist", tenant_id=tid)
    if database.redis_client is None:
        return
    # Stamp freshness for the generation observed *before* the scan. If the
    # generation moves during SSCAN, the copy is still stale and the next
    # request reloads (ensure_tenant_loaded retries, then live lookups).
    gen_before = await _current_policy_generation(tid)
    prev_overlay = dict(_overlay.get(tid) or {})
    try:
        new_bulk = await scan_set_members(
            key,
            timeout=float(config.BLOCKLIST_LOAD_TIMEOUT_SECONDS),
        )
    except Exception as exc:
        logger.warning("blocklist SSCAN failed tenant=%s: %s", tid, exc)
        return
    _bulk[tid] = new_bulk
    kept = _overlay_keep_after_reload(prev_overlay, new_bulk, gen_before)
    if kept:
        _overlay[tid] = kept
    else:
        _overlay.pop(tid, None)
    _poll_tenants.add(tid)
    if gen_before is None:
        _loaded_generation.pop(tid, None)
    else:
        _loaded_generation[tid] = gen_before


async def ensure_tenant_loaded(tenant_id: str) -> None:
    """Ensure the local replica is present and at least as new as ``swg:policy_generation`` (F-108)."""
    tid = _norm_tenant(tenant_id)
    _poll_tenants.add(tid)
    current_gen = await _current_policy_generation(tid)
    if not _replica_is_stale(tid, current_gen):
        return
    lock = _tenant_init_locks.setdefault(tid, asyncio.Lock())
    async with lock:
        current_gen = await _current_policy_generation(tid)
        if not _replica_is_stale(tid, current_gen):
            return
        for attempt in range(3):
            await refresh_tenant_from_redis(tid)
            current_gen = await _current_policy_generation(tid)
            if tid in _bulk and not _replica_is_stale(tid, current_gen):
                return
            await asyncio.sleep(0.15 * (attempt + 1))
        logger.error(
            "Blocklist load failed or stayed stale for tenant=%s; forcing live Redis lookups",
            tid,
        )
        await _invalidate_stale_replica(tid)


async def publish_blocklist_event(payload: dict[str, Any]) -> None:
    if database.redis_client is None:
        return
    body = json.dumps(payload, separators=(",", ":"))
    try:
        result = await circuit_breaker.call(
            database.redis_client.publish, config.BLOCKLIST_PUBSUB_CHANNEL, body
        )
        if result is CIRCUIT_OPEN:
            logger.warning("blocklist publish skipped (redis circuit open)")
    except Exception as exc:
        logger.warning("blocklist publish failed: %s", exc)


async def publish_reload(tenant_id: str) -> None:
    tid = _norm_tenant(tenant_id)
    # Bulk/feed reload paths bump the generation here so every worker reloads (F-108 / W2-C).
    from .policy.cache_invalidation import invalidate_domain_cache_pattern

    await invalidate_domain_cache_pattern(tid, "*")
    await publish_blocklist_event({"v": 1, "op": "reload", "tenant_id": tid})
    if config.EDGE_POLICY_ENABLED:
        from .edge_policy.hooks import schedule_edge_policy_rebuild

        schedule_edge_policy_rebuild(tenant_id)


async def publish_add(tenant_id: str, domain: str) -> None:
    d = (domain or "").lower().strip()
    if not d:
        return
    await publish_blocklist_event({"v": 1, "op": "add", "tenant_id": _norm_tenant(tenant_id), "domain": d})
    if config.EDGE_POLICY_ENABLED:
        from .edge_policy.hooks import schedule_edge_policy_rebuild

        schedule_edge_policy_rebuild(tenant_id)


async def publish_remove(
    tenant_id: str,
    domain: str,
    *,
    gen_before: int | None = None,
    gen_after: int | None = None,
) -> None:
    """Fan out a single-domain removal so every worker clears overlay/bulk without waiting for SSCAN.

    Edge rebuild is scheduled by the admin writer (not here) so a single remove does not
    double-schedule with ``publish_add``/``publish_reload`` callers.
    Optional ``gen_before``/``gen_after`` let peers restamp when this bump alone moved the
    generation (W2-PF22 round 2).
    """
    d = (domain or "").lower().strip()
    if not d:
        return
    payload: dict[str, Any] = {
        "v": 1,
        "op": "remove",
        "tenant_id": _norm_tenant(tenant_id),
        "domain": d,
    }
    if gen_before is not None:
        payload["gen_before"] = int(gen_before)
    if gen_after is not None:
        payload["gen_after"] = int(gen_after)
    await publish_blocklist_event(payload)


def note_local_add(tenant_id: str, domain: str, *, generation: int | None = None) -> None:
    d = (domain or "").lower().strip()
    if not d:
        return
    tid = _norm_tenant(tenant_id)
    # None → unknown stamp (never treat as gen 0; keep until Redis shows the host).
    gen = OVERLAY_GEN_UNKNOWN if generation is None else int(generation)
    _overlay.setdefault(tid, {})[d] = gen
    _merge_domain_into_bulk(tid, d)
    _poll_tenants.add(tid)
    # Writer already bumped generation; clear stamp so the next ensure re-reads it.
    # Unknown stamp also forces a reload after a readable generation is available.
    _loaded_generation.pop(tid, None)


def note_local_remove(
    tenant_id: str,
    domain: str,
    *,
    gen_before: int | None = None,
    gen_after: int | None = None,
) -> None:
    """Incremental local remove. Restamp only when this change alone bumped a current replica."""
    d = (domain or "").lower().strip()
    if not d:
        return
    tid = _norm_tenant(tenant_id)
    ov = _overlay.get(tid)
    if ov:
        ov.pop(d, None)
        if not ov:
            _overlay.pop(tid, None)
    snap = _bulk.get(tid)
    if snap and d in snap:
        _bulk[tid] = frozenset(x for x in snap if x != d)
    loaded = _loaded_generation.get(tid)
    # Restamp only if the replica was current at gen_before and the generation
    # moved by exactly this change's bump. Otherwise leave stale so ensure SSCANs
    # (never skip a concurrent add this worker has not applied).
    if (
        tid in _bulk
        and snap is not None
        and BLOCKLIST_LOAD_FAILED_SENTINEL not in snap
        and loaded is not None
        and gen_before is not None
        and gen_after is not None
        and int(loaded) == int(gen_before)
        and int(gen_after) == int(gen_before) + 1
    ):
        _loaded_generation[tid] = int(gen_after)
    else:
        _loaded_generation.pop(tid, None)


def _msg_optional_int(msg: dict[str, Any], key: str) -> int | None:
    raw = msg.get(key)
    if raw is None:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


async def _handle_pub_message(data: str) -> None:
    try:
        msg = json.loads(data)
    except json.JSONDecodeError:
        return
    if msg.get("v") != 1:
        return
    op = msg.get("op")
    tid = _norm_tenant(msg.get("tenant_id"))
    if op == "reload":
        await refresh_tenant_from_redis(tid)
        return
    if op == "remove":
        dom = (msg.get("domain") or "").lower().strip()
        if dom:
            note_local_remove(
                tid,
                dom,
                gen_before=_msg_optional_int(msg, "gen_before"),
                gen_after=_msg_optional_int(msg, "gen_after"),
            )
        return
    if op == "add":
        dom = (msg.get("domain") or "").lower().strip()
        if dom:
            gen = await _current_policy_generation(tid)
            if gen is None:
                _overlay.setdefault(tid, {})[dom] = OVERLAY_GEN_UNKNOWN
                _merge_domain_into_bulk(tid, dom)
                # Force a reload now; unknown stamp survives a miss until Redis shows the host.
                _loaded_generation.pop(tid, None)
                await refresh_tenant_from_redis(tid)
                snap = _bulk.get(tid) or frozenset()
                if dom not in snap:
                    _overlay.setdefault(tid, {})[dom] = OVERLAY_GEN_UNKNOWN
            else:
                _overlay.setdefault(tid, {})[dom] = int(gen)
                _merge_domain_into_bulk(tid, dom)


async def _poll_loop() -> None:
    """Leader-only periodic refresh (followers rely on Pub/Sub reload events)."""
    interval = max(1, int(config.BLOCKLIST_POLL_SECONDS))
    ev = database.shutdown_event
    while True:
        try:
            await asyncio.sleep(interval)
        except asyncio.CancelledError:
            break
        if ev is not None and ev.is_set():
            break
        if not database.background_leader:
            continue
        for tid in list(_poll_tenants):
            try:
                await refresh_tenant_from_redis(tid)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("blocklist poll failed tenant=%s: %s", tid, exc)


async def _pubsub_loop() -> None:
    """Subscribe to blocklist updates on every worker (F-108; followers must not stay stale)."""
    global _pubsub_client
    from .redis_client import create_async_redis_client

    _pubsub_client = create_async_redis_client()
    pubsub = _pubsub_client.pubsub(ignore_subscribe_messages=True)
    await pubsub.subscribe(config.BLOCKLIST_PUBSUB_CHANNEL)
    logger.info("Subscribed to blocklist events channel=%s", config.BLOCKLIST_PUBSUB_CHANNEL)
    ev = database.shutdown_event
    try:
        while True:
            if ev is not None and ev.is_set():
                break
            try:
                msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
            except asyncio.CancelledError:
                break
            if msg is None:
                continue
            if msg.get("type") != "message":
                continue
            data = msg.get("data")
            if isinstance(data, str):
                await _handle_pub_message(data)
    finally:
        with contextlib.suppress(Exception):
            await pubsub.unsubscribe(config.BLOCKLIST_PUBSUB_CHANNEL)
        with contextlib.suppress(Exception):
            await pubsub.close()
        with contextlib.suppress(Exception):
            if _pubsub_client is not None:
                await _pubsub_client.aclose()
        _pubsub_client = None


async def bootstrap_from_config() -> None:
    if not config.BLOCKLIST_LOCAL_ENABLED:
        return
    for raw in config.BLOCKLIST_BOOTSTRAP_TENANTS:
        await ensure_tenant_loaded(_norm_tenant(raw))


def start_background_tasks() -> None:
    if not config.BLOCKLIST_LOCAL_ENABLED:
        return
    if int(config.BLOCKLIST_POLL_SECONDS) > 0:
        _background_tasks.append(create_tracked_task(_poll_loop(), name="blocklist_poll"))
    if config.BLOCKLIST_PUBSUB_ENABLED:
        _background_tasks.append(create_tracked_task(_pubsub_loop(), name="blocklist_pubsub"))


async def shutdown_background_tasks() -> None:
    for t in _background_tasks:
        t.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await t
    _background_tasks.clear()
    global _pubsub_client
    if _pubsub_client is not None:
        with contextlib.suppress(Exception):
            await _pubsub_client.aclose()
        _pubsub_client = None
