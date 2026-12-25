"""Website category blocking — Redis fast path + snapshot slow path helpers."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlparse

from .. import config, database
from ..redis_call import RedisUnavailableError, redis_call, redis_call_or_none
from ..licensing.keys import (
    category_block_key,
    category_domain_index_key,
    category_index_key,
)
from ..licensing.store import get_active_lic_id

logger = logging.getLogger(__name__)

KNOWN_CATEGORIES: dict[str, str] = {
    "gambling": "Gambling",
    "social_media": "Social Media",
    "phishing": "Phishing",
}

_CATEGORY_DOMAINS_FILENAME = ".category_domains.json"


def _category_domains_path(tenant_id: str):
    from ..edge_policy.snapshot_builder import _tenant_policy_dir

    tid = (tenant_id or "global").strip() or "global"
    return _tenant_policy_dir(tid) / _CATEGORY_DOMAINS_FILENAME


def _write_category_domains_disk(tenant_id: str, domains: Iterable[str]) -> None:
    """Atomically persist category domains; swallow OS errors on read-only dirs."""
    try:
        from ..edge_policy.snapshot_builder import _write_json_atomic

        payload = {"domains": sorted({str(d) for d in domains if d})}
        _write_json_atomic(_category_domains_path(tenant_id), payload)
    except Exception:
        logger.debug(
            "Could not write category domains disk fallback tenant=%s",
            tenant_id,
            exc_info=True,
        )


def _read_category_domains_disk(tenant_id: str) -> set[str]:
    """Membership set for Redis-outage fallback; never raises."""
    try:
        raw = json.loads(_category_domains_path(tenant_id).read_text(encoding="utf-8"))
        domains = raw.get("domains") or []
        return {str(d) for d in domains if d}
    except FileNotFoundError:
        return set()
    except Exception:
        logger.debug(
            "Could not read category domains disk fallback tenant=%s",
            tenant_id,
            exc_info=True,
        )
        return set()


def normalize_domain(value: str) -> str:
    raw = (value or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        raw = urlparse(raw).netloc.split(":")[0].lower()
    return raw.lstrip(".")


async def _resolve_lic_id() -> str:
    lic = await get_active_lic_id()
    return lic or "open-core"


async def list_categories(tenant_id: str) -> list[dict[str, Any]]:
    lic_id = await _resolve_lic_id()
    index_key = category_index_key(tenant_id=tenant_id, lic_id=lic_id)
    if database.redis_client is None:
        return []
    cat_ids = await redis_call_or_none(database.redis_client.smembers, index_key) or set()
    out: list[dict[str, Any]] = []
    for cid in sorted(cat_ids):
        cid_s = str(cid)
        block_key = category_block_key(cid_s, tenant_id=tenant_id, lic_id=lic_id)
        count = await redis_call_or_none(database.redis_client.scard, block_key) or 0
        out.append(
            {
                "id": cid_s,
                "name": KNOWN_CATEGORIES.get(cid_s, cid_s.replace("_", " ").title()),
                "domain_count": int(count),
            }
        )
    return out


async def admin_category_ids(tenant_id: str) -> set[str]:
    """The admin-filled category ids of this tenant (the index ``add_domains_to_category`` fills).

    W11 s4 save check: raises on a store error (``redis_call``), never "no categories".
    """
    if database.redis_client is None:
        raise RedisUnavailableError("Redis client not initialized")
    lic_id = await _resolve_lic_id()
    raw = await redis_call(database.redis_client.smembers, category_index_key(tenant_id=tenant_id, lic_id=lic_id))
    return {str(c) for c in (raw or ())}


async def categories_holding(tenant_id: str, domain: str, cat_ids: Iterable[str]) -> list[str]:
    """The ids among ``cat_ids`` whose admin-filled domain list holds ``domain`` (exact, as stored).

    W11 s4 save check (security floor): raises on a store error, never "in no category".
    """
    if database.redis_client is None:
        raise RedisUnavailableError("Redis client not initialized")
    host = normalize_domain(domain)
    lic_id = await _resolve_lic_id()
    out: list[str] = []
    for cid in sorted({c.strip().lower() for c in cat_ids}):
        key = category_block_key(cid, tenant_id=tenant_id, lic_id=lic_id)
        if host and await redis_call(database.redis_client.sismember, key, host):
            out.append(cid)
    return out


async def category_domains(tenant_id: str, cat_id: str) -> set[str]:
    """Every domain on one category's admin-filled list (the lists ``categories_holding`` reads), normalised.

    W11 M6 (the edge scoped set expands a category rule from it): raises on a store error, never "an empty list".
    """
    if database.redis_client is None:
        raise RedisUnavailableError("Redis client not initialized")
    lic_id = await _resolve_lic_id()
    key = category_block_key(cat_id.strip().lower(), tenant_id=tenant_id, lic_id=lic_id)
    raw = await redis_call(database.redis_client.smembers, key)
    return {d for d in (normalize_domain(str(m)) for m in (raw or ())) if d}


async def add_domains_to_category(
    tenant_id: str,
    cat_id: str,
    domains: list[str],
) -> dict[str, Any]:
    lic_id = await _resolve_lic_id()
    cid = cat_id.strip().lower()
    normalized = sorted({d for d in (normalize_domain(x) for x in domains) if d})
    if not normalized:
        return {"added": 0, "category": cid}

    if database.redis_client is None:
        raise RuntimeError("Redis unavailable")

    block_key = category_block_key(cid, tenant_id=tenant_id, lic_id=lic_id)
    index_key = category_index_key(tenant_id=tenant_id, lic_id=lic_id)
    domain_index = category_domain_index_key(tenant_id=tenant_id, lic_id=lic_id)

    added = await redis_call(database.redis_client.sadd, block_key, *normalized)
    await redis_call(database.redis_client.sadd, index_key, cid)
    await redis_call(database.redis_client.sadd, domain_index, *normalized)
    # Keep disk fallback in sync for /classify during Redis outage (W2-PF29 r2).
    members = await redis_call_or_none(database.redis_client.smembers, domain_index) or set()
    if members:
        _write_category_domains_disk(tenant_id, {str(m) for m in members})
    else:
        # Union newly added with any prior disk cache if the read came back empty.
        prior = _read_category_domains_disk(tenant_id)
        _write_category_domains_disk(tenant_id, prior | set(normalized))
    # Same contract as block/allow/override: bump change number then schedule edge rebuild.
    from ..policy.cache_invalidation import invalidate_domain_cache_pattern

    await invalidate_domain_cache_pattern(tenant_id, "*")
    if config.EDGE_POLICY_ENABLED:
        from ..edge_policy.hooks import schedule_edge_policy_rebuild

        schedule_edge_policy_rebuild(tenant_id)
    return {"added": int(added), "category": cid, "total": len(normalized)}


async def list_category_domains(
    tenant_id: str,
    cat_id: str,
    *,
    limit: int = 500,
) -> list[str]:
    lic_id = await _resolve_lic_id()
    block_key = category_block_key(cat_id.strip().lower(), tenant_id=tenant_id, lic_id=lic_id)
    if database.redis_client is None:
        return []
    members = await redis_call_or_none(database.redis_client.smembers, block_key) or set()
    return sorted(str(m) for m in members)[: max(1, limit)]


async def load_all_category_block_domains(tenant_id: str) -> tuple[list[str], dict[str, Any]]:
    """Tier-2 slow path: scan category sets for edge snapshot bloom merge."""
    lic_id = await _resolve_lic_id()
    index_key = category_index_key(tenant_id=tenant_id, lic_id=lic_id)
    if database.redis_client is None:
        return [], {"categories": {}, "total_domains": 0}

    # Raise on a Redis error or open circuit (W2-PF28): an empty answer here would publish a
    # snapshot without the category blocks. The build fails and the waiter retries instead.
    cat_ids = await redis_call(database.redis_client.smembers, index_key) or set()
    all_domains: set[str] = set()
    per_cat: dict[str, int] = {}
    for cid in cat_ids:
        block_key = category_block_key(str(cid), tenant_id=tenant_id, lic_id=lic_id)
        members = await redis_call(database.redis_client.smembers, block_key) or set()
        per_cat[str(cid)] = len(members)
        all_domains.update(str(m) for m in members)

    meta = {
        "lic_id": lic_id,
        "categories": per_cat,
        "total_domains": len(all_domains),
        "tier": "slow_path_snapshot",
    }
    sorted_domains = sorted(all_domains)
    _write_category_domains_disk(tenant_id, sorted_domains)
    return sorted_domains, meta


async def is_domain_category_blocked(tenant_id: str, domain: str) -> bool:
    """True when ``domain`` is in an active category block for this edition.

    Uses the same entitlement decision as the edge snapshot builder
    (``feature_entitled`` / ``effective_enabled_features``): Community Lite and
    Standard enforce categories without a signed payload; a signed licence that
    omits ``category_blocking`` disables them. Redis errors / open circuit /
    missing client never raise into ``/classify`` — they fall back to the
    on-disk ``.category_domains.json`` membership set for the tenant.
    """
    host = normalize_domain(domain)
    if not host:
        return False

    from ..licensing.guard import feature_entitled, get_license_context
    from ..licensing.schema import Feature

    try:
        lic_ctx = await get_license_context()
        if not feature_entitled(lic_ctx, Feature.CATEGORY_BLOCKING):
            return False
    except Exception:
        logger.warning(
            "Category entitlement check failed tenant=%s domain=%s",
            tenant_id,
            host,
            exc_info=True,
        )
        return False

    tid = (tenant_id or "global").strip() or "global"

    if database.redis_client is not None:
        try:
            # Entire Redis path wrapped so ConnectionError / TimeoutError /
            # RedisCircuitOpenError never escape into /classify (W2-PF29 P1).
            lic_id = await _resolve_lic_id()
            domain_index = category_domain_index_key(tenant_id=tid, lic_id=lic_id)
            hit = await redis_call(database.redis_client.sismember, domain_index, host)
            return bool(hit)
        except Exception:
            logger.warning(
                "Category Redis lookup failed tenant=%s domain=%s; using disk fallback",
                tid,
                host,
                exc_info=True,
            )

    # Redis unavailable / circuit open / client missing: known category domains
    # still block from disk; non-category hosts are not spuriously blocked (P2).
    return host in _read_category_domains_disk(tid)


async def clear_category(tenant_id: str, cat_id: str) -> dict[str, Any]:
    """Remove a category block set and purge its domains from the fast-path index.

    Domains that still belong to another active category for the same
    ``(tenant_id, lic_id)`` stay in ``category_domain_index_key``.
    """
    lic_id = await _resolve_lic_id()
    cid = cat_id.strip().lower()
    if database.redis_client is None:
        raise RuntimeError("Redis unavailable")

    block_key = category_block_key(cid, tenant_id=tenant_id, lic_id=lic_id)
    index_key = category_index_key(tenant_id=tenant_id, lic_id=lic_id)
    domain_index = category_domain_index_key(tenant_id=tenant_id, lic_id=lic_id)

    members = await redis_call_or_none(database.redis_client.smembers, block_key) or set()
    domains = [str(m) for m in members]

    still_present: set[str] = set()
    if domains:
        remaining = await redis_call_or_none(database.redis_client.smembers, index_key) or set()
        for other in remaining:
            other_id = str(other)
            if other_id == cid:
                continue
            other_key = category_block_key(other_id, tenant_id=tenant_id, lic_id=lic_id)
            other_members = await redis_call_or_none(database.redis_client.smembers, other_key) or set()
            still_present.update(str(m) for m in other_members)
        to_remove = [d for d in domains if d not in still_present]
        if to_remove:
            await redis_call(database.redis_client.srem, domain_index, *to_remove)

    await redis_call(database.redis_client.delete, block_key)
    await redis_call(database.redis_client.srem, index_key, cid)
    remaining = await redis_call_or_none(database.redis_client.smembers, domain_index) or set()
    _write_category_domains_disk(tenant_id, {str(m) for m in remaining})
    # Same contract as block/allow/override: bump change number then schedule edge rebuild.
    from ..policy.cache_invalidation import invalidate_domain_cache_pattern

    await invalidate_domain_cache_pattern(tenant_id, "*")
    if config.EDGE_POLICY_ENABLED:
        from ..edge_policy.hooks import schedule_edge_policy_rebuild

        schedule_edge_policy_rebuild(tenant_id)
    return {"category": cid, "removed_domains": len(domains)}
