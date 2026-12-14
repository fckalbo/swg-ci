"""Invalidate per-URL classify cache when policy lists change.

Classify score cache keys are ``tenant:{id}:cache:{url_hash}`` (unchanged across
policy generations). Values embed ``{generation}:{score}``; bumping generation
invalidates logically without deleting keys. Every cache write must use a bounded
TTL (see ``get_classify_cache_ttl_seconds``) so stale entries expire from Redis.
"""

from __future__ import annotations

import logging

from .. import config, database
from ..auth import get_tenant_key

logger = logging.getLogger(__name__)

# Upper bound for Redis classify cache TTL (H2-5 / polish: prevent unbounded growth).
_MAX_CLASSIFY_CACHE_TTL_SECONDS = 3600


def get_classify_cache_ttl_seconds() -> int:
    """TTL for ``SETEX`` on classify cache keys (capped at 1 hour)."""
    raw = int(getattr(config, "CLASSIFY_CACHE_TTL_SECONDS", 3600))
    return max(1, min(raw, _MAX_CLASSIFY_CACHE_TTL_SECONDS))


async def get_policy_generation(tenant_id: str) -> int:
    """Return current policy generation counter for a tenant (0 when unset)."""
    if database.redis_client is None:
        return 0
    gen_key = get_tenant_key("swg:policy_generation", tenant_id=tenant_id)
    try:
        raw = await database.redis_client.get(gen_key)
        if raw is None:
            return 0
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode()
        return int(str(raw))
    except Exception as exc:
        logger.warning("policy generation read failed tenant=%s: %s", tenant_id, exc)
        return 0


async def invalidate_domain_cache_pattern(tenant_id: str, domain: str) -> None:
    """Bump policy generation so stale cache entries are ignored on next classify."""
    _ = domain
    if database.redis_client is None:
        return
    gen_key = get_tenant_key("swg:policy_generation", tenant_id=tenant_id)
    try:
        await database.redis_client.incr(gen_key)
    except Exception as exc:
        logger.warning("policy generation bump failed tenant=%s: %s", tenant_id, exc)


def parse_cached_score(raw: object, current_gen: int) -> float | None:
    """Parse ``{gen}:{score}`` cache value; return None when generation is stale."""
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        text = raw.decode()
    else:
        text = str(raw)
    if ":" not in text:
        return None
    gen_str, score_str = text.split(":", 1)
    try:
        if int(gen_str) != current_gen:
            return None
        return float(score_str)
    except ValueError:
        return None


def format_cached_score(generation: int, score: float) -> str:
    """Serialize cache value with embedded policy generation."""
    return f"{generation}:{score}"
