"""Collect suffix rule sources for edge-policy snapshot compilation."""

from __future__ import annotations

import logging

from .. import config, database
from ..auth import get_tenant_key
from ..classifier_utils import wildcard_base_from_pattern
from ..policy_set_scan import scan_set_members
from ..redis_call import RedisUnavailableError
from .suffix_compiler import (
    CDN_CLASS_DEDICATED,
    CDN_CLASS_SHARED,
    CDN_CLASS_TENANT,
    SuffixRule,
    VERDICT_ALLOW,
    normalize_suffix,
)

logger = logging.getLogger(__name__)


async def load_tenant_wildcard_bases(tenant_id: str, *, strict: bool = False) -> set[str]:
    """Read ``swg:active_wildcard_bases`` for tenant-scoped suffix rules.

    ``strict`` (W11 M6, the edge scoped set's category expansion): a store that cannot be read raises instead of
    reading as no base.
    """
    if database.redis_client is None:
        if strict:
            raise RedisUnavailableError("Redis client not initialized")
        return set()
    key = get_tenant_key("swg:active_wildcard_bases", tenant_id=tenant_id)
    try:
        raw = await scan_set_members(key)
    except Exception as exc:
        if strict:
            raise
        logger.warning("Could not load active_wildcard_bases tenant=%s: %s", tenant_id, exc)
        return set()
    bases: set[str] = set()
    for item in raw:
        base = normalize_suffix(wildcard_base_from_pattern(item) if item.startswith("*.") else item)
        if base:
            bases.add(base)
    return bases


def static_suffix_rules(tenant_bases: set[str]) -> list[SuffixRule]:
    """Build static + tenant suffix rules for snapshot compilation."""
    rules: list[SuffixRule] = []

    dedicated = set(config.CDN_DEDICATED_SUFFIXES) | set(config.PRE_APPROVED_TLDS)
    for suffix in sorted(dedicated):
        rules.append(SuffixRule(suffix, VERDICT_ALLOW, CDN_CLASS_DEDICATED))

    for suffix in sorted(config.CDN_SHARED_SUFFIXES):
        rules.append(SuffixRule(suffix, VERDICT_ALLOW, CDN_CLASS_SHARED))

    for suffix in sorted(tenant_bases):
        if suffix in dedicated:
            continue
        rules.append(SuffixRule(suffix, VERDICT_ALLOW, CDN_CLASS_TENANT))

    return rules
