"""Tenant-scoped DLP custom regex rules — MongoDB + Redis cache sync."""

from __future__ import annotations

import json
import logging
import re
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from pymongo import ReturnDocument

from .. import config, database
from ..redis_call import redis_call, redis_call_or_none
from .patterns import DlpPattern, PatternAction, PatternSeverity

logger = logging.getLogger(__name__)

_RISK_TO_SEVERITY: dict[str, PatternSeverity] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
}

_RISK_TO_ACTION: dict[str, PatternAction] = {
    "critical": "block",
    "high": "block",
    "medium": "alert",
    "low": "log",
}

# Structural patterns associated with catastrophic backtracking (ReDoS).
_REDOS_SUSPICIOUS = re.compile(
    r"(\([^)]*[+*?][^)]*\)[+*?])|(\([^)]*\|[^)]*\)[+*?])|(\(\?\=|\(\?\!)",
    re.IGNORECASE,
)
_REDOS_CANARY = "a" * 32 + "!"
_REDOS_BUDGET_MS = 50.0


def _redos_canary_exceeds_budget(compiled: re.Pattern[str], budget_ms: float = _REDOS_BUDGET_MS) -> bool:
    """Return True when canary match exceeds safe wall-clock budget."""
    t0 = time.perf_counter()
    compiled.search(_REDOS_CANARY)
    return (time.perf_counter() - t0) * 1000.0 > budget_ms


def validate_regex_pattern(pattern: str) -> re.Pattern[str]:
    """Compile regex; reject invalid or ReDoS-risky patterns."""
    raw = (pattern or "").strip()
    if not raw:
        raise ValueError("regex_pattern must not be empty")
    if len(raw) > 2048:
        raise ValueError("regex_pattern exceeds 2048 character limit")
    if _REDOS_SUSPICIOUS.search(raw):
        raise ValueError("ReDoS risk: nested or alternation quantifiers are not allowed")
    try:
        compiled = re.compile(raw, re.MULTILINE)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc
    if _redos_canary_exceeds_budget(compiled):
        raise ValueError("ReDoS risk: pattern exceeded safe evaluation time budget")
    return compiled


def _cache_key(tenant_id: str) -> str:
    return f"swg:dlp:custom_rules:{tenant_id}"


def _serialize(doc: dict[str, Any]) -> dict[str, Any]:
    updated = doc.get("updated_at")
    return {
        "rule_id": doc.get("rule_id"),
        "tenant_id": doc.get("tenant_id"),
        "name": doc.get("name"),
        "regex_pattern": doc.get("regex_pattern"),
        "risk_level": doc.get("risk_level"),
        "description": doc.get("description"),
        "is_active": bool(doc.get("is_active", True)),
        "updated_at": updated.isoformat() if hasattr(updated, "isoformat") else updated,
    }


async def invalidate_cache(tenant_id: str) -> None:
    if database.redis_client is None:
        return
    await redis_call(database.redis_client.delete, _cache_key(tenant_id))


async def list_rules(tenant_id: str, *, include_inactive: bool = True) -> list[dict[str, Any]]:
    coll = database.dlp_custom_rules_collection
    if coll is None:
        return []
    q: dict[str, Any] = {"tenant_id": tenant_id}
    if not include_inactive:
        q["is_active"] = True
    raw_docs: list[dict[str, Any]] = []
    cursor = coll.find(q)
    if hasattr(cursor, "sort"):
        cursor = cursor.sort("updated_at", -1)
    async for doc in cursor:
        raw_docs.append(doc)
    return [_serialize(doc) for doc in raw_docs]


async def _load_rules_from_mongo(tenant_id: str) -> list[dict[str, Any]]:
    return await list_rules(tenant_id, include_inactive=False)


async def get_active_rules_cached(tenant_id: str) -> list[dict[str, Any]]:
    """Return active tenant rules, preferring Redis cache when warm."""
    tid = (tenant_id or "global").strip() or "global"
    if database.redis_client is not None:
        raw = await redis_call_or_none(database.redis_client.get, _cache_key(tid))
        if raw:
            try:
                parsed = json.loads(str(raw))
                if isinstance(parsed, list):
                    return parsed
            except json.JSONDecodeError:
                logger.warning("Invalid DLP custom rules cache for tenant=%s", tid)

    rules = await _load_rules_from_mongo(tid)
    if database.redis_client is not None:
        ttl = int(getattr(config, "DLP_CUSTOM_RULES_CACHE_TTL", 60))
        await redis_call(
            database.redis_client.setex,
            _cache_key(tid),
            ttl,
            json.dumps(rules),
        )
    return rules


async def create_rule(
    *,
    tenant_id: str,
    name: str,
    regex_pattern: str,
    risk_level: str = "high",
    description: str | None = None,
    is_active: bool = True,
) -> dict[str, Any]:
    coll = database.dlp_custom_rules_collection
    if coll is None:
        raise RuntimeError("MongoDB not available")

    validate_regex_pattern(regex_pattern)
    risk = (risk_level or "high").strip().lower()
    if risk not in _RISK_TO_SEVERITY:
        raise ValueError(f"unsupported risk_level: {risk_level}")

    now = datetime.now(UTC)
    rule_id = str(uuid.uuid4())
    doc = {
        "rule_id": rule_id,
        "tenant_id": tenant_id,
        "name": name.strip(),
        "regex_pattern": regex_pattern.strip(),
        "risk_level": risk,
        "description": (description or "").strip() or None,
        "is_active": bool(is_active),
        "updated_at": now,
    }
    await coll.insert_one(doc)
    await invalidate_cache(tenant_id)
    return _serialize(doc)


async def update_rule(
    *,
    tenant_id: str,
    rule_id: str,
    name: str | None = None,
    regex_pattern: str | None = None,
    risk_level: str | None = None,
    description: str | None = None,
    is_active: bool | None = None,
) -> dict[str, Any] | None:
    coll = database.dlp_custom_rules_collection
    if coll is None:
        raise RuntimeError("MongoDB not available")

    patch: dict[str, Any] = {"updated_at": datetime.now(UTC)}
    if name is not None:
        patch["name"] = name.strip()
    if regex_pattern is not None:
        validate_regex_pattern(regex_pattern)
        patch["regex_pattern"] = regex_pattern.strip()
    if risk_level is not None:
        risk = risk_level.strip().lower()
        if risk not in _RISK_TO_SEVERITY:
            raise ValueError(f"unsupported risk_level: {risk_level}")
        patch["risk_level"] = risk
    if description is not None:
        patch["description"] = description.strip() or None
    if is_active is not None:
        patch["is_active"] = bool(is_active)

    result = await coll.find_one_and_update(
        {"tenant_id": tenant_id, "rule_id": rule_id},
        {"$set": patch},
        return_document=ReturnDocument.AFTER,
    )
    if result is None:
        return None
    await invalidate_cache(tenant_id)
    return _serialize(result)


async def delete_rule(*, tenant_id: str, rule_id: str) -> bool:
    coll = database.dlp_custom_rules_collection
    if coll is None:
        raise RuntimeError("MongoDB not available")
    result = await coll.delete_one({"tenant_id": tenant_id, "rule_id": rule_id})
    if result.deleted_count:
        await invalidate_cache(tenant_id)
        return True
    return False


async def compile_tenant_custom_rules(tenant_id: str) -> list[DlpPattern]:
    """Load tenant regex rules from cache/Mongo and compile to ``DlpPattern`` entries."""
    rules = await get_active_rules_cached(tenant_id)
    patterns: list[DlpPattern] = []
    for row in rules:
        if not row.get("is_active", True):
            continue
        pattern_text = str(row.get("regex_pattern") or "").strip()
        if not pattern_text:
            continue
        try:
            compiled = validate_regex_pattern(pattern_text)
        except ValueError:
            logger.warning("Skipping invalid cached custom rule %s for tenant=%s", row.get("rule_id"), tenant_id)
            continue
        rule_id = str(row.get("rule_id") or "unknown")
        risk = str(row.get("risk_level") or "high").lower()
        patterns.append(
            DlpPattern(
                id=f"CUSTOM_{rule_id}",
                name=str(row.get("name") or f"Custom rule {rule_id[:8]}"),
                category="custom",
                regex=compiled,
                severity=_RISK_TO_SEVERITY.get(risk, "high"),
                action=_RISK_TO_ACTION.get(risk, "block"),
                post_validators=(),
            )
        )
    return patterns
