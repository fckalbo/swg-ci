"""Per-tenant false-positive exceptions for DLP indicators / rules."""

from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime
from typing import Any

from .. import database


def _coll():
    return database.authenticated_collection("dlp_exceptions")


async def list_exceptions(tenant_id: str) -> list[dict[str, Any]]:
    coll = _coll()
    if coll is None:
        return []
    cursor = coll.find({"tenant_id": tenant_id, "active": True}).sort("created_at", -1).limit(500)
    out: list[dict[str, Any]] = []
    async for doc in cursor:
        out.append(
            {
                "exception_id": doc.get("exception_id"),
                "tenant_id": doc.get("tenant_id"),
                "indicator": doc.get("indicator"),
                "rule_id": doc.get("rule_id"),
                "reason": doc.get("reason"),
                "created_by": doc.get("created_by"),
                "created_at": doc.get("created_at").isoformat()
                if hasattr(doc.get("created_at"), "isoformat")
                else doc.get("created_at"),
                "active": bool(doc.get("active", True)),
            }
        )
    return out


async def create_exception(
    *,
    tenant_id: str,
    indicator: str | None = None,
    rule_id: str | None = None,
    reason: str = "",
    created_by: str = "operator",
) -> dict[str, Any]:
    if not indicator and not rule_id:
        raise ValueError("indicator or rule_id is required")
    coll = _coll()
    if coll is None:
        raise RuntimeError("MongoDB not available")
    exc_id = f"exc-{uuid.uuid4().hex[:12]}"
    doc = {
        "exception_id": exc_id,
        "tenant_id": tenant_id,
        "indicator": (indicator or "").strip() or None,
        "rule_id": (rule_id or "").strip() or None,
        "reason": (reason or "").strip()[:512],
        "created_by": created_by,
        "created_at": datetime.now(UTC),
        "active": True,
        "ts": time.time(),
    }
    await coll.insert_one(doc)
    return {
        "exception_id": exc_id,
        "tenant_id": tenant_id,
        "indicator": doc["indicator"],
        "rule_id": doc["rule_id"],
        "reason": doc["reason"],
        "created_by": created_by,
        "active": True,
    }


async def deactivate_exception(*, tenant_id: str, exception_id: str) -> bool:
    coll = _coll()
    if coll is None:
        return False
    res = await coll.update_one(
        {"tenant_id": tenant_id, "exception_id": exception_id},
        {"$set": {"active": False}},
    )
    return bool(res.modified_count)


async def is_excepted(*, tenant_id: str, rule_id: str | None, matched_text: str | None) -> bool:
    """Return True when an active exception covers this rule or exact indicator."""
    coll = _coll()
    if coll is None:
        return False
    clauses: list[dict[str, Any]] = []
    if rule_id:
        clauses.append({"rule_id": rule_id})
    if matched_text:
        clauses.append({"indicator": matched_text.strip()})
    if not clauses:
        return False
    doc = await coll.find_one({"tenant_id": tenant_id, "active": True, "$or": clauses})
    return doc is not None
