"""Admin API: review user-submitted URL block appeals."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from bson import ObjectId
from bson.errors import InvalidId
from pymongo import ReturnDocument
from fastapi import APIRouter, Depends, HTTPException, Query, status

from . import database
from .audit_chain import write_audit_entry
from .admin_rate_limit import with_write_limit
from .auth import Identity, get_tenant_key, require_role
from .models import AppealIdRequest
from . import config
from .rbi_service import PURPOSE_APPEAL_INSPECT, create_tracked_rbi_session
from .classifier_utils import sanitize_url_for_logging

logger = logging.getLogger(__name__)

router = APIRouter()


def _tenant(principal: Identity) -> str:
    """Normalize appeal tenant scope from JWT identity."""
    return (principal.tenant_id or "global").strip() or "global"


async def _audit(principal: Identity, action: str, details: dict) -> None:
    """Append hash-chained audit entry for an appeal admin action."""
    await write_audit_entry(
        database.admin_audit_collection,
        database.admin_audit_meta_collection,
        {
            "user_id": principal.user_id,
            "tenant_id": _tenant(principal),
            "action": action,
            "details": details,
        },
    )


def _require_appeals_coll():
    """Raise 503 when Mongo appeals collection is not initialized."""
    if database.appeals_collection is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Appeals storage not initialized")


@router.get("/admin/appeals")
async def appeals_list(
    status_filter: str | None = Query(None, alias="status"),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    principal: Identity = Depends(require_role("appeals_read")),
):
    """List pending/resolved appeals; tenant-scoped unless admin/superadmin.

    W4-H: helpdesk sees only appeals assigned to them (``assigned_to``).
    """
    _require_appeals_coll()
    filt: dict = {}
    if status_filter:
        filt["status"] = status_filter
    roles = {str(x).strip() for x in (principal.roles or []) if str(x).strip()}
    if not (roles & {"superadmin", "admin"}):
        filt["tenant_id"] = _tenant(principal)
    helpdesk_only = "helpdesk" in roles and not (
        roles & {"superadmin", "admin", "auditor", "policy_editor"}
    )
    if helpdesk_only:
        filt["assigned_to"] = str(principal.user_id or "")
    skip = (page - 1) * limit
    cur = database.appeals_collection.find(filt).sort("created_at", -1).skip(skip).limit(limit)
    rows = await cur.to_list(length=limit)
    out = []
    for r in rows:
        oid = r.get("_id")
        out.append(
            {
                "appeal_id": str(oid) if oid is not None else "",
                "url": r.get("url"),
                "reason": r.get("reason"),
                "user_id": r.get("user_id"),
                "tenant_id": r.get("tenant_id"),
                "wildcard_pattern": r.get("wildcard_pattern"),
                "status": r.get("status"),
                "assigned_to": r.get("assigned_to"),
                "created_at": r.get("created_at").isoformat() if r.get("created_at") else None,
                "inspected_at": r.get("inspected_at").isoformat() if r.get("inspected_at") else None,
                "inspected_by": r.get("inspected_by"),
                "inspect_kasm_id": r.get("inspect_kasm_id"),
            }
        )
    total_count = await database.appeals_collection.count_documents(filt)
    return {"appeals": out, "total": len(out), "page": page, "limit": limit, "total_count": total_count}


@router.post("/admin/appeals/approve")
async def appeals_approve(
    req: AppealIdRequest,
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    """Approve appeal: promote wildcard to active set and mark appeal resolved."""
    _require_appeals_coll()
    try:
        oid = ObjectId(req.appeal_id.strip())
    except InvalidId as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="invalid appeal_id") from exc

    existing = await database.appeals_collection.find_one({"_id": oid})
    if existing and existing.get("status") == "approved":
        wildcard = (existing.get("wildcard_pattern") or "").strip()
        return {"status": "approved", "appeal_id": req.appeal_id, "wildcard": wildcard, "idempotent": True}

    doc = await database.appeals_collection.find_one_and_update(
        {"_id": oid, "status": "pending"},
        {
            "$set": {
                "status": "processing",
                "resolved_at": datetime.now(timezone.utc),
                "resolved_by": principal.user_id,
            }
        },
        return_document=ReturnDocument.BEFORE,
    )
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="appeal not found or not pending")

    tenant = str(doc.get("tenant_id") or "global")
    roles = {str(x).strip() for x in (principal.roles or []) if str(x).strip()}
    if not (roles & {"superadmin", "admin"}) and tenant != _tenant(principal):
        await database.appeals_collection.update_one({"_id": oid}, {"$set": {"status": "pending", "resolved_at": None, "resolved_by": None}})
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="appeal belongs to another tenant")

    wildcard = (doc.get("wildcard_pattern") or "").strip()
    if not wildcard:
        await database.appeals_collection.update_one({"_id": oid}, {"$set": {"status": "pending", "resolved_at": None, "resolved_by": None}})
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="appeal missing wildcard_pattern")

    sug = get_tenant_key("swg:suggested_wildcards", tenant_id=tenant)
    act = get_tenant_key("swg:active_wildcards", tenant_id=tenant)
    wm = get_tenant_key("swg:wildcard_meta", tenant_id=tenant)
    if not await database.redis_client.sismember(sug, wildcard):
        await database.appeals_collection.update_one({"_id": oid}, {"$set": {"status": "pending", "resolved_at": None, "resolved_by": None}})
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="wildcard not in suggested set (may have been removed)",
        )
    await database.redis_client.srem(sug, wildcard)
    await database.redis_client.sadd(act, wildcard)
    await database.redis_client.hset(wm, wildcard, datetime.now(timezone.utc).isoformat())
    await database.sync_active_wildcard_bases(tenant_id=tenant)
    # Bump policy generation so AI cache / coalesce / edge replicas follow (F-108).
    from . import config, rule_expiry
    from .policy.cache_invalidation import invalidate_domain_cache_pattern

    await invalidate_domain_cache_pattern(tenant, wildcard)
    if config.EDGE_POLICY_ENABLED:
        from .edge_policy.hooks import schedule_edge_policy_rebuild

        schedule_edge_policy_rebuild(tenant)

    # Access requests approved from the appeal queue default to 7 days (W3-X).
    expires_at = rule_expiry.utc_now() + rule_expiry.APPEAL_DEFAULT_EXPIRY
    await rule_expiry.set_rule_expiry(tenant, "wildcard", wildcard, expires_at)

    await database.appeals_collection.update_one(
        {"_id": oid},
        {"$set": {"status": "approved", "expires_at": expires_at}},
    )
    await _audit(
        principal,
        "appeal_approve",
        {
            "appeal_id": req.appeal_id,
            "wildcard": wildcard,
            "tenant_id": tenant,
            "expires_at": expires_at.isoformat(),
        },
    )
    return {
        "status": "approved",
        "appeal_id": req.appeal_id,
        "wildcard": wildcard,
        "expires_at": expires_at.isoformat(),
    }


@router.post("/admin/appeals/deny")
async def appeals_deny(
    req: AppealIdRequest,
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    """Deny appeal without activating wildcard; mark appeal resolved."""
    _require_appeals_coll()
    try:
        oid = ObjectId(req.appeal_id.strip())
    except InvalidId as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="invalid appeal_id") from exc

    existing = await database.appeals_collection.find_one({"_id": oid})
    if existing and existing.get("status") == "denied":
        return {"status": "denied", "appeal_id": req.appeal_id, "idempotent": True}

    doc = await database.appeals_collection.find_one_and_update(
        {"_id": oid, "status": "pending"},
        {
            "$set": {
                "status": "denied",
                "resolved_at": datetime.now(timezone.utc),
                "resolved_by": principal.user_id,
            }
        },
        return_document=ReturnDocument.BEFORE,
    )
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="appeal not found or not pending")

    tenant = str(doc.get("tenant_id") or "global")
    roles = {str(x).strip() for x in (principal.roles or []) if str(x).strip()}
    if not (roles & {"superadmin", "admin"}) and tenant != _tenant(principal):
        await database.appeals_collection.update_one({"_id": oid}, {"$set": {"status": "pending", "resolved_at": None, "resolved_by": None}})
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="appeal belongs to another tenant")

    wildcard = (doc.get("wildcard_pattern") or "").strip()
    if wildcard:
        siblings = await database.appeals_collection.count_documents(
            {
                "wildcard_pattern": wildcard,
                "tenant_id": tenant,
                "status": "pending",
                "_id": {"$ne": oid},
            }
        )
        if siblings == 0:
            sug = get_tenant_key("swg:suggested_wildcards", tenant_id=tenant)
            try:
                await database.redis_client.srem(sug, wildcard)
            except Exception as exc:
                logger.warning("Appeal deny: srem suggested failed: %s", exc)
    # D13: rejected appeal = confirmed block → learn page embedding (never auto on classify).
    milvus_learn: dict | None = None
    appeal_url = (doc.get("url") or "").strip()
    if appeal_url:
        try:
            from .classifier_ml import milvus_learn_from_confirmed_block

            milvus_learn = await milvus_learn_from_confirmed_block(
                appeal_url, source="appeal_deny", tenant_id=tenant
            )
        except Exception as exc:
            logger.warning("Appeal deny: milvus learn failed: %s", exc)
            milvus_learn = {"status": "error", "detail": str(exc)[:200]}

    await _audit(
        principal,
        "appeal_deny",
        {
            "appeal_id": req.appeal_id,
            "wildcard_pattern": wildcard,
            "tenant_id": tenant,
            "url": sanitize_url_for_logging(appeal_url) if appeal_url else None,
            "milvus_learn": milvus_learn,
        },
    )
    out = {"status": "denied", "appeal_id": req.appeal_id}
    if milvus_learn is not None:
        out["milvus"] = milvus_learn
    return out

@router.post("/admin/appeals/{appeal_id}/inspect", status_code=status.HTTP_201_CREATED)
async def appeals_inspect(
    appeal_id: str,
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    """Open the appealed URL in a short-lived RBI session for reviewer inspection.

    Does **not** approve the appeal or change policy. Capacity shares the global RBI pool.
    """
    _require_appeals_coll()
    aid = (appeal_id or "").strip()
    try:
        oid = ObjectId(aid)
    except InvalidId as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="invalid appeal_id") from exc

    doc = await database.appeals_collection.find_one({"_id": oid})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="appeal not found")

    tenant = str(doc.get("tenant_id") or "global")
    roles = {str(x).strip() for x in (principal.roles or []) if str(x).strip()}
    if not (roles & {"superadmin", "admin"}) and tenant != _tenant(principal):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="appeal belongs to another tenant")

    url = (doc.get("url") or "").strip()
    if not url:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="appeal missing url")

    # Reuse active inspect session for this appeal if still running.
    if database.rbi_sessions_collection is not None:
        existing = await database.rbi_sessions_collection.find_one(
            {
                "appeal_id": aid,
                "purpose": PURPOSE_APPEAL_INSPECT,
                "status": "active",
            }
        )
        if existing:
            from .rbi_service import serialize_rbi_session

            session = serialize_rbi_session(existing)
            return {"status": "active", "idempotent": True, "session": session, "appeal_id": aid}

    duration = max(5, int(getattr(config, "RBI_RBI_INSPECT_MINUTES", 20)))
    session = await create_tracked_rbi_session(
        url=url,
        duration_minutes=duration,
        purpose=PURPOSE_APPEAL_INSPECT,
        created_by=principal.user_id,
        tenant_id=_tenant(principal),
        requester_user_id=principal.user_id,
        appeal_id=aid,
        browser="firefox",
    )
    now = datetime.now(timezone.utc)
    await database.appeals_collection.update_one(
        {"_id": oid},
        {
            "$set": {
                "inspected_at": now,
                "inspected_by": principal.user_id,
                "inspect_kasm_id": session.get("kasm_id"),
            }
        },
    )
    await _audit(
        principal,
        "appeal.inspect",
        {
            "appeal_id": aid,
            "kasm_id": session.get("kasm_id"),
            "target_url": sanitize_url_for_logging(url),
            "duration_minutes": duration,
        },
    )
    return {"status": "created", "idempotent": False, "session": session, "appeal_id": aid}

