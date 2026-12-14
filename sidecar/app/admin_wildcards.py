"""Admin API: tenant-scoped learner wildcard Redis sets."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from . import database
from .audit_chain import write_audit_entry
from .admin_rate_limit import with_write_limit
from .auth import Identity, get_tenant_key, require_role
from .models import DomainRequest
from .policy.set_pagination import paginate_redis_set

logger = logging.getLogger(__name__)

router = APIRouter()
_POLICY_PAGE_SIZES = frozenset({50, 100, 500, 1000})


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


async def _audit(principal: Identity, action: str, details: dict) -> None:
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


def _blocklist_token_from_wildcard(wildcard: str) -> str:
    w = wildcard.strip()
    if w.startswith("*."):
        return w[2:].lower()
    return w.lower()


def _validate_page_size(page_size: int) -> None:
    if page_size not in _POLICY_PAGE_SIZES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"page_size must be one of {sorted(_POLICY_PAGE_SIZES)}",
        )


@router.get("/admin/wildcards/suggested")
async def wildcards_suggested(
    principal: Identity = Depends(require_role("policy_editor")),
    page: int = Query(1, ge=1),
    page_size: int = Query(50),
    q: str = Query("", max_length=500),
):
    """List learner-suggested wildcard patterns awaiting review (paginated)."""
    _validate_page_size(page_size)
    tenant = _tenant(principal)
    key = get_tenant_key("swg:suggested_wildcards", tenant_id=tenant)
    wildcards, total, large = await paginate_redis_set(
        database.redis_client, key, page=page, page_size=page_size, q=q
    )
    out: dict[str, Any] = {
        "wildcards": wildcards,
        "total": total,
        "page": page,
        "page_size": page_size,
    }
    if large and not (q or "").strip():
        out["hint"] = f"Large suggested set ({total} wildcards). Use q= to filter."
    return out


@router.get("/admin/wildcards/active")
async def wildcards_active(
    principal: Identity = Depends(require_role("policy_editor")),
    page: int = Query(1, ge=1),
    page_size: int = Query(50),
    q: str = Query("", max_length=500),
):
    """List approved active wildcards and approval metadata (paginated)."""
    _validate_page_size(page_size)
    tenant = _tenant(principal)
    aw_key = get_tenant_key("swg:active_wildcards", tenant_id=tenant)
    wm_key = get_tenant_key("swg:wildcard_meta", tenant_id=tenant)
    wildcards, total, large = await paginate_redis_set(
        database.redis_client, aw_key, page=page, page_size=page_size, q=q
    )
    meta: dict[str, str] = {}
    if wildcards:
        raw_meta = await database.redis_client.hmget(wm_key, *wildcards)
        for wc, ts in zip(wildcards, raw_meta or []):
            if ts is not None:
                meta[wc] = ts.decode("utf-8") if isinstance(ts, bytes) else str(ts)
    out: dict[str, Any] = {
        "wildcards": wildcards,
        "meta": meta,
        "total": total,
        "page": page,
        "page_size": page_size,
    }
    if large and not (q or "").strip():
        out["hint"] = f"Large active set ({total} wildcards). Use q= to filter."
    return out


@router.post("/admin/wildcards/approve")
async def wildcards_approve(
    req: DomainRequest,
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    tenant = _tenant(principal)
    wildcard = req.domain.strip()
    if not wildcard:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="domain required")
    sug = get_tenant_key("swg:suggested_wildcards", tenant_id=tenant)
    act = get_tenant_key("swg:active_wildcards", tenant_id=tenant)
    wm = get_tenant_key("swg:wildcard_meta", tenant_id=tenant)
    if not await database.redis_client.sismember(sug, wildcard):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="wildcard not in suggested set")
    await database.redis_client.srem(sug, wildcard)
    await database.redis_client.sadd(act, wildcard)
    await database.redis_client.hset(wm, wildcard, datetime.now(timezone.utc).isoformat())
    await database.sync_active_wildcard_bases(tenant_id=tenant)
    from . import config
    from .policy.cache_invalidation import invalidate_domain_cache_pattern

    await invalidate_domain_cache_pattern(tenant, wildcard)
    if config.EDGE_POLICY_ENABLED:
        from .edge_policy.hooks import schedule_edge_policy_rebuild

        schedule_edge_policy_rebuild(tenant)
    await _audit(principal, "wildcard_approve", {"wildcard": wildcard, "tenant_id": tenant})
    return {"status": "approved", "wildcard": wildcard}


@router.post("/admin/wildcards/ignore")
async def wildcards_ignore(
    req: DomainRequest,
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    tenant = _tenant(principal)
    wildcard = req.domain.strip()
    if not wildcard:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="domain required")
    sug = get_tenant_key("swg:suggested_wildcards", tenant_id=tenant)
    bl = get_tenant_key("swg:blocklist", tenant_id=tenant)
    if not await database.redis_client.sismember(sug, wildcard):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="wildcard not in suggested set")
    token = _blocklist_token_from_wildcard(wildcard)
    await database.redis_client.srem(sug, wildcard)
    await database.redis_client.sadd(bl, token)
    from . import blocklist_local, config
    from .policy.cache_invalidation import invalidate_domain_cache_pattern

    await invalidate_domain_cache_pattern(tenant, token)
    if config.BLOCKLIST_LOCAL_ENABLED:
        # Pass post-invalidate generation; None → unknown stamp (never stamp 0).
        blocklist_local.note_local_add(
            tenant,
            token,
            generation=await blocklist_local._current_policy_generation(tenant),
        )
        await blocklist_local.publish_add(tenant, token)
    await _audit(
        principal,
        "wildcard_ignore",
        {"wildcard": wildcard, "blocklist_domain": token, "tenant_id": tenant},
    )
    return {"status": "ignored", "wildcard": wildcard, "blocklist_domain": token}


@router.post("/admin/wildcards/remove")
async def wildcards_remove(
    req: DomainRequest,
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    tenant = _tenant(principal)
    wildcard = req.domain.strip()
    if not wildcard:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="domain required")
    act = get_tenant_key("swg:active_wildcards", tenant_id=tenant)
    wm = get_tenant_key("swg:wildcard_meta", tenant_id=tenant)
    if not await database.redis_client.sismember(act, wildcard):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="wildcard not in active set")
    await database.redis_client.srem(act, wildcard)
    await database.redis_client.hdel(wm, wildcard)
    await database.sync_active_wildcard_bases(tenant_id=tenant)
    from . import config
    from .policy.cache_invalidation import invalidate_domain_cache_pattern

    await invalidate_domain_cache_pattern(tenant, wildcard)
    if config.EDGE_POLICY_ENABLED:
        from .edge_policy.hooks import schedule_edge_policy_rebuild

        schedule_edge_policy_rebuild(tenant)
    await _audit(principal, "wildcard_remove", {"wildcard": wildcard, "tenant_id": tenant})
    return {"status": "removed", "wildcard": wildcard}
