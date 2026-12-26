"""Category management admin routes (premium — requires category_blocking license)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from ..admin_audit_chain import guarded_admin_change
from ..auth import Identity
from ..categories import service as category_service
from ..edge_policy.snapshot_builder import build_edge_policy_snapshot
from ..licensing.guard import require_feature
from ..licensing.schema import Feature, LicenseContext
from ..rbac import require_role

router = APIRouter(prefix="/admin/categories", tags=["categories"])

# A18 (B-001): a category change names at most this many of its sites in the admin trail.
TRAIL_SAMPLE_SIZE = 5


class CategoryDomainsBody(BaseModel):
    domains: list[str] = Field(..., min_length=1, max_length=5000)


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


def _trail_details(tid: str, cid: str, count: int, domains: list[str]) -> dict[str, Any]:
    """What the trail row says about a category change: the category, how many sites, a short sample."""
    return {
        "tenant_id": tid,
        "category": cid,
        "domain_count": count,
        "domains_sample": sorted(domains)[:TRAIL_SAMPLE_SIZE],
    }


@router.get("")
async def list_categories(
    principal: Identity = Depends(require_role("policy_editor")),
    _lic: LicenseContext = Depends(require_feature(Feature.CATEGORY_BLOCKING)),
) -> dict[str, Any]:
    tid = _tenant(principal)
    cats = await category_service.list_categories(tid)
    return {"tenant_id": tid, "categories": cats}


@router.get("/{cat_id}/domains")
async def get_category_domains(
    cat_id: str,
    limit: int = Query(500, ge=1, le=5000),
    principal: Identity = Depends(require_role("policy_editor")),
    _lic: LicenseContext = Depends(require_feature(Feature.CATEGORY_BLOCKING)),
) -> dict[str, Any]:
    tid = _tenant(principal)
    domains = await category_service.list_category_domains(tid, cat_id, limit=limit)
    return {"tenant_id": tid, "category": cat_id, "domains": domains, "count": len(domains)}


@router.post("/{cat_id}/domains")
async def add_category_domains(
    cat_id: str,
    body: CategoryDomainsBody,
    request: Request,
    principal: Identity = Depends(require_role("policy_editor")),
    _lic: LicenseContext = Depends(require_feature(Feature.CATEGORY_BLOCKING)),
) -> dict[str, Any]:
    """Add sites to a category; the trail row is written first (trail down: 503, nothing added)."""
    tid = _tenant(principal)
    cid = cat_id.strip().lower()
    # Same normalisation as the store, so the row counts the sites that are really added.
    domains = sorted({d for d in (category_service.normalize_domain(x) for x in body.domains) if d})
    result = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tid,
        action="category_domains_add",
        started_details=_trail_details(tid, cid, len(domains), domains),
        perform=lambda: category_service.add_domains_to_category(tid, cat_id, body.domains),
        completed_details=lambda r: {"added": r.get("added")},
    )
    return {"tenant_id": tid, **result}


@router.delete("/{cat_id}")
async def clear_category(
    cat_id: str,
    request: Request,
    principal: Identity = Depends(require_role("policy_editor")),
    _lic: LicenseContext = Depends(require_feature(Feature.CATEGORY_BLOCKING)),
) -> dict[str, Any]:
    """Clear a category; the trail row is written first (trail down: 503, nothing cleared)."""
    tid = _tenant(principal)
    cid = cat_id.strip().lower()
    count = next(
        (int(c.get("domain_count") or 0) for c in await category_service.list_categories(tid) if c.get("id") == cid),
        0,
    )
    sample = await category_service.list_category_domains(tid, cid, limit=TRAIL_SAMPLE_SIZE)
    result = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tid,
        action="category_clear",
        started_details=_trail_details(tid, cid, count, sample),
        perform=lambda: category_service.clear_category(tid, cat_id),
    )
    return {"tenant_id": tid, **result}


@router.post("/sync")
async def sync_categories_to_snapshot(
    principal: Identity = Depends(require_role("policy_editor")),
    _lic: LicenseContext = Depends(require_feature(Feature.CATEGORY_BLOCKING)),
) -> dict[str, Any]:
    """Trigger slow-path snapshot rebuild so category domains enter the edge bloom."""
    tid = _tenant(principal)
    manifest = await build_edge_policy_snapshot(tid)
    if manifest.get("skipped"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=manifest,
        )
    return {"tenant_id": tid, "snapshot": manifest}
