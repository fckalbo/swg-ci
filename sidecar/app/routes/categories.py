"""Category management admin routes (premium — requires category_blocking license)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from ..auth import Identity
from ..categories import service as category_service
from ..edge_policy.snapshot_builder import build_edge_policy_snapshot
from ..licensing.guard import require_feature
from ..licensing.schema import Feature, LicenseContext
from ..rbac import require_role

router = APIRouter(prefix="/admin/categories", tags=["categories"])


class CategoryDomainsBody(BaseModel):
    domains: list[str] = Field(..., min_length=1, max_length=5000)


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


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
    principal: Identity = Depends(require_role("policy_editor")),
    _lic: LicenseContext = Depends(require_feature(Feature.CATEGORY_BLOCKING)),
) -> dict[str, Any]:
    tid = _tenant(principal)
    result = await category_service.add_domains_to_category(tid, cat_id, body.domains)
    return {"tenant_id": tid, **result}


@router.delete("/{cat_id}")
async def clear_category(
    cat_id: str,
    principal: Identity = Depends(require_role("policy_editor")),
    _lic: LicenseContext = Depends(require_feature(Feature.CATEGORY_BLOCKING)),
) -> dict[str, Any]:
    tid = _tenant(principal)
    result = await category_service.clear_category(tid, cat_id)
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
