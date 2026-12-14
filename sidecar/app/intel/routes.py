"""Intel APIs — POST /intel/refresh · GET /api/v1/intel/status (M1 PR3)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status

from .. import config
from ..auth import Identity, require_role
from . import service

router = APIRouter(tags=["intel"])
api_v1_router = APIRouter(prefix="/intel", tags=["intel"])


@router.post("/intel/refresh")
@api_v1_router.post("/refresh")
async def intel_refresh(
    principal: Identity = Depends(require_role("admin")),
    airgap: bool = Query(default=False, description="Force air-gap mirror path"),
):
    """Trigger one threat-fetcher sync (online or air-gap)."""
    _ = principal
    if not (config.FF_INTEL_ENABLED or config.THREAT_FEED_ENABLED):
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="intel_disabled")
    result = await service.refresh(force_airgap=airgap)
    if not result.get("ok"):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=result.get("reason") or "intel_refresh_failed",
        )
    return result


@router.get("/intel/status")
@api_v1_router.get("/status")
async def intel_status(principal: Identity = Depends(require_role("auditor"))):
    """Intel sync status (auditor+). Does not affect /ready."""
    _ = principal
    return await service.get_status()
