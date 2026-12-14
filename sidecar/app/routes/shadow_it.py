"""Admin API: Shadow IT risk ledger + PR17c polish (accept-risk)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .. import config
from ..analytics import shadow_polish
from ..auth import Identity
from ..licensing.guard import require_feature
from ..licensing.schema import Feature, LicenseContext
from ..modules import require_module
from ..rbac import require_role

router = APIRouter(prefix="/admin/shadow-it", tags=["shadow-it"], dependencies=[require_module("casb")])


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


class AcceptRiskBody(BaseModel):
    host: str = Field(..., min_length=1, max_length=253)
    reason: str = Field(..., min_length=3, max_length=2000)
    template: str = Field(default="accept_risk", max_length=32)


@router.get("/status")
async def shadow_it_status(
    principal: Identity = Depends(require_role("auditor")),
    _lic: LicenseContext = Depends(require_feature(Feature.SHADOW_IT)),
) -> dict[str, Any]:
    """PR17c polish status — FF_SHADOW_IT_POLISH off → not_configured."""
    _ = principal
    _ = _lic
    return shadow_polish.status_payload()


@router.get("/ledger")
async def get_shadow_ledger(
    principal: Identity = Depends(require_role("auditor")),
    _lic: LicenseContext = Depends(require_feature(Feature.SHADOW_IT)),
) -> dict[str, Any]:
    """Return the cached Shadow IT risk ledger for the current tenant (PR17c enriched)."""
    _ = _lic
    tid = _tenant(principal)
    enriched = await shadow_polish.enriched_ledger(tenant_id=tid)
    scores = [int(a.get("risk_score") or 0) for a in enriched.get("apps") or []]
    enriched["score_summary"] = {
        "max": max(scores) if scores else 0,
        "avg": round(sum(scores) / len(scores), 1) if scores else 0,
        "high_or_above": sum(1 for s in scores if s >= 70),
    }
    enriched["licensed_badge"] = "Licensed"
    if not enriched.get("honesty"):
        enriched["honesty"] = shadow_polish.HONESTY
    return enriched


@router.get("/accepts")
async def list_accept_risk(
    principal: Identity = Depends(require_role("auditor")),
    _lic: LicenseContext = Depends(require_feature(Feature.SHADOW_IT)),
) -> dict[str, Any]:
    _ = _lic
    tid = _tenant(principal)
    items = await shadow_polish.list_accepts(tenant_id=tid)
    return {
        "items": items,
        "count": len(items),
        **shadow_polish.status_payload(),
    }


class ActionBody(BaseModel):
    host: str = Field(..., max_length=256)
    action: str = Field(..., max_length=32)
    reason: str = Field(..., min_length=3, max_length=2000)


@router.post("/action")
async def shadow_it_action(
    body: ActionBody,
    principal: Identity = Depends(require_role("admin")),
):
    """ff_3: allow|block|monitor|accept_risk with reason — policy delta + audit (not full SaaS CASB)."""
    tid = (principal.tenant_id or "global").strip() or "global"
    try:
        return await shadow_polish.apply_action(
            host=body.host,
            action=body.action,
            reason=body.reason,
            tenant_id=tid,
            operator=getattr(principal, "sub", None) or "operator",
        )
    except RuntimeError as exc:
        if str(exc) == "not_configured":
            raise HTTPException(
                status_code=503,
                detail={
                    "status": "not_configured",
                    "ff_shadow_it_polish": bool(getattr(config, "FF_SHADOW_IT_POLISH", False)),
                    "honesty": shadow_polish.HONESTY,
                    "claims": shadow_polish._claims(),
                },
            ) from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/accept")
async def accept_shadow_risk(
    body: AcceptRiskBody,
    principal: Identity = Depends(require_role("admin")),
    _lic: LicenseContext = Depends(require_feature(Feature.SHADOW_IT)),
) -> dict[str, Any]:
    """PR17c: operator accept-risk with reason — audit row, not CRM ticket."""
    _ = _lic
    tid = _tenant(principal)
    try:
        return await shadow_polish.accept_risk(
            host=body.host,
            reason=body.reason,
            tenant_id=tid,
            operator=str(getattr(principal, "user_id", None) or "operator"),
            template=body.template,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        if str(exc) == "not_configured":
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "not_configured",
                    "honesty": shadow_polish.HONESTY,
                    "ff_shadow_it_polish": bool(getattr(config, "FF_SHADOW_IT_POLISH", False)),
                },
            ) from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc
