"""Admin API: Shadow IT risk ledger + PR17c polish (accept-risk)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .. import config
from ..admin_audit_chain import guarded_admin_change
from ..analytics import shadow_polish
from ..auth import Identity
from ..licensing.guard import require_feature
from ..licensing.schema import Feature, LicenseContext
from ..modules import require_module
from ..rbac import require_role

router = APIRouter(prefix="/admin/shadow-it", tags=["shadow-it"], dependencies=[require_module("casb")])


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


def _operator(principal: Identity) -> str:
    """F3: the signed-in user (``Identity`` has no ``sub``; reading it made every row say "operator")."""
    return str(principal.user_id or "operator")


class AcceptRiskBody(BaseModel):
    host: str = Field(..., min_length=1, max_length=253)
    reason: str = Field(..., min_length=3, max_length=shadow_polish.REASON_MAX)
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
    reason: str = Field(..., min_length=3, max_length=shadow_polish.REASON_MAX)


@router.post("/action")
async def shadow_it_action(
    body: ActionBody,
    request: Request,
    principal: Identity = Depends(require_role("admin")),
):
    """ff_3: allow|block|monitor|accept_risk with reason — recorded in the admin trail, not enforced (E-54).

    Validated first (no row when refused); the trail row is written before anything is stored
    (trail down: 503, nothing stored). Not full SaaS CASB.
    """
    tid = (principal.tenant_id or "global").strip() or "global"
    operator = _operator(principal)
    try:
        checked = shadow_polish.check_action(host=body.host, action=body.action, reason=body.reason)
        return await guarded_admin_change(
            request,
            user_id=principal.user_id,
            tenant_id=tid,
            action="shadow_it_action",
            started_details={"tenant_id": tid, **checked},
            perform=lambda: shadow_polish.apply_action(
                host=checked["host"],
                action=checked["action"],
                reason=checked["reason"],
                tenant_id=tid,
                operator=operator,
            ),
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
    request: Request,
    principal: Identity = Depends(require_role("admin")),
    _lic: LicenseContext = Depends(require_feature(Feature.SHADOW_IT)),
) -> dict[str, Any]:
    """PR17c / A39: operator accept-risk with reason — written to the admin trail, not a CRM ticket.

    Validated first (no row when refused); the trail row is written before anything is stored
    (trail down: 503, nothing stored). Nothing is blocked or approved.
    """
    _ = _lic
    tid = _tenant(principal)
    operator = _operator(principal)
    try:
        checked = shadow_polish.check_accept(host=body.host, reason=body.reason, template=body.template)
        return await guarded_admin_change(
            request,
            user_id=principal.user_id,
            tenant_id=tid,
            action="shadow_it_accept_risk",
            started_details={"tenant_id": tid, **checked},
            perform=lambda: shadow_polish.accept_risk(
                host=checked["host"],
                reason=checked["reason"],
                tenant_id=tid,
                operator=operator,
                template=checked["template"],
            ),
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
