"""Admin APIs for PR29 proxy compliance visibility."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from ..auth import Identity, require_role
from . import service

router = APIRouter(prefix="/api/v1/security/proxy-compliance", tags=["proxy-compliance"])


class SeedBody(BaseModel):
    client_ip: str = Field(..., max_length=64)
    qname: str = Field(..., max_length=253)
    proxy_matched: bool = False
    device_id: str | None = Field(default=None, max_length=128)


class IgnoreBody(BaseModel):
    client_ip: str = Field(..., max_length=64)
    qname: str = Field(..., max_length=253)


@router.get("/status")
async def proxy_compliance_status(
    principal: Identity = Depends(require_role("auditor")),
    limit: int = Query(50, ge=1, le=200),
):
    _ = principal
    payload = await service.status_payload()
    if payload.get("configured") and limit != 50:
        payload["suspected_unproxied_events"] = await service.list_events(limit=limit)
        payload["count"] = len(payload["suspected_unproxied_events"])
    return payload


@router.get("/events")
async def proxy_compliance_events(
    principal: Identity = Depends(require_role("auditor")),
    limit: int = Query(50, ge=1, le=200),
):
    tenant = (principal.tenant_id or "global").strip() or "global"
    if not service.ff_on():
        return {
            "configured": False,
            "status": "not_configured",
            "items": [],
            "honesty": service.HONESTY,
        }
    items = await service.list_events(limit=limit, tenant_id=tenant)
    return {
        "configured": True,
        "status": "ok",
        "items": items,
        "count": len(items),
        "honesty": service.HONESTY,
        "claims": service._claims(),
    }


@router.post("/seed")
async def proxy_compliance_seed(
    body: SeedBody,
    principal: Identity = Depends(require_role("admin")),
):
    tenant = (principal.tenant_id or "global").strip() or "global"
    try:
        return await service.seed_lab(
            client_ip=body.client_ip,
            qname=body.qname,
            proxy_matched=bool(body.proxy_matched),
            tenant_id=tenant,
            device_id=body.device_id,
        )
    except RuntimeError as exc:
        if str(exc) == "not_configured":
            raise HTTPException(status_code=503, detail="proxy_compliance_disabled") from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/ignore")
async def proxy_compliance_ignore(
    body: IgnoreBody,
    principal: Identity = Depends(require_role("admin")),
):
    try:
        return await service.ignore_pair(
            client_ip=body.client_ip,
            qname=body.qname,
            updated_by=principal.user_id or "admin",
        )
    except RuntimeError as exc:
        if str(exc) == "not_configured":
            raise HTTPException(status_code=503, detail="proxy_compliance_disabled") from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
