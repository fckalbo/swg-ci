"""Admin API for ff_4 slim runbooks."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from ..auth import Identity, require_role
from . import service

router = APIRouter(prefix="/api/v1/admin/runbooks", tags=["runbooks"])


class RunBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    confirm: bool = False


@router.get("")
async def get_runbooks(principal: Identity = Depends(require_role("auditor"))):
    _ = principal
    return service.catalog_status()


@router.get("/runs")
async def get_runs(principal: Identity = Depends(require_role("auditor"))):
    tid = (principal.tenant_id or "global").strip() or "global"
    return await service.list_runs(tenant_id=tid)


@router.post("/run")
async def post_run(body: RunBody, principal: Identity = Depends(require_role("admin"))):
    tid = (principal.tenant_id or "global").strip() or "global"
    try:
        return await service.run_runbook(
            name=body.name,
            tenant_id=tid,
            actor=getattr(principal, "sub", None) or "operator",
            confirm=bool(body.confirm),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
