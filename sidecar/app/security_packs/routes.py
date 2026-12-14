"""Admin surfaces for optional mail / url.vet pack profiles."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from ..auth import Identity, require_role
from . import service

router = APIRouter(prefix="/api/v1/security", tags=["security-packs"])


class PackAcceptBody(BaseModel):
    confirm: bool = Field(default=True)


@router.get("/mail-pack")
async def mail_pack_status(principal: Identity = Depends(require_role("auditor"))):
    _ = principal
    return await service.status_payload("mail")


@router.post("/mail-pack/accept")
async def mail_pack_accept(
    body: PackAcceptBody,
    principal: Identity = Depends(require_role("admin")),
):
    try:
        return await service.accept_pack(
            "mail",
            operator=str(getattr(principal, "user_id", None) or "operator"),
            confirm=bool(body.confirm),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=503,
            detail={"error": str(exc), "honesty": service.HONESTY_MAIL},
        ) from exc


@router.post("/mail-pack/clear")
async def mail_pack_clear(principal: Identity = Depends(require_role("admin"))):
    return await service.clear_pack(
        "mail",
        operator=str(getattr(principal, "user_id", None) or "operator"),
    )


@router.get("/urlvet-pack")
async def urlvet_pack_status(principal: Identity = Depends(require_role("auditor"))):
    _ = principal
    return await service.status_payload("urlvet")


@router.post("/urlvet-pack/accept")
async def urlvet_pack_accept(
    body: PackAcceptBody,
    principal: Identity = Depends(require_role("admin")),
):
    try:
        return await service.accept_pack(
            "urlvet",
            operator=str(getattr(principal, "user_id", None) or "operator"),
            confirm=bool(body.confirm),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=503,
            detail={"error": str(exc), "honesty": service.HONESTY_URLVET},
        ) from exc


@router.post("/urlvet-pack/clear")
async def urlvet_pack_clear(principal: Identity = Depends(require_role("admin"))):
    return await service.clear_pack(
        "urlvet",
        operator=str(getattr(principal, "user_id", None) or "operator"),
    )
