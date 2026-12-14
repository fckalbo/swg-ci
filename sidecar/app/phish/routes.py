"""Trap-page warn HTTP surfaces: /classify/phish + Admin security/phish check."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from ..auth import Identity, get_current_identity, require_role
from . import service

router = APIRouter(tags=["phish-warn"])
api_v1_router = APIRouter(prefix="/security/phish", tags=["phish-warn"])


class PhishCheckBody(BaseModel):
    url: str = Field(..., min_length=1, max_length=4096)
    include_html: bool = True


@router.post("/classify/phish")
async def classify_phish(
    body: PhishCheckBody,
    identity: Identity = Depends(get_current_identity),
) -> dict[str, Any]:
    """Warn-only URL reputation (local IOC / demo). Never block-by-default."""
    _ = identity
    result = await service.check_url(body.url, include_html=bool(body.include_html))
    if result.get("verdict") == "block":
        # Contract guard — service must never emit block.
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="phish_warn_must_not_block",
        )
    return result


@router.get("/classify/phish/interstitial")
async def classify_phish_interstitial(
    url: str = Query(..., min_length=1, max_length=4096),
    identity: Identity = Depends(get_current_identity),
) -> Response:
    """PR17d: raw warn HTML for Envoy Lua local-reply (warn-only)."""
    _ = identity
    result = await service.check_url(url, include_html=True)
    if result.get("verdict") == "block":
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="phish_warn_must_not_block",
        )
    if result.get("verdict") != "warn":
        return Response(status_code=204)
    html = result.get("warn_html") or "<html><body>warn</body></html>"
    return HTMLResponse(
        content=html,
        status_code=200,
        headers={
            "x-amastan-phish-verdict": "warn",
            "x-amastan-phish-mode": "warn_only",
            "cache-control": "no-store",
        },
    )


@api_v1_router.get("/status")
async def phish_status_v1(principal: Identity = Depends(require_role("auditor"))) -> dict[str, Any]:
    """Admin Security → Phish warnings status (same honesty as M2 path)."""
    _ = principal
    return await service.get_status()


@api_v1_router.get("/patterns")
async def phish_patterns_v1(principal: Identity = Depends(require_role("auditor"))) -> dict[str, Any]:
    """R-LC-C: local pattern catalog + hit counts (warn-only; not Safe Browsing)."""
    _ = principal
    return await service.get_patterns()


@api_v1_router.post("/check")
async def phish_check_v1(
    body: PhishCheckBody,
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    """Operator probe — same engine as POST /classify/phish."""
    _ = principal
    return await service.check_url(body.url, include_html=bool(body.include_html))


class PhishProceedBody(BaseModel):
    url: str = Field(default="", max_length=4096)
    host: str = Field(default="", max_length=253)
    source: str = Field(default="cookie", max_length=64)


@api_v1_router.post("/proceed")
async def phish_proceed_v1(
    body: PhishProceedBody,
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    """PR17d: record Continue anyway — never block."""
    _ = principal
    return await service.record_proceed(url=body.url, host=body.host, source=body.source)


@router.post("/classify/phish/proceed")
async def classify_phish_proceed(
    body: PhishProceedBody,
    identity: Identity = Depends(get_current_identity),
) -> dict[str, Any]:
    """Envoy Lua / lab path to record proceed (classify audience JWT)."""
    _ = identity
    return await service.record_proceed(url=body.url, host=body.host, source=body.source or "envoy")
