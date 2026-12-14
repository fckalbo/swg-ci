"""Edge DLP body tap for Envoy Wasm upload fast path (async chunk scan)."""

from __future__ import annotations

import logging
from typing import Any

import pydantic
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse

from .appliance_setup import enforce_appliance_configured
from .auth import Identity, require_envoy_wasm_identity
from . import config
from .dlp.tap_scan import scan_tap_chunk
from .dlp.tap_stream import enqueue_tap_chunk

logger = logging.getLogger(__name__)

router = APIRouter()


class DlpTapChunkRequest(pydantic.BaseModel):
    url: str
    method: str = "POST"
    chunk_b64: str = ""
    offset: int = 0
    eof: bool = False
    jwt_token: str = ""
    content_type: str = ""
    content_length: int | None = None


@router.post("/dlp/tap/enqueue")
async def dlp_tap_enqueue(
    request: Request,
    identity: Identity = Depends(require_envoy_wasm_identity),
) -> Any:
    """Queue one upload chunk to Redis stream (fast path; scan in background worker)."""
    await enforce_appliance_configured()
    if not config.DLP_ENABLED:
        return {"verdict": "allow", "reason": "dlp_disabled", "channel": "web"}
    if not config.DLP_TAP_REDIS_STREAM:
        raise HTTPException(status_code=503, detail="DLP tap Redis stream disabled")

    try:
        data = await request.json()
        tap = DlpTapChunkRequest(**data)
    except (pydantic.ValidationError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid tap payload")

    tenant_id = (identity.tenant_id or "global").strip() or "global"
    if not tap.chunk_b64.strip():
        return {"verdict": "allow", "reason": "empty_chunk", "channel": "web", "queued": False}

    from .dlp.mime_honesty import should_skip_body_scan

    clen = getattr(tap, "content_length", None)
    try:
        clen_i = int(clen) if clen is not None and str(clen).strip() != "" else None
    except (TypeError, ValueError):
        clen_i = None
    skip, disposition, reason = should_skip_body_scan(
        tap.content_type or None,
        content_length=clen_i,
    )
    if skip:
        return {
            "verdict": "allow",
            "queued": False,
            "skipped": True,
            "skip_reason": reason,
            "mime_disposition": disposition,
            "channel": "web",
            "scan_path": "tap_stream",
        }

    msg_id = await enqueue_tap_chunk(
        tenant_id=tenant_id,
        user_id=identity.user_id or "envoy-wasm",
        url=tap.url,
        method=tap.method,
        chunk_b64=tap.chunk_b64,
        offset=tap.offset,
        eof=tap.eof,
    )
    return {
        "verdict": "allow",
        "queued": True,
        "msg_id": msg_id,
        "channel": "web",
        "scan_path": "tap_stream",
        "mime_disposition": disposition,
    }


@router.post("/dlp/tap/chunk")
async def dlp_tap_chunk(
    request: Request,
    identity: Identity = Depends(require_envoy_wasm_identity),
) -> Any:
    """Scan one upload body chunk from Wasm (pattern-only, inline hot path)."""
    await enforce_appliance_configured()

    try:
        data = await request.json()
        tap = DlpTapChunkRequest(**data)
    except (pydantic.ValidationError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid tap payload")

    tenant_id = (identity.tenant_id or "global").strip() or "global"
    result = await scan_tap_chunk(
        tenant_id=tenant_id,
        identity=identity,
        url=tap.url,
        method=tap.method,
        chunk_b64=tap.chunk_b64,
        offset=tap.offset,
        request=request,
    )
    if isinstance(result, JSONResponse):
        return result
    return result
