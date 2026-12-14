"""Edge DLP body tap for Envoy Wasm upload fast path (async chunk scan)."""

from __future__ import annotations

import base64
import logging
import time
from typing import Any

import pydantic
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse

from .appliance_setup import enforce_appliance_configured
from .auth import Identity, get_current_identity
from . import config
from .dlp.metrics import observe_scan
from .dlp.patterns import scan_text
from .dlp.scanner import _is_blocking_hit, _select_blocking_hit
from .dlp.custom_rules import compile_tenant_custom_rules
from .dlp.verdict import masked_samples_from_match, settle_dlp_event
from .licensing.store import get_active_lic_id

logger = logging.getLogger(__name__)

router = APIRouter()

_TAP_MAX_BYTES = 4096


class DlpTapChunkRequest(pydantic.BaseModel):
    url: str
    method: str = "POST"
    chunk_b64: str = ""
    offset: int = 0
    eof: bool = False
    jwt_token: str = ""


@router.post("/dlp/tap/chunk")
async def dlp_tap_chunk(
    request: Request,
    identity: Identity = Depends(get_current_identity),
) -> Any:
    """Scan one upload body chunk from Wasm (pattern-only, non-blocking hot path)."""
    await enforce_appliance_configured()
    if not config.DLP_ENABLED:
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"verdict": "allow", "reason": "dlp_disabled"},
        )

    try:
        data = await request.json()
        tap = DlpTapChunkRequest(**data)
    except (pydantic.ValidationError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid tap payload")

    tenant_id = (identity.tenant_id or "global").strip() or "global"
    raw = tap.chunk_b64.strip()
    if not raw:
        return {"verdict": "allow", "reason": "empty_chunk", "channel": "web"}

    try:
        chunk = base64.b64decode(raw, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid chunk_b64")

    if len(chunk) > _TAP_MAX_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Chunk exceeds tap limit of {_TAP_MAX_BYTES} bytes",
        )

    t0 = time.perf_counter()
    text = chunk.decode("utf-8", errors="ignore")
    custom_patterns = await compile_tenant_custom_rules(tenant_id)
    hits = scan_text(text, tenant_id=tenant_id, custom_patterns=custom_patterns, max_matches=5)
    blocking = _select_blocking_hit(hits)
    elapsed = time.perf_counter() - t0
    scan_ms = int(elapsed * 1000)
    observe_scan(
        tenant_id=tenant_id,
        channel="web",
        duration_seconds=elapsed,
        bytes_processed=len(chunk),
        verdict="BLOCK" if blocking else "ALLOW",
        signature_id=blocking.signature_id if blocking else None,
    )

    if blocking is not None and _is_blocking_hit(blocking):
        signature_id = blocking.signature_id
        lic_id = await get_active_lic_id() or "open-core"
        correlation_id = f"tap-{int(time.time() * 1000)}"
        await settle_dlp_event(
            correlation_id=correlation_id,
            tenant_id=tenant_id,
            lic_id=lic_id,
            user_id=identity.user_id,
            channel="web",
            verdict="BLOCK",
            triggered_rule=signature_id,
            risk_action="block",
            filename_meta=None,
            dest_host=tap.url.split("/")[2] if "://" in tap.url else None,
            content_length=len(chunk),
            match_count=1,
            masked_samples=masked_samples_from_match(blocking.matched_text),
            scan_duration_ms=scan_ms,
            scan_path="tap",
            client_ip=request.client.host if request.client else None,
        )
        logger.info(
            "DLP tap BLOCK url=%s sig=%s offset=%s tenant=%s",
            tap.url,
            signature_id,
            tap.offset,
            tenant_id,
        )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "verdict": "block",
                "signature_id": signature_id,
                "scan_path": "tap",
                "scan_duration_ms": scan_ms,
                "channel": "web",
            },
            headers={"X-Policy-Hit-Type": "dlp_tap_block"},
        )

    return {
        "verdict": "allow",
        "scan_path": "tap",
        "scan_duration_ms": scan_ms,
        "bytes_scanned": len(chunk),
        "channel": "web",
    }
