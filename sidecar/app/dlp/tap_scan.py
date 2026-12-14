"""Shared DLP pattern scan for sync tap and Redis stream worker."""

from __future__ import annotations

import base64
import logging
import time
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette import status

from .. import config
from ..auth import Identity
from ..licensing.store import get_active_lic_id
from .metrics import observe_scan
from .patterns import scan_text
from .scanner import _is_blocking_hit, _select_blocking_hit
from .custom_rules import compile_tenant_custom_rules
from .verdict import masked_samples_from_match, settle_dlp_event

logger = logging.getLogger(__name__)

_TAP_MAX_BYTES = 4096


async def scan_tap_chunk(
    *,
    tenant_id: str,
    identity: Identity,
    url: str,
    method: str,
    chunk_b64: str,
    offset: int,
    request: Request | None = None,
    correlation_id: str | None = None,
    scan_path: str = "tap",
) -> dict[str, Any] | JSONResponse:
    """Pattern-scan one upload chunk; returns JSON body or block JSONResponse.

    ``scan_path="tap_stream"`` is A-002 detect-and-alert (ledger risk_action=alert).
    Inline ``tap`` may still record risk_action=block for the hot-path response.
    """
    path = (scan_path or "tap").strip() or "tap"
    if not config.DLP_ENABLED:
        return {"verdict": "allow", "reason": "dlp_disabled", "channel": "web", "scan_path": path}

    raw = chunk_b64.strip()
    if not raw:
        return {"verdict": "allow", "reason": "empty_chunk", "channel": "web"}

    try:
        chunk = base64.b64decode(raw, validate=True)
    except Exception:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": "Invalid chunk_b64"},
        )

    if len(chunk) > _TAP_MAX_BYTES:
        return JSONResponse(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            content={"detail": f"Chunk exceeds tap limit of {_TAP_MAX_BYTES} bytes"},
        )

    t0 = time.perf_counter()
    from .extract import extract_text_from_bytes

    # Prefer decoded UTF-8 for small text chunks; fall back to PDF/Office extract.
    text = chunk.decode("utf-8", errors="ignore")
    if len(text.strip()) < 8 or chunk[:5].startswith(b"%PDF") or chunk[:2] == b"PK":
        extracted = extract_text_from_bytes(chunk)
        if extracted:
            text = extracted
    custom_patterns = await compile_tenant_custom_rules(tenant_id)
    hits = scan_text(text, tenant_id=tenant_id, custom_patterns=custom_patterns, max_matches=5)
    from .exceptions import is_excepted

    filtered: list = []
    for hit in hits:
        if await is_excepted(
            tenant_id=tenant_id,
            rule_id=hit.signature_id,
            matched_text=hit.matched_text,
        ):
            continue
        filtered.append(hit)
    hits = filtered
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
        import uuid

        from ..policy.source_identity import attach_source_fields

        corr = (correlation_id or "").strip() or f"tap-{uuid.uuid4()}"
        client_ip = request.client.host if request and request.client else None
        from .policy import get_policy
        from .sensitivity import classify_sensitivity

        pol = await get_policy(tenant_id)
        sens = classify_sensitivity(
            text=text,
            markers=list(pol.get("company_markers") or []),
            signature_ids=[h.signature_id for h in hits],
        )
        # Stream path is detect-and-alert only; inline tap may still say block.
        risk = "alert" if path == "tap_stream" else "block"
        src = await attach_source_fields(
            tenant_id=tenant_id,
            jwt_sub=getattr(identity, "user_id", None),
            client_ip=client_ip,
        )
        dlp_user = src.get("user_id") or client_ip or "unknown"
        try:
            await settle_dlp_event(
                correlation_id=corr,
                tenant_id=tenant_id,
                lic_id=lic_id,
                user_id=str(dlp_user),
                channel="web",
                verdict="BLOCK",
                triggered_rule=signature_id,
                risk_action=risk,
                filename_meta=None,
                dest_host=url.split("/")[2] if "://" in url else None,
                content_length=len(chunk),
                match_count=1,
                masked_samples=masked_samples_from_match(blocking.matched_text),
                scan_duration_ms=scan_ms,
                scan_path=path,
                client_ip=client_ip,
                device_id=src.get("device_id"),
                sensitivity_class=sens.sensitivity_class,
                sensitivity_signals=sens.signals,
                severity="critical" if sens.sensitivity_class == "Restricted" else "high",
                event_id=str(uuid.uuid4()),
            )
        except Exception:
            # Detect-and-alert: never fail the inline tap (user upload path). The stream
            # worker (scan_path=tap_stream) re-raises so its bounded retry / DLQ apply.
            # ``settle_dlp_event`` already increments ``swg_dlp_events_lost_total``.
            if path == "tap_stream":
                raise
            logger.error(
                "DLP tap settle failed on inline path; continuing with detect answer url=%s tenant=%s",
                url,
                tenant_id,
                exc_info=True,
            )
        logger.info(
            "DLP tap BLOCK url=%s sig=%s offset=%s tenant=%s path=%s risk=%s",
            url,
            signature_id,
            offset,
            tenant_id,
            path,
            risk,
        )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "verdict": "block",
                "signature_id": signature_id,
                "scan_path": path,
                "risk_action": risk,
                "scan_duration_ms": scan_ms,
                "channel": "web",
            },
            headers={"X-Policy-Hit-Type": "dlp_tap_block"},
        )

    return {
        "verdict": "allow",
        "scan_path": path,
        "scan_duration_ms": scan_ms,
        "bytes_scanned": len(chunk),
        "channel": "web",
    }
