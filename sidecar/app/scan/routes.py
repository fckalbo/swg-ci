"""POST /scan/file — ClamAV file scan (raw application/octet-stream).

PR15: Envoy response interceptor calls this after MIME allow gate.
Upload/request-body scanning remains HOLD.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import JSONResponse

from .. import config
from ..auth import Identity
from .auth import require_scan_bearer_identity
from . import mime_gate, runtime, service
from .metrics import bump_ext_proc_scan, bump_ext_proc_skip, bump_ext_proc_upload_hold, bump_fail_open, record_scan

logger = logging.getLogger(__name__)

router = APIRouter(tags=["scan"])


@router.post("/scan/file")
async def scan_file(
    request: Request,
    identity: Identity = Depends(require_scan_bearer_identity),
    x_amastan_filename: str | None = Header(default=None, alias="X-Amastan-Filename"),
    x_amastan_trace_id: str | None = Header(default=None, alias="X-Amastan-Trace-Id"),
    x_amastan_content_type: str | None = Header(default=None, alias="X-Amastan-Content-Type"),
    x_amastan_content_disposition: str | None = Header(
        default=None, alias="X-Amastan-Content-Disposition"
    ),
    x_amastan_scan_source: str | None = Header(default=None, alias="X-Amastan-Scan-Source"),
    x_amastan_scan_direction: str | None = Header(default=None, alias="X-Amastan-Scan-Direction"),
):
    """Scan raw body bytes. Auth required. Never claim clean when unscanned."""
    _ = identity
    filename = (x_amastan_filename or "").strip() or None
    trace_id = (x_amastan_trace_id or "").strip() or None
    source = (x_amastan_scan_source or "").strip().lower() or "direct"
    direction = (x_amastan_scan_direction or "response").strip().lower()

    # PR15: upload / request-body path is HOLD
    if direction in ("request", "upload", "request_body"):
        bump_ext_proc_upload_hold("upload_path_hold")
        body = service.skipped_body(
            sha256=None,
            reason="upload_path_hold",
            fail_open=True,
            duration_ms=0.0,
            mode=await runtime.mode(),
        )
        body["honesty"] = (
            "PR15 upload/request-body scan is HOLD — response downloads only. "
            "Uploads stay Option-3 DLP tap / A-002."
        )
        return JSONResponse(body, status_code=200)

    # Defense-in-depth MIME gate (Envoy should already skip HTML/JS/CSS)
    ct = x_amastan_content_type or request.headers.get("content-type")
    cd = x_amastan_content_disposition
    decision = mime_gate.should_scan_response(
        content_type=ct,
        content_disposition=cd,
        request_method=request.method,
    )
    # Direct API callers (verify harness) may omit Content-Type — allow scan.
    if source in ("ext_proc", "envoy_lua", "pr15") and not decision.get("scan"):
        reason = str(decision.get("reason") or "mime_skip")
        bump_ext_proc_skip(reason)
        body = service.skipped_body(
            sha256=None,
            reason=reason,
            fail_open=True,
            duration_ms=0.0,
            mode=await runtime.mode(),
        )
        body["mime_gate"] = decision
        return JSONResponse(body)

    max_bytes = int(config.MAX_SCAN_SIZE_MB) * 1024 * 1024
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            body = service.skipped_body(
                sha256=None,
                reason="oversize",
                fail_open=True,
                duration_ms=0.0,
                mode=await runtime.mode(),
            )
            record_scan(verdict="skipped", cached=False, fail_open=True, duration_s=0.0)
            bump_fail_open("oversize")
            if source in ("ext_proc", "envoy_lua", "pr15"):
                bump_ext_proc_skip("oversize")
            return JSONResponse(body)
        chunks.append(chunk)

    payload = b"".join(chunks)
    body = await service.scan_payload(payload, filename=filename, trace_id=trace_id)
    if source in ("ext_proc", "envoy_lua", "pr15"):
        bump_ext_proc_scan(str(body.get("verdict") or "unknown"))
    # The Envoy Lua blocks only on verdict "infected" with mode "block"; clean, infected
    # and cached answers carried no mode, so nothing was ever blocked (rc17). Always
    # state the current runtime mode.
    body = {**body, "mode": await runtime.mode()}
    return JSONResponse(body)


@router.post("/scan/ext_proc/decide")
async def ext_proc_decide(
    request: Request,
    identity: Identity = Depends(require_scan_bearer_identity),
):
    """Header-only decide: scan vs skip (no body). Used by Envoy interceptor."""
    _ = identity
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    direction = str(payload.get("direction") or "response").strip().lower()
    if direction in ("request", "upload", "request_body"):
        bump_ext_proc_upload_hold("upload_path_hold")
        return {
            "scan": False,
            "reason": "upload_path_hold",
            "honesty": "PR15 upload/request-body scan is HOLD.",
        }
    # BE-03 r3: ff_file_scan_enabled means what it means in the admin status: downloads are really
    # checked (the install flag that arms the Envoy Lua AND the admin's runtime switch).
    if not service.install_flag_on():
        bump_ext_proc_skip("install_flag_off")
        return {"scan": False, "reason": "install_flag_off", "ff_file_scan_enabled": False}
    if not await runtime.enabled():
        bump_ext_proc_skip("file_scan_disabled")
        return {"scan": False, "reason": "file_scan_disabled", "ff_file_scan_enabled": False}

    decision = mime_gate.should_scan_response(
        content_type=payload.get("content_type") or payload.get("content-type"),
        content_disposition=payload.get("content_disposition")
        or payload.get("content-disposition"),
        request_method=payload.get("method"),
    )
    if not decision.get("scan"):
        bump_ext_proc_skip(str(decision.get("reason") or "mime_skip"))
    return {
        **decision,
        "ff_file_scan_enabled": True,
        "max_scan_size_mb": int(config.MAX_SCAN_SIZE_MB),
        "scan_fail_mode": await runtime.mode(),
        "assembly": "v1-pr15",
    }
