"""Admin Security → Antivirus APIs under /api/v1/admin/scan (M1 PR4)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import JSONResponse

from .. import config
from ..auth import Identity, require_role
from ..modules import require_module
from . import runtime, service

router = APIRouter(
    prefix="/api/v1/admin/scan",
    tags=["admin-scan"],
    dependencies=[require_module("filescan")],
)


@router.get("/status")
async def admin_scan_status(principal: Identity = Depends(require_role("auditor"))):
    """ClamAV honesty status. Does not affect /ready."""
    _ = principal
    return await service.get_status()


@router.post("/file")
async def admin_scan_file(
    request: Request,
    principal: Identity = Depends(require_role("admin")),
    x_amastan_filename: str | None = Header(default=None, alias="X-Amastan-Filename"),
    x_amastan_trace_id: str | None = Header(default=None, alias="X-Amastan-Trace-Id"),
):
    """Operator test scan — same contract as POST /scan/file (raw octet-stream)."""
    _ = principal
    filename = (x_amastan_filename or "").strip() or None
    trace_id = (x_amastan_trace_id or "").strip() or None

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
            from .metrics import bump_fail_open, record_scan

            record_scan(verdict="skipped", cached=False, fail_open=True, duration_s=0.0)
            bump_fail_open("oversize")
            return JSONResponse(body)
        chunks.append(chunk)

    payload = b"".join(chunks)
    body = await service.scan_payload(payload, filename=filename, trace_id=trace_id)
    return JSONResponse(body)


@router.put("/settings")
async def admin_scan_settings(body: dict, principal: Identity = Depends(require_role("superadmin"))):
    """Switch file scanning on/off and choose what happens when the scanner is down (audited)."""
    from fastapi import HTTPException

    user = str(getattr(principal, "user_id", "") or "superadmin")
    if bool(body.get("enabled")) and not service.install_flag_on():
        # BE-03: the proxy's download check is off at install; switching on here would only
        # make the page claim scanning that never happens.
        raise HTTPException(status_code=409, detail=service.INSTALL_OFF_HINT)
    try:
        out = await runtime.save(enabled=bool(body.get("enabled")), mode=str(body.get("mode") or ""), actor=user)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    try:
        from .. import database
        from ..admin_audit_chain import append_admin_audit_entry

        if database.admin_audit_collection is not None and database.admin_audit_meta_collection is not None:
            await append_admin_audit_entry(
                database.admin_audit_collection, meta_coll=database.admin_audit_meta_collection,
                user_id=user, tenant_id="global", action="scan.settings_updated",
                details={"enabled": out["enabled"], "mode": out["mode"]},
            )
    except Exception:
        pass
    return out
