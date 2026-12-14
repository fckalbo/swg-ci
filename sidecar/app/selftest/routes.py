"""Admin API: last self-test report (read-only) and on-demand run request (superadmin, audited)."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, status

logger = logging.getLogger(__name__)

from .. import config, database
from ..auth import Identity
from ..async_runtime import run_blocking
from ..admin_rate_limit import with_write_limit
from ..rbac import require_role
from .store import classify_last_report, write_run_request

router = APIRouter(prefix="/admin/selftest", tags=["selftest"])


@router.get("/last")
async def get_selftest_last(principal: Identity = Depends(require_role("auditor"))) -> dict:
    """Return the mounted ``last.json`` from ``amastan selftest`` (read-only)."""
    _ = principal
    report, reason = await run_blocking(classify_last_report, config.SELFTEST_LAST_JSON)
    if report is None:
        return {
            "available": False,
            "report": None,
            "reason": reason or "no_report",
        }
    return {"available": True, "report": report}


@router.post("/run")
async def post_selftest_run(principal: Identity = Depends(with_write_limit("superadmin"))) -> dict:
    """Write ``/run/ai-swg/selftest.request`` to trigger a host self-test (audited before write)."""
    from ..admin_audit_chain import append_admin_audit_entry

    coll = getattr(database, "admin_audit_collection", None)
    meta = getattr(database, "admin_audit_meta_collection", None)
    if coll is None or meta is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "AUDIT_UNAVAILABLE", "message": "audit store unavailable"},
        )
    user_id = str(getattr(principal, "user_id", "") or "superadmin")
    try:
        await append_admin_audit_entry(
            coll,
            meta_coll=meta,
            user_id=user_id,
            tenant_id="global",
            action="selftest.run_request",
            details={"request_path": config.SELFTEST_REQUEST_PATH},
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "AUDIT_WRITE_FAILED", "message": "not requested: audit write failed"},
        ) from exc
    try:
        await run_blocking(write_run_request, config.SELFTEST_REQUEST_PATH)
    except OSError as exc:
        err_msg = str(exc)[:200]
        try:
            await append_admin_audit_entry(
                coll,
                meta_coll=meta,
                user_id=user_id,
                tenant_id="global",
                action="selftest.run_request_outcome",
                details={
                    "outcome": "request_write_failed",
                    "request_path": config.SELFTEST_REQUEST_PATH,
                    "error": err_msg,
                },
            )
        except Exception:
            logger.warning("selftest run: request write failed; outcome audit also failed", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "REQUEST_WRITE_FAILED", "message": err_msg},
        ) from exc
    return {"status": "requested", "path": config.SELFTEST_REQUEST_PATH}
