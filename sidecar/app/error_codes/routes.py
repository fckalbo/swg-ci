"""Read-only admin API for the AMS error catalog."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from ..auth import Identity
from ..rbac import require_role
from .catalog import ERROR_CATALOG, all_entries, get_code_entry
from .validate import validate_catalog

router = APIRouter(prefix="/admin/error-codes", tags=["error-codes"])


@router.get("")
async def list_error_codes(
    area: str | None = Query(None, max_length=64),
    code: str | None = Query(None, max_length=16),
    notification_event_id: str | None = Query(None, max_length=128),
    selftest_id: str | None = Query(None, max_length=16),
    principal: Identity = Depends(require_role("auditor")),
):
    """Return the operator-facing AMS-xxxx catalog (EN/FR, what to check, support detail)."""
    _ = principal
    problems = validate_catalog()
    if problems:
        raise HTTPException(status_code=500, detail={"catalog_invalid": problems})

    items = all_entries()
    if code:
        try:
            items = [get_code_entry(code)]
        except KeyError:
            raise HTTPException(status_code=404, detail="unknown error code") from None
    if area:
        want = area.strip().lower()
        items = [e for e in items if e.area == want]
    if notification_event_id:
        nid = notification_event_id.strip()
        items = [e for e in items if e.notification_event_id == nid]
    if selftest_id:
        sid = selftest_id.strip().upper()
        items = [e for e in items if (e.selftest_id or "").upper() == sid]

    return {
        "version": 1,
        "count": len(items),
        "items": [e.as_dict() for e in items],
        "areas": sorted({e.area for e in ERROR_CATALOG.values()}),
    }
