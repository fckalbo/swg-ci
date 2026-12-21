"""Admin notification APIs: read view, routing policy, and the acknowledge-able inbox (P6b).

W8 bell: ``/inbox`` and ``/inbox/summary`` are open to every console role and scoped on the server
(``scope.categories_for``); read / snooze are personal; acknowledge / close stay global, admin-only, audited.
"""

from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Query

from ..auth import Identity
from ..rbac import require_role
from .policy import load_routing_policy
from . import bell, inbox, personal, preferences
from .scope import categories_for, mongo_filter
from .query import _alertmanager_url, collect_notifications  # noqa: F401 (older tests patch _alertmanager_url here)
from .service import get_notification_service

router = APIRouter(prefix="/admin/notifications", tags=["notifications"])


@router.get("")
async def list_notifications(principal: Identity = Depends(require_role("auditor"))):
    """Firing AM alerts + cert days + Health banner. Read-only."""
    _ = principal
    policy = get_notification_service().policy
    return await collect_notifications(policy)


@router.get("/policy")
async def notification_policy(principal: Identity = Depends(require_role("auditor"))):
    """Sidecar-side channel routing (not a second AM rule syntax)."""
    _ = principal
    return load_routing_policy().as_dict()


@router.get("/inbox/summary")
async def notification_inbox_summary(principal: Identity = Depends(require_role("console"))):
    """The badge, the bell panel and the dashboard "Alerts open" (one source, W8 R4). Read-only, cached 10 s."""
    return await bell.summary(categories=categories_for(principal), user_id=_user_id(principal))


@router.get("/inbox")
async def notification_inbox(
    state: str = Query("open,acknowledged", description="comma list: open, acknowledged, resolved"),
    include_snoozed: bool = Query(False, description="also list the rows I snoozed (with snoozed_until)"),
    principal: Identity = Depends(require_role("console")),
):
    """Problems the admin can act on: open / acknowledged / resolved, with what to do.

    Read-only (the background loop runs the checks) and scoped to this person's role (W8 §5.3).
    LABA-04: answers in seconds; when the database does not answer, this person's last good list,
    marked ``stale_since`` (``stale_read.read_inbox``).
    """
    from ..stale_read import read_inbox

    states = [s for s in (x.strip() for x in state.split(",")) if s in (inbox.OPEN, inbox.ACKED, inbox.RESOLVED)]
    return await read_inbox(
        states or [inbox.OPEN, inbox.ACKED],
        principal,
        categories=categories_for(principal),
        user_id=_user_id(principal),
        include_snoozed=include_snoozed,
    )


def _person(principal: Identity) -> str:
    uid = _user_id(principal)
    if not uid:
        raise HTTPException(status_code=403, detail="no user id on this session")
    return uid


async def _item_in_scope(item_id: str, principal: Identity) -> dict:
    coll = inbox._coll()
    if coll is None:
        raise HTTPException(status_code=503, detail="alerts are read-only for now (database not available)")
    row = await coll.find_one({"_id": item_id, **mongo_filter(categories_for(principal))})
    if row is None:
        raise HTTPException(status_code=404, detail="no notification with this id")
    return row


@router.post("/inbox/read-all")
async def read_all_notifications(principal: Identity = Depends(require_role("console"))):
    """Mark every open or acknowledged row in my scope as read (for me only)."""
    uid = _person(principal)
    coll = inbox._coll()
    if coll is None:
        raise HTTPException(status_code=503, detail="alerts are read-only for now (database not available)")
    flt = {"state": {"$in": [inbox.OPEN, inbox.ACKED]}, **mongo_filter(categories_for(principal))}
    rows = await coll.find(flt).to_list(length=2000)
    n = await personal.mark_read(uid, rows)
    bell.clear_cache()
    return {"read": n}


@router.post("/inbox/{item_id}/read")
async def read_notification(item_id: str, principal: Identity = Depends(require_role("console"))):
    """Read, for me only. The row is unread again if the problem reopens."""
    uid = _person(principal)
    row = await _item_in_scope(item_id, principal)
    await personal.mark_read(uid, [row])
    bell.clear_cache()
    return {"id": item_id, "read": True}


@router.post("/inbox/{item_id}/unread")
async def unread_notification(item_id: str, principal: Identity = Depends(require_role("console"))):
    uid = _person(principal)
    await _item_in_scope(item_id, principal)
    await personal.mark_unread(uid, item_id)
    bell.clear_cache()
    return {"id": item_id, "read": False}


@router.post("/inbox/{item_id}/snooze")
async def snooze_notification(
    item_id: str, body: dict = Body(...), principal: Identity = Depends(require_role("console"))
):
    """Hide a row from my bell for 1 hour or 1 day. Refused for System and appliance-settings alerts."""
    uid = _person(principal)
    row = await _item_in_scope(item_id, principal)
    duration = str((body or {}).get("for") or "")
    if duration not in personal.SNOOZE_FOR:
        raise HTTPException(status_code=422, detail="snooze for 1h or 1d")
    why = personal.snooze_refusal(row)
    if why:
        raise HTTPException(status_code=400, detail=why)
    until = await personal.snooze(uid, item_id, duration)
    bell.clear_cache()
    return {"id": item_id, "snoozed_until": until.isoformat()}


@router.delete("/inbox/{item_id}/snooze")
async def unsnooze_notification(item_id: str, principal: Identity = Depends(require_role("console"))):
    uid = _person(principal)
    await _item_in_scope(item_id, principal)
    await personal.unsnooze(uid, item_id)
    bell.clear_cache()
    return {"id": item_id, "snoozed_until": None}


@router.post("/inbox/{item_id}/ack")
async def acknowledge_notification(item_id: str, principal: Identity = Depends(require_role("admin"))):
    """Acknowledge an open item (recorded in the admin audit chain). It stays listed until closed (P-l)."""
    user = str(getattr(principal, "user_id", "") or "admin")
    if not await inbox.acknowledge(item_id, user_id=user):
        raise HTTPException(status_code=404, detail="no open notification with this id")
    try:
        from .. import database
        from ..admin_audit_chain import append_admin_audit_entry

        if database.admin_audit_collection is not None and database.admin_audit_meta_collection is not None:
            await append_admin_audit_entry(
                database.admin_audit_collection, meta_coll=database.admin_audit_meta_collection,
                user_id=user, tenant_id="global", action="notification.acknowledged", details={"id": item_id},
            )
    except Exception:
        pass
    bell.clear_cache()
    return {"id": item_id, "state": inbox.ACKED}


@router.post("/inbox/{item_id}/close")
async def close_notification(
    item_id: str,
    body: dict = Body(...),
    principal: Identity = Depends(require_role("admin")),
):
    """Close an open or acknowledged item with a required reason (P-l). Acknowledge stays unchanged."""
    user = str(getattr(principal, "user_id", "") or "admin")
    reason = str((body or {}).get("reason") or "")
    try:
        ok = await inbox.close(item_id, user_id=user, reason=reason)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not ok:
        raise HTTPException(status_code=404, detail="no open or acknowledged notification with this id")
    await _audit(user, "notification.closed", {"id": item_id, "reason": reason.strip()})
    bell.clear_cache()
    return {"id": item_id, "state": inbox.RESOLVED, "close_reason": reason.strip()}


def _user_id(principal: Identity) -> str:
    uid = str(getattr(principal, "user_id", "") or "")
    # "anonymous" would make every session without a subject share one preferences row.
    return "" if uid in ("", "anonymous") else uid


def _email_of(principal: Identity) -> str:
    claims = getattr(principal, "claims", None) or {}
    v = str(claims.get("email") or claims.get("preferred_username") or "")
    return v if "@" in v else ""


@router.get("/preferences")
async def get_notification_preferences(principal: Identity = Depends(require_role("auditor"))):
    """This admin's own notification preferences. System is always immediate (locked)."""
    uid = _user_id(principal)
    if not uid:
        raise HTTPException(status_code=403, detail="no user id on this session")
    prefs_ = await preferences.get_prefs(uid, email_fallback=_email_of(principal))
    return {
        **prefs_,
        "frequencies": list(preferences.FREQUENCIES),
        "category_order": list(preferences.CATEGORIES),
    }


@router.put("/preferences")
async def put_notification_preferences(
    body: dict = Body(...), principal: Identity = Depends(require_role("auditor"))
):
    """Save this admin's preferences. The server re-applies the System lock whatever is sent.

    P-g: an auditor may only keep their own email address (admins may set any).
    """
    uid = _user_id(principal)
    if not uid:
        raise HTTPException(status_code=403, detail="no user id on this session")
    payload = dict(body or {})
    own = _email_of(principal).strip().lower()
    roles = {str(r).strip() for r in (getattr(principal, "roles", None) or []) if str(r).strip()}
    is_elevated = bool(roles & {"admin", "superadmin"})
    if not is_elevated:
        # Auditor / policy_editor: coerce or refuse a foreign address.
        wanted = str(payload.get("email") or "").strip()
        if wanted and own and wanted.lower() != own:
            raise HTTPException(
                status_code=422,
                detail="auditors may only use their own email address for alert mail",
            )
        if own:
            payload["email"] = own
        elif wanted:
            # No usable claim: refuse any client-supplied email (never store an unowned address).
            raise HTTPException(
                status_code=422,
                detail="no email claim on this session; cannot set alert mail address",
            )
    try:
        saved = await preferences.save_prefs(
            uid,
            payload,
            email_fallback=_email_of(principal),
            lock_email_to_fallback=bool(own) and not is_elevated,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return saved


@router.get("/shared")
async def list_shared_recipients(principal: Identity = Depends(require_role("admin"))):
    """Team mailboxes that receive notifications (e.g. it-alerts@customer.com)."""
    _ = principal
    return {"items": await preferences.list_shared()}


@router.put("/shared")
async def put_shared_recipient(body: dict = Body(...), principal: Identity = Depends(require_role("superadmin"))):
    """Add or update a shared recipient. System stays immediate (same lock as personal preferences)."""
    user = _user_id(principal) or "superadmin"
    try:
        saved = await preferences.save_shared(body, actor=user)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    await _audit(user, "notification.shared_recipient_saved", {"email": saved["email"]})
    return saved


@router.delete("/shared/{doc_id:path}")
async def delete_shared_recipient(doc_id: str, principal: Identity = Depends(require_role("superadmin"))):
    user = _user_id(principal) or "superadmin"
    if not await preferences.delete_shared(doc_id):
        raise HTTPException(status_code=404, detail="no such shared recipient")
    await _audit(user, "notification.shared_recipient_removed", {"id": doc_id})
    return {"deleted": doc_id}


async def _audit(user: str, action: str, details: dict) -> None:
    try:
        from .. import database
        from ..admin_audit_chain import append_admin_audit_entry

        if database.admin_audit_collection is not None and database.admin_audit_meta_collection is not None:
            await append_admin_audit_entry(
                database.admin_audit_collection, meta_coll=database.admin_audit_meta_collection,
                user_id=user, tenant_id="global", action=action, details=details,
            )
    except Exception:
        pass


# W8 console switch: the single-alert read exists only for /alerts?item= (W8 bell page mode). Imported
# here, not at the top, so the lines the console cites above (routes.py:43 …) do not move.
from ..console_switch import require_console_w8  # noqa: E402


@router.get("/inbox/{item_id}", dependencies=[Depends(require_console_w8)])
async def notification_inbox_item(item_id: str, principal: Identity = Depends(require_role("console"))):
    """One alert by id, for ``/alerts?item=`` (W8C-4 round 4): the list is capped at 200 rows.

    Scoped by ``_item_in_scope`` like the personal actions: an id outside this person's areas gets the
    same 404 as an id that does not exist (no oracle). A store that is not there or does not answer in
    ``INBOX_READ_SECONDS`` is 503 ``available: false``, never 404. Read-only: no sync on this GET.
    """
    import asyncio

    from ..stale_read import INBOX_READ_SECONDS, _mark_read_only

    try:
        row = await asyncio.wait_for(_item_in_scope(item_id, principal), INBOX_READ_SECONDS)
        item = await asyncio.wait_for(inbox.render_one(row, user_id=_user_id(principal)), INBOX_READ_SECONDS)
    except HTTPException as exc:
        if exc.status_code != 503:
            raise
        return _unavailable(str(exc.detail))
    except Exception:  # noqa: BLE001 — database down or slow
        return _unavailable("The alert cannot be read right now: the appliance database is not answering. Try again in a minute.")
    return _mark_read_only({"available": True, "item": item}, principal)


def _unavailable(detail: str):
    from fastapi.responses import JSONResponse

    return JSONResponse(status_code=503, content={"available": False, "detail": detail})
