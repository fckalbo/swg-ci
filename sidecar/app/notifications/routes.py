"""Admin notification APIs: read view, routing policy, and the acknowledge-able inbox (P6b).

W8 bell: ``/inbox`` and ``/inbox/summary`` are open to every console role and scoped on the server
(``scope.categories_for``); read / snooze are personal; acknowledge / close stay global, admin-only, audited.
"""

from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request

from ..auth import Identity
from ..rbac import require_role
from .policy import load_routing_policy
from . import bell, inbox, personal, preferences
from .scope import categories_for, hidden_for, mongo_filter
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
    return await _bell_summary(principal)  # W11 s4: refreshes the roles behind rules mail first (below)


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
    body = await read_inbox(states or [inbox.OPEN, inbox.ACKED], principal, categories=categories_for(principal),
                            hidden=hidden_for(principal), user_id=_user_id(principal), include_snoozed=include_snoozed)
    return _with_made_by_viewer(body, _user_id(principal))  # W11 s4 D1: per request, never stored


def _person(principal: Identity) -> str:
    uid = _user_id(principal)
    if not uid:
        raise HTTPException(status_code=403, detail="no user id on this session")
    return uid


async def _item_in_scope(item_id: str, principal: Identity) -> dict:
    coll = inbox._coll()
    if coll is None:
        raise HTTPException(status_code=503, detail="alerts are read-only for now (database not available)")
    row = await coll.find_one({"_id": item_id, **mongo_filter(categories_for(principal), hidden_for(principal))})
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
    flt = {"state": {"$in": [inbox.OPEN, inbox.ACKED]}, **mongo_filter(categories_for(principal), hidden_for(principal))}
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
async def acknowledge_notification(item_id: str, request: Request, principal: Identity = Depends(require_role("admin"))):
    """Acknowledge an open item (recorded in the admin audit chain). It stays listed until closed (P-l)."""
    if _is_rules_item(item_id):  # W11 s4 D1: the rule acknowledge, one audit row; "rules.more_than_group_x:1" is not
        return await _acknowledge_rules_item(item_id, request, principal)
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
    if _is_rules_item(item_id):  # W11 s4 D1 (shapes §6): a rules item is acknowledged, never resolved
        raise HTTPException(status_code=409, detail={"code": "rules_item_not_closable"})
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
    roles = sorted({str(r).strip() for r in (getattr(principal, "roles", None) or []) if str(r).strip()})
    await _refresh_mail_roles(principal)
    prefs_ = await preferences.get_prefs(uid, email_fallback=_email_of(principal), console_roles=roles)
    return {
        **prefs_,
        "frequencies": list(preferences.FREQUENCIES),
        # W11 s4: a role-only category (rules) is listed only for the roles that have it.
        "category_order": [
            c for c in preferences.CATEGORIES
            if c not in preferences.ROLE_ONLY_CATEGORIES or set(roles) & preferences.ROLE_ONLY_CATEGORIES[c]
        ],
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
            console_roles=None if is_api_token_identity(principal) else sorted(roles),  # W11 s4: never a token's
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
    item = _with_made_by_viewer({"items": [item]}, _user_id(principal))["items"][0]  # W11 s4 D1
    return _mark_read_only({"available": True, "item": item}, principal)


def _unavailable(detail: str):
    from fastapi.responses import JSONResponse

    return JSONResponse(status_code=503, content={"available": False, "detail": detail})


# --- W11 s4 round 2b (D1 "more than their group"). Kept below the cited lines (routes.py:22, :43, :197). ---
import logging  # noqa: E402
from ..api_tokens import is_api_token_identity  # noqa: E402 (PUT /preferences, W11-PREFS-TOKEN-ROLES)

logger = logging.getLogger(__name__)

_RULES_ITEM_NAMES = frozenset({"rules.more_than_group", "rules.more_than_group.import"})


def _is_rules_item(item_id: str) -> bool:
    """The key's name part before ":" is exactly one of the two rules names (not a prefix match)."""
    name, sep, _rest = item_id.partition(":")
    return bool(sep) and name in _RULES_ITEM_NAMES


async def _acknowledge_rules_item(item_id: str, request: Request, principal: Identity) -> dict:
    """The bell's ack on a rules row is the rule acknowledge (``identity/more_than_group.py``): one action and one
    audit row whatever the surface, and no ``notification.acknowledged`` row. Console session only."""
    from ..identity import more_than_group

    return await more_than_group.acknowledge_from_bell(item_id, request=request, principal=principal)


def _with_made_by_viewer(body, uid: str):
    """Shapes §6: on a ``rules`` row, whether the caller made the rule (``labels.given_by``). Computed per request on
    copies of the rows, so neither the inbox nor a kept bell copy ever holds it."""
    if not isinstance(body, dict) or not isinstance(body.get("items"), list):
        return body
    items = []
    for it in body["items"]:
        if isinstance(it, dict) and it.get("category") == "rules":
            it = {**it, "made_by_viewer": bool(uid) and (it.get("labels") or {}).get("given_by") == uid}
        items.append(it)
    return {**body, "items": items}


async def _bell_summary(principal: Identity) -> dict:
    await _refresh_mail_roles(principal)
    return await bell.summary(
        categories=categories_for(principal), hidden=hidden_for(principal), user_id=_user_id(principal)
    )


async def _refresh_mail_roles(principal: Identity) -> None:
    """CTO 2b Q4 (b): keep the roles behind rules e-mail fresh (``preferences.refresh_console_roles``). Best effort
    and bounded there: a missed refresh only lets them age out, which stops rules mail. API tokens never refresh
    them (they are not a person at the console)."""
    from ..api_tokens import is_api_token_identity

    uid = _user_id(principal)
    if not uid or is_api_token_identity(principal):
        return
    roles = [str(r).strip() for r in (getattr(principal, "roles", None) or []) if str(r).strip()]
    try:
        await preferences.refresh_console_roles(uid, roles)
    except Exception:  # noqa: BLE001 - logged; the answer never depends on it
        logger.warning("notification roles not refreshed for this session", exc_info=True)
