"""Endpoint activity switches: superadmin routes (W7 AS-1; design §4.1, §4.6).

Superadmin in an interactive console session only (an API token is refused). Each change writes one
signed admin-trail row before it is saved; with the trail down an on (or a notice change) is not made
(503). Turning on needs the install flag, the licence feature and directory sync; turning off always
works.

W7 AS-2 (CTO ruling §9 (b)): an off is never blocked by the trail. It applies at once; with the trail
down its row is kept on the box and written when the trail returns (``trail``), and the GET says
"change recorded late" until then. The rows an off asks to delete (``delete_requested_at``) are deleted
right after the save (``off_paths``), each deletion with its own trail row.
"""

from __future__ import annotations

import logging
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Request, status
from pydantic import BaseModel, Field, StrictBool

from .. import endpoint_switches
from ..api_tokens import require_interactive_session
from ..auth import Identity, require_role
from ..util.timezone import utc_now
from . import off_paths, policy, trail

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin/endpoint-activity", tags=["endpoint-activity"])

CONFIRMATION_REQUIRED = (
    "Confirm that the people in this group have been told, and that any staff representatives were "
    "consulted where the law requires it."
)
_GROUP_KEY = r"^[A-Za-z0-9-]{3,200}$"


class BoxBody(BaseModel, extra="forbid"):
    """Box switch. Off asks "Delete all collected activity now?", ticked by default."""

    on: StrictBool
    delete_collected: StrictBool = True
    reason: str | None = Field(None, max_length=500)


class GroupBody(BaseModel, extra="forbid"):
    """Group switch. On needs ``people_told: true``. Off asks the delete question, unticked by default."""

    on: StrictBool
    people_told: StrictBool = False
    delete_collected: StrictBool = False
    reason: str | None = Field(None, max_length=500)


class NoticeBody(BaseModel, extra="forbid"):
    """Employee notice: who to ask, and the notice language. The version moves on every save."""

    contact: str = Field(..., min_length=1, max_length=200)
    lang: Literal["en", "fr", "ar"]


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


def _refuse(code: int, err: str, message: str) -> HTTPException:
    return HTTPException(status_code=code, detail={"code": err, "message": message})


def _now() -> str:
    """UTC with milliseconds, the contract's ``changed_at`` form (``2027-01-12T08:00:00.000Z``)."""
    now = utc_now()
    return f"{now:%Y-%m-%dT%H:%M:%S}.{now.microsecond // 1000:03d}Z"


def _reason(text: str | None) -> str | None:
    return (text or "").strip() or None


async def _require_can_turn_on(tenant: str) -> None:
    if not policy.install_allowed():
        raise _refuse(status.HTTP_409_CONFLICT, "INSTALL_FLAG_OFF", policy.INSTALL_FLAG_OFF)
    if not await policy.licensed_now():
        raise _refuse(status.HTTP_409_CONFLICT, "NOT_LICENSED", policy.NOT_LICENSED)
    if not await policy.directory_ready(tenant):
        raise _refuse(status.HTTP_409_CONFLICT, "NEEDS_DIRECTORY_SYNC", policy.NEEDS_DIRECTORY_SYNC)


async def _change(
    request: Request,
    principal: Identity,
    tenant: str,
    action: str,
    details: dict[str, Any],
    paths: dict[str, Any],
    *,
    off: bool = False,
) -> dict[str, Any]:
    """One trail row, then the save. No row: no change, except that an off is never blocked by the
    trail: its row is then kept on the box and written late (``trail.record``)."""
    user = str(principal.user_id or "unknown")
    try:
        late_id = await trail.record(request, user_id=user, tenant_id=tenant, action=action, details=details, off=off)
    except trail.TrailUnavailable as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The admin trail is unavailable; this change was not made.",
        ) from exc
    try:
        await endpoint_switches.set_key_paths(tenant, policy.KEY, paths)
    except endpoint_switches.SwitchStoreError as exc:
        if late_id:
            await trail.cancel(late_id)
        logger.error("%s written to the trail but not saved: %s", action, type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The switch store is unavailable; this change was not saved.",
        ) from exc
    if off:
        await off_paths.after_off(tenant, request=request, actor=user)
    return await _state(tenant)


async def _state(tenant: str) -> dict[str, Any]:
    settings = await policy.load_settings(tenant)
    raw = settings.raw
    box = raw.get("box") if isinstance(raw.get("box"), dict) else {}
    stored = raw.get("groups") if isinstance(raw.get("groups"), dict) else {}
    from ..directory_sync import store as dstore

    groups: list[dict[str, Any]] = []
    seen: set[str] = set()
    for group in await dstore.list_groups(tenant, members=False, limit=2000):  # rows: cn, sam, member_count
        key = policy.group_key(group)
        if not key:
            continue
        seen.add(key.lower())
        row = stored.get(key) if isinstance(stored.get(key), dict) else {}
        groups.append(
            {
                "key": key,
                "name": group.cn or group.samaccountname,
                "member_count": int(group.member_count),
                "on": row.get("on") is True,
                "in_directory": True,
            }
        )
    for key, row in stored.items():
        if str(key).lower() in seen or not isinstance(row, dict):
            continue
        groups.append(
            {"key": str(key), "name": str(row.get("name") or ""), "member_count": 0, "on": row.get("on") is True,
             "in_directory": False}
        )
    try:
        retention_days: int | None = await policy.retention_days_now()
    except Exception as exc:  # noqa: BLE001 - shown as unknown, never a guess
        logger.warning("endpoint activity retention unreadable: %s", type(exc).__name__)
        retention_days = None
    install = policy.install_allowed()
    licensed = await policy.licensed_now()
    ready = await policy.directory_ready(tenant)
    reasons = [
        msg
        for ok, msg in (
            (install, policy.INSTALL_FLAG_OFF),
            (licensed, policy.NOT_LICENSED),
            (ready, policy.NEEDS_DIRECTORY_SYNC),
        )
        if not ok
    ]
    return {
        "install_allowed": install,
        "licensed": licensed,
        "directory_ready": ready,
        "can_turn_on": not reasons,
        "reasons": reasons,
        "box": {
            "on": settings.box_on,
            "changed_at": box.get("changed_at"),
            "delete_requested_at": box.get("delete_requested_at"),
        },
        "groups": groups,
        "notice": dict(settings.notice),
        "retention_days": retention_days,
        "changed_at": settings.changed_at or None,
        # W7 AS-2: an off applied while the trail was down ("change recorded late" until written).
        "trail": trail.status(),
    }


@router.get("")
async def get_endpoint_activity(principal: Identity = Depends(require_role("superadmin"))) -> dict[str, Any]:
    """The switches as the box reads them, and why the sensor cannot be turned on (if it cannot)."""
    require_interactive_session(principal)  # an API token is refused
    return await _state(_tenant(principal))


@router.put("/box")
async def put_box_switch(
    body: BoxBody, request: Request, principal: Identity = Depends(require_role("superadmin"))
) -> dict[str, Any]:
    require_interactive_session(principal)  # an API token is refused
    tenant = _tenant(principal)
    if body.on:
        await _require_can_turn_on(tenant)
    now = _now()
    details: dict[str, Any] = {"on": body.on, "reason": _reason(body.reason)}
    paths: dict[str, Any] = {
        "box.on": body.on,
        "box.changed_at": now,
        "box.changed_by": str(principal.user_id or "unknown"),
        "changed_at": now,
    }
    if not body.on:
        details["delete_collected"] = body.delete_collected
        paths["box.delete_collected"] = body.delete_collected
        if body.delete_collected:
            # Cleared by AS-2 once the rows are gone; an unticked later off never cancels it.
            paths["box.delete_requested_at"] = now
    return await _change(request, principal, tenant, "endpoint_activity.box_switch", details, paths, off=not body.on)


@router.put("/groups/{group_key}")
async def put_group_switch(
    body: GroupBody,
    request: Request,
    group_key: str = Path(..., pattern=_GROUP_KEY),
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    require_interactive_session(principal)  # an API token is refused
    tenant = _tenant(principal)
    if body.on and body.people_told is not True:
        raise _refuse(422, "CONFIRMATION_REQUIRED", CONFIRMATION_REQUIRED)
    if body.on:
        await _require_can_turn_on(tenant)
    group = await policy.find_group(tenant, group_key)
    if body.on and group is None:
        raise _refuse(status.HTTP_404_NOT_FOUND, "GROUP_NOT_FOUND", "No directory group with this key.")
    key = policy.group_key(group) if group is not None else group_key
    name = (group.cn or group.samaccountname) if group is not None else ""
    now = _now()
    details: dict[str, Any] = {
        "group": key,
        "group_name": name,
        "on": body.on,
        "member_count": int(group.member_count) if group is not None else 0,
        "reason": _reason(body.reason),
    }
    paths: dict[str, Any] = {
        f"groups.{key}.on": body.on,
        f"groups.{key}.changed_at": now,
        f"groups.{key}.changed_by": str(principal.user_id or "unknown"),
        "changed_at": now,
    }
    if name:
        paths[f"groups.{key}.name"] = name
    if body.on:
        details["people_told"] = True
        paths[f"groups.{key}.people_told"] = True
    else:
        details["delete_collected"] = body.delete_collected
        paths[f"groups.{key}.delete_collected"] = body.delete_collected
        if body.delete_collected:
            paths[f"groups.{key}.delete_requested_at"] = now
    return await _change(request, principal, tenant, "endpoint_activity.group_switch", details, paths, off=not body.on)


@router.put("/notice")
async def put_notice(
    body: NoticeBody, request: Request, principal: Identity = Depends(require_role("superadmin"))
) -> dict[str, Any]:
    require_interactive_session(principal)  # an API token is refused
    tenant = _tenant(principal)
    settings = await policy.load_settings(tenant)
    stored = settings.raw.get("notice") if isinstance(settings.raw.get("notice"), dict) else {}
    prev = stored.get("version")
    version = (prev if isinstance(prev, int) and not isinstance(prev, bool) and prev > 0 else 0) + 1
    contact = body.contact.strip()
    if not contact:
        raise _refuse(422, "CONTACT_REQUIRED", "Say who people can ask.")
    now = _now()
    details = {"version": version, "contact": contact, "lang": body.lang}
    paths = {
        "notice.version": version,
        "notice.contact": contact,
        "notice.lang": body.lang,
        "notice.changed_at": now,
        "notice.changed_by": str(principal.user_id or "unknown"),
        "changed_at": now,
    }
    return await _change(request, principal, tenant, "endpoint_activity.notice", details, paths)
