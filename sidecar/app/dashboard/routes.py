"""W8 "Your console": per-admin dashboard layout store and catalog (spec §5.2 items 3-4).

- ``GET /api/user/dashboard``: mine > company default for my role > registry role default,
  filtered on read for this principal's roles, modules and licence, plus the health strip
  composed per role (R11).
- ``PUT /api/user/dashboard``: ids only, never data; every id validated against this
  principal's roles + modules + licence (unknown or forbidden = 422); body <= 16 KB;
  at most 3 dashboards x 24 widgets.
- ``DELETE /api/user/dashboard``: back to the company / role default.
- ``GET /api/user/dashboard/catalog``: the widget ids this principal may add, with
  ``licence_needed``; static previews only (R14).
- ``PUT /api/admin/dashboard/defaults/{role}``: superadmin, audited ``dashboard.default.set``.

Stores: Mongo ``dashboard_layouts`` (``_id`` = user id) and ``dashboard_defaults``
(``_id`` = role). The data of each widget stays behind its own route and gate.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Callable, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .. import console_switch, database
from ..admin_audit_chain import append_admin_audit_entry
from ..auth import Identity
from ..modules.effective import module_enabled
from ..rbac import principal_has_required_role, require_role
from . import registry as reg

logger = logging.getLogger(__name__)

router = APIRouter(tags=["dashboard-layout"], dependencies=[Depends(console_switch.require_console_w8)])

LAYOUTS_COLLECTION = "dashboard_layouts"
DEFAULTS_COLLECTION = "dashboard_defaults"
LAYOUT_VERSION = 1


class _Widget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., min_length=1, max_length=64)
    size: Literal["S", "M", "L"]
    order: int = Field(0, ge=0, le=1000)


class _Dashboard(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., pattern=r"^[A-Za-z0-9_-]{1,32}$")
    name: str = Field("", max_length=60)
    widgets: list[_Widget] = Field(default_factory=list, max_length=reg.MAX_WIDGETS_PER_DASHBOARD)


class _Layout(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int | None = Field(None, ge=1, le=LAYOUT_VERSION)
    active: str = Field(..., min_length=1, max_length=32)
    dashboards: list[_Dashboard] = Field(..., min_length=1, max_length=reg.MAX_DASHBOARDS)


def _layouts():
    return database.authenticated_collection(LAYOUTS_COLLECTION)


def _defaults():
    return database.authenticated_collection(DEFAULTS_COLLECTION)


async def _licence_check() -> Callable[[str], bool]:
    """Return ``feature value -> entitled`` for this box (the same decision ``require_feature`` makes)."""
    from ..licensing.guard import feature_entitled, get_license_context
    from ..licensing.schema import Feature

    ctx = await get_license_context()

    def _ok(feature: str) -> bool:
        try:
            return feature_entitled(ctx, Feature(feature))
        except ValueError:
            return False

    return _ok


def _user_id(principal: Identity) -> str:
    uid = str(getattr(principal, "user_id", "") or "")
    # "anonymous" would make every session without a subject share one layout row.
    return "" if uid in ("", "anonymous") else uid


def _require_user(principal: Identity) -> str:
    uid = _user_id(principal)
    if not uid:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="no user id on this session")
    return uid


def _gate_ok(principal: Identity, gate: str) -> bool:
    if gate == "session":
        return principal_has_required_role(principal, "console")
    return principal_has_required_role(principal, gate)


def _module_ok(item: dict[str, Any]) -> bool:
    mod = item.get("module")
    return not mod or bool(module_enabled(mod))


def _widget_state(principal: Identity, entry: dict[str, Any], licence_ok: Callable[[str], bool]) -> str:
    """``forbidden`` | ``module_off`` | ``licence_needed`` | ``not_measured`` | ``available``."""
    if not _gate_ok(principal, entry["gate"]):
        return "forbidden"
    if not _module_ok(entry):
        return "module_off"
    if entry.get("licence") and not licence_ok(entry["licence"]):
        return "licence_needed"
    if entry.get("notMeasured"):
        return "not_measured"
    return "available"


def _gap_allowed(role: str | None, widget_id: str) -> bool:
    return bool(role) and widget_id in reg.ROLE_DEFAULT_GAPS.get(role or "", [])


def _role_default(role: str | None) -> list[dict[str, Any]]:
    items = reg.ROLE_DEFAULTS.get(role or "", [])
    return [
        {
            "id": "main",
            "name": "",
            "widgets": [{"id": wid, "size": size, "order": i} for i, (wid, size) in enumerate(items)],
        }
    ]


def _clean_dashboards(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for d in raw[: reg.MAX_DASHBOARDS]:
        if not isinstance(d, dict) or not isinstance(d.get("id"), str):
            continue
        widgets = d.get("widgets") if isinstance(d.get("widgets"), list) else []
        out.append({
            "id": d["id"],
            "name": str(d.get("name") or "")[:60],
            "widgets": [w for w in widgets if isinstance(w, dict) and isinstance(w.get("id"), str)][
                : reg.MAX_WIDGETS_PER_DASHBOARD
            ],
        })
    return out


async def _find(coll, key: str) -> dict[str, Any] | None:
    if coll is None:
        return None
    try:
        return await coll.find_one({"_id": key})
    except Exception:
        logger.warning("dashboard store read failed (%s)", key, exc_info=True)
        return None


async def _effective(principal: Identity) -> tuple[str, str, list[dict[str, Any]]]:
    """Unfiltered effective layout: (source, active, dashboards)."""
    uid = _require_user(principal)
    role = reg.primary_role(principal.roles or [])
    for source, coll, key in (("mine", _layouts(), uid), ("company", _defaults(), role)):
        if key is None:
            continue
        doc = await _find(coll, key)
        dashboards = _clean_dashboards((doc or {}).get("dashboards"))
        if dashboards:
            active = doc.get("active") if isinstance(doc.get("active"), str) else dashboards[0]["id"]
            if active not in {d["id"] for d in dashboards}:
                active = dashboards[0]["id"]
            return source, active, dashboards
    return "role", "main", _role_default(role)


def _view_widget(principal: Identity, w: dict[str, Any], licence_ok, role: str | None) -> dict[str, Any] | None:
    entry = reg.widget(w["id"])
    if entry is None:
        return None
    st = _widget_state(principal, entry, licence_ok)
    if st in ("forbidden", "module_off"):
        return None
    if st == "not_measured" and not _gap_allowed(role, entry["id"]):
        return None
    size = w.get("size") if w.get("size") in entry["sizes"] else entry["defaultSize"]
    out: dict[str, Any] = {"id": entry["id"], "size": size, "order": w.get("order", 0)}
    out["state"] = st.replace("_", "-")
    if st == "not_measured":
        out["notMeasured"] = entry["notMeasured"]
    if st == "licence_needed":
        out["licence"] = entry["licence"]
    return out


def _health_strip(principal: Identity) -> list[dict[str, Any]]:
    strip: list[dict[str, Any]] = []
    for item in reg.HEALTH_ITEMS:
        if not _gate_ok(principal, item["gate"]) or not _module_ok(item):
            continue
        row: dict[str, Any] = {"id": item["id"], "route": item["route"]}
        if item.get("notMeasured"):
            row["state"] = "not-measured"
            row["notMeasured"] = item["notMeasured"]
        else:
            row["state"] = "available"
        strip.append(row)
    return strip


async def _view(principal: Identity) -> dict[str, Any]:
    source, active, dashboards = await _effective(principal)
    licence_ok = await _licence_check()
    role = reg.primary_role(principal.roles or [])
    out_dash = []
    for d in dashboards:
        widgets = [v for w in d["widgets"] if (v := _view_widget(principal, w, licence_ok, role)) is not None]
        widgets.sort(key=lambda x: x.get("order", 0))
        out_dash.append({"id": d["id"], "name": d["name"], "widgets": widgets})
    return {
        "version": LAYOUT_VERSION,
        "source": source,
        "role": role,
        "active": active,
        "dashboards": out_dash,
        "health_strip": _health_strip(principal),
        "limits": {
            "max_dashboards": reg.MAX_DASHBOARDS,
            "max_widgets_per_dashboard": reg.MAX_WIDGETS_PER_DASHBOARD,
            "max_body_bytes": reg.MAX_BODY_BYTES,
        },
    }


async def _parse_layout(request: Request) -> _Layout:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > reg.MAX_BODY_BYTES:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="layout body over 16 KB")
    raw = await request.body()
    if len(raw) > reg.MAX_BODY_BYTES:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="layout body over 16 KB")
    try:
        body = _Layout.model_validate(json.loads(raw or b"null"))
    except (ValueError, ValidationError) as exc:
        errors = exc.errors(include_url=False, include_context=False) if isinstance(exc, ValidationError) else []
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "layout_invalid", "errors": json.loads(json.dumps(errors, default=str))},
        ) from None
    ids = [d.id for d in body.dashboards]
    if len(ids) != len(set(ids)) or body.active not in ids:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "layout_invalid", "errors": [{"msg": "dashboard ids must be unique and include active"}]},
        )
    for d in body.dashboards:
        wids = [w.id for w in d.widgets]
        if len(wids) != len(set(wids)):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail={"code": "layout_invalid", "errors": [{"msg": f"widget repeated on dashboard {d.id}"}]},
            )
    return body


def _refusals(
    body: _Layout,
    principal: Identity,
    licence_ok: Callable[[str], bool],
    *,
    role: str | None,
    tolerated: set[str],
    allow_licence_needed: bool = False,
) -> list[dict[str, str]]:
    refused: dict[str, str] = {}
    for d in body.dashboards:
        for w in d.widgets:
            entry = reg.widget(w.id)
            if entry is None:
                refused.setdefault(w.id, "unknown")
                continue
            st = _widget_state(principal, entry, licence_ok)
            if st == "licence_needed" and (allow_licence_needed or w.id in tolerated):
                st = "available"
            if st == "not_measured" and (_gap_allowed(role, w.id) or w.id in tolerated):
                st = "available"
            if st != "available":
                refused.setdefault(w.id, st)
                continue
            if w.size not in entry["sizes"]:
                refused.setdefault(w.id, "size")
    return [{"id": k, "reason": v} for k, v in refused.items()]


def _stored(body: _Layout) -> dict[str, Any]:
    return {
        "version": LAYOUT_VERSION,
        "active": body.active,
        "dashboards": [
            {
                "id": d.id,
                "name": d.name,
                "widgets": [{"id": w.id, "size": w.size, "order": w.order} for w in d.widgets],
            }
            for d in body.dashboards
        ],
        "updated_at": datetime.now(timezone.utc),
    }


def _refuse(refused: list[dict[str, str]]) -> None:
    if refused:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "widget_refused", "widgets": refused},
        )


@router.get("/api/user/dashboard")
async def get_dashboard(principal: Identity = Depends(require_role("console"))) -> dict[str, Any]:
    """This person's dashboards, filtered on read for their role, modules and licence."""
    return await _view(principal)


@router.put("/api/user/dashboard")
async def put_dashboard(request: Request, principal: Identity = Depends(require_role("console"))) -> dict[str, Any]:
    """Save this person's dashboards: widget ids and sizes only, never data."""
    uid = _require_user(principal)
    body = await _parse_layout(request)
    licence_ok = await _licence_check()
    role = reg.primary_role(principal.roles or [])
    # A widget already on this person's effective layout may stay when its licence lapsed or it is
    # a role-default gap tile; it is never newly added that way.
    current = await _view(principal)
    tolerated = {
        w["id"]
        for d in current["dashboards"]
        for w in d["widgets"]
        if w["state"] in ("licence-needed", "not-measured")
    }
    _refuse(_refusals(body, principal, licence_ok, role=role, tolerated=tolerated))
    coll = _layouts()
    if coll is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="layout store unavailable")
    await coll.replace_one({"_id": uid}, _stored(body), upsert=True)
    return await _view(principal)


@router.delete("/api/user/dashboard")
async def delete_dashboard(principal: Identity = Depends(require_role("console"))) -> dict[str, Any]:
    """Forget this person's layout: the company or role default applies again."""
    uid = _require_user(principal)
    coll = _layouts()
    if coll is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="layout store unavailable")
    await coll.delete_one({"_id": uid})
    return await _view(principal)


@router.get("/api/user/dashboard/catalog")
async def get_catalog(principal: Identity = Depends(require_role("console"))) -> dict[str, Any]:
    """Widget ids this person may add. Static previews only: no widget data is read here (R14)."""
    _require_user(principal)
    licence_ok = await _licence_check()
    widgets = []
    for entry in reg.WIDGETS:
        st = _widget_state(principal, entry, licence_ok)
        if st not in ("available", "licence_needed"):
            continue
        widgets.append({
            "id": entry["id"],
            "kind": entry["kind"],
            "group": entry["group"],
            "sizes": list(entry["sizes"]),
            "defaultSize": entry["defaultSize"],
            "href": entry["href"],
            "source": entry["source"],
            "preview": "static",
            "licence": entry.get("licence"),
            "licence_needed": st == "licence_needed",
        })
    return {"groups": ["web", "security", "pcs", "system"], "widgets": widgets}


@router.put("/api/admin/dashboard/defaults/{role}")
async def put_role_default(
    role: str,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    """Publish the company default for one console role (audited ``dashboard.default.set``)."""
    if role not in reg.ROLE_ORDER:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown console role")
    actor = _require_user(principal)
    body = await _parse_layout(request)
    licence_ok = await _licence_check()
    target = Identity(tenant_id=principal.tenant_id, user_id=f"role:{role}", claims={}, roles=[role])
    # Validated for the target role; a licence gap is shown as licence-needed on read.
    _refuse(_refusals(body, target, licence_ok, role=role, tolerated=set(), allow_licence_needed=True))
    coll = _defaults()
    if coll is None or database.admin_audit_collection is None or database.admin_audit_meta_collection is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="layout or audit store unavailable")
    doc = _stored(body)
    await coll.replace_one({"_id": role}, doc, upsert=True)
    await append_admin_audit_entry(
        database.admin_audit_collection,
        meta_coll=database.admin_audit_meta_collection,
        user_id=actor,
        tenant_id=(principal.tenant_id or "global").strip() or "global",
        action="dashboard.default.set",
        details={
            "role": role,
            "dashboards": len(doc["dashboards"]),
            "widgets": [w["id"] for d in doc["dashboards"] for w in d["widgets"]],
        },
    )
    return {"role": role, "active": doc["active"], "dashboards": doc["dashboards"]}
