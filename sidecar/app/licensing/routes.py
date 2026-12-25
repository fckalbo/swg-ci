"""Admin API: license status, activation request, usage report, and GET /admin/about."""

from __future__ import annotations

import base64
import json
import os
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from .. import config, database
from ..auth import Identity
from ..pilot import store as pilot_store
from ..rbac import require_role
from .floor import FlooredLicenseContext, licence_story
from .identity import get_box_identity
from .manager import LicenseManager
from .entitlements import (
    about_edition_name,
    about_pack_label,
    effective_enabled_features,
    effective_max_endpoints,
    effective_max_users,
    effective_pack_display,
    effective_pack_type,
    is_free_pack,
    licence_plain_words,
)
from .schema import FEATURE_CATALOGUE, ClockResetBody, LicenseContext, LicenseStatus
from .seats import proxy_source_utilization
from .store import list_msp_tenants, resolve_license_context

# Parent router so main.py can keep ``include_router(licensing_router)`` while we also
# expose ``GET /admin/about`` (W3-C2) without touching main.py.
router = APIRouter(tags=["license"])
license_router = APIRouter(prefix="/admin/license", tags=["license"])


class ActivateLicenseBody(BaseModel):
    token: str = Field(..., min_length=32, max_length=65536)


# The licence-clock reset body (ClockResetBody) is in schema.py: the reason plus the declared origin
# fields via / os_user / ssh_client; any other field is refused with 422 (W6F LABA-12 round 4).


@license_router.get("/status")
async def license_status(
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    ctx = await resolve_license_context(force_refresh=True)
    out = _context_to_dict(ctx)
    plain = licence_plain_words(ctx)
    if is_free_pack(ctx) and ctx.status == LicenseStatus.MISSING:
        out["status"] = plain["status"]
        out["message"] = plain["plain"]
    out["licence_plain"] = plain["plain"]
    if isinstance(ctx, FlooredLicenseContext):
        for key in (*_HELD_KEYS, "addons"):
            out.pop(key, None)
        out.update(_held_licence_view(ctx))
    out["effective_pack"] = effective_pack_display(ctx)
    out["effective_pack_type"] = effective_pack_type(ctx)
    out["edition"] = about_edition_name(ctx)
    out["pack"] = about_pack_label(ctx)
    out["utilization"] = await _build_utilization(ctx)
    out["feature_catalogue"] = _feature_catalogue(ctx)
    out["appliance"] = await _appliance_block()
    out["seats_contract"] = {
        "definition": "named_users_plus_enrolled_endpoints",
        "note": "Contract seats = named users + enrolled endpoints (same as count_named_seats).",
    }
    out["proxy_sources_contract"] = {
        "definition": "distinct_device_else_user_else_address_30d",
        "note": "Q5: count and warn at 100%/120%; never block browsing.",
    }
    return out


@license_router.get("/request")
async def license_activation_request(
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    """Activation request the customer sends to Amastan (L2 / R2)."""
    box = await get_box_identity()
    return {
        "deployment_id": box.deployment_id,
        "box_public_key_pem": box.public_pem,
        "created_at": box.created_at,
        "requested_pack": (config.SWG_PACK_TYPE or config.SWG_SKU or "business-100"),
        "product": "amastan-swg",
        "sealed_image": bool(config.SWG_SEALED_IMAGE),
    }


@license_router.get("/usage-report")
async def license_usage_report(
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    """JSON usage report signed by this appliance's box key (doc 15 R2)."""
    ctx = await resolve_license_context(force_refresh=True)
    box = await get_box_identity()
    util = await _build_utilization(ctx)
    report: dict[str, Any] = {
        "deployment_id": box.deployment_id,
        "reported_at": int(time.time()),
        "lic_id": ctx.payload.lic_id if ctx.payload else None,
        "status": ctx.status.value,
        "pack_type": ctx.payload.pack_type if ctx.payload else None,
        "utilization": util,
        "enabled_features": list(ctx.payload.enabled_features) if ctx.payload else [],
        "version": getattr(config, "SWG_VERSION", None) or "appliance",
    }
    body = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = box.sign(body)
    return {
        "report": report,
        "signature_b64": base64.urlsafe_b64encode(sig).decode().rstrip("="),
        "box_public_key_pem": box.public_pem,
        "alg": "Ed25519",
    }


@license_router.put("/activate")
async def activate_license(
    body: ActivateLicenseBody,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    mgr = LicenseManager()
    try:
        ctx = await mgr.activate(body.token.strip(), actor=str(getattr(principal, "user_id", "") or "admin"))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "LICENSE_STORE_ERROR", "message": str(exc)[:200]},
        ) from exc
    if ctx.status not in (LicenseStatus.ACTIVE, LicenseStatus.GRACE):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": ctx.status.value, "message": ctx.message},
        )
    return _context_to_dict(ctx)


@license_router.delete("/activate")
async def deactivate_license(
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, str]:
    mgr = LicenseManager()
    await mgr.deactivate()
    return {"status": "cleared"}


@license_router.get("/clock")
async def license_clock(
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    """X5 clock-rollback guard state (high-water vs this box's clock)."""
    from .clock_guard import clock_state

    return await clock_state()


@license_router.post("/clock/reset")
async def reset_license_clock(
    body: ClockResetBody,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    """Accept the current clock as the new high-water (VM snapshot revert, clock that ran ahead).

    Audited before it acts: if the audit write fails, nothing is reset.
    """
    from ..admin_audit_chain import append_admin_audit_entry
    from .clock_guard import clock_state
    from .store import _bump_cache_epoch, _invalidate_cache

    coll = getattr(database, "admin_audit_collection", None)
    meta = getattr(database, "admin_audit_meta_collection", None)
    if coll is None or meta is None or database.redis_client is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "LICENSE_STORE_ERROR", "message": "audit or licence store unavailable"},
        )
    before = _clock_reset_audit_details(await clock_state(), body, principal)
    try:
        await append_admin_audit_entry(
            coll,
            meta_coll=meta,
            user_id=str(getattr(principal, "user_id", "") or "admin"),
            tenant_id="global",
            action="license.clock_reset",
            details=before,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "AUDIT_WRITE_FAILED", "message": "not reset: audit write failed"},
        ) from exc
    result = await _reset_every_copy(int(before["now"]))
    await _bump_cache_epoch()
    _invalidate_cache()
    return {"status": "reset", **result, "notice_raised": await _announce_clock_reset(before, principal)}


def _context_to_dict(ctx: LicenseContext) -> dict[str, Any]:
    out: dict[str, Any] = {
        "status": ctx.status.value,
        "message": ctx.message,
        "verified_at": ctx.verified_at,
    }
    if ctx.payload is not None:
        out["lic_id"] = ctx.payload.lic_id
        out["deployment_id"] = ctx.payload.deployment_id
        out["expires_at"] = ctx.payload.expires_at
        out["grace_until"] = ctx.payload.grace_until
        out["max_users"] = ctx.payload.max_users
        out["max_tenants"] = ctx.payload.max_tenants
        out["max_endpoints"] = ctx.payload.max_endpoints
        out["enabled_features"] = list(ctx.payload.enabled_features)
        out["customer_name"] = ctx.payload.customer_name
        if ctx.payload.customer_id:
            out["customer_id"] = ctx.payload.customer_id
        if ctx.payload.order_ref:
            out["order_ref"] = ctx.payload.order_ref
        if ctx.payload.addons:
            out["addons"] = list(ctx.payload.addons)
        if ctx.payload.pack_type:
            out["pack_type"] = ctx.payload.pack_type
        if ctx.payload.trial:
            out["trial"] = True
        if ctx.payload.renewal_contact:
            out["renewal_contact"] = ctx.payload.renewal_contact
    return out


# Identity of the stored licence shown at the top of Settings > Licence; limits and features shown
# there stay those the box runs with (the shipped Community pack while it is floored).
_HELD_KEYS = (
    "status", "message", "lic_id", "deployment_id", "expires_at", "grace_until", "customer_name",
    "customer_id", "order_ref", "pack_type", "trial", "renewal_contact",
)
_HELD_PLAIN = {"EXPIRED": "Licence expired", "INVALID": "Licence invalid"}


def _held_licence_view(ctx: FlooredLicenseContext) -> dict[str, Any]:
    """OPS-05 round 2: the stored licence keeps saying EXPIRED / INVALID while the box runs on the
    shipped Community pack."""
    held = _context_to_dict(
        LicenseContext(status=ctx.held_status, payload=ctx.held_payload, message=ctx.held_message)
    )
    view: dict[str, Any] = {k: held[k] for k in _HELD_KEYS if k in held}
    word = _HELD_PLAIN.get(ctx.held_status.value, f"Licence {ctx.held_status.value.lower()}")
    story = licence_story(ctx) or {}
    view["licence_plain"] = view["message"] = story.get("story", word)
    view["reason"] = ctx.held_message
    view["warning"] = (
        f"{word} ({view.get('lic_id') or '?'}). The appliance runs with the Community pack's limits "
        "and features until you activate a valid licence here. Your licence stays stored."
    )
    view["running_on"] = {
        "lic_id": ctx.payload.lic_id if ctx.payload else None,
        "pack_type": ctx.payload.pack_type if ctx.payload else None,
        "max_users": ctx.payload.max_users if ctx.payload else None,
        "max_endpoints": ctx.payload.max_endpoints if ctx.payload else None,
        "enabled_features": list(ctx.payload.enabled_features) if ctx.payload else [],
    }
    return view


def _feature_catalogue(ctx: LicenseContext) -> list[dict[str, Any]]:
    enabled = effective_enabled_features(ctx)
    addons = set(ctx.payload.addons) if ctx.payload else set()
    rows: list[dict[str, Any]] = []
    for item in FEATURE_CATALOGUE:
        fid = item["id"]
        if fid in enabled:
            state = "addon_active" if fid in addons else "included"
        else:
            state = "not_licensed"
        rows.append({**item, "state": state})
    # Any enabled feature not in the static catalogue
    known = {r["id"] for r in rows}
    for fid in sorted(enabled - known):
        rows.append({"id": fid, "label": fid, "state": "included"})
    return rows


async def _appliance_block() -> dict[str, Any]:
    try:
        box = await get_box_identity()
        return {
            "deployment_id": box.deployment_id,
            "created_at": box.created_at,
            "sealed_image": bool(config.SWG_SEALED_IMAGE),
        }
    except Exception as exc:
        return {"error": str(exc)[:120]}


async def _build_utilization(ctx: LicenseContext) -> dict[str, Any]:
    max_users = effective_max_users(ctx)
    max_tenants = int(ctx.payload.max_tenants) if ctx.payload and ctx.is_valid else 1
    max_endpoints = effective_max_endpoints(ctx)
    active_users = 0
    active_tenants = 1
    active_endpoints = 0
    try:
        if database.admin_users_collection is not None:
            active_users = await database.admin_users_collection.count_documents({})
        if ctx.payload is not None:
            tenants = await list_msp_tenants(ctx.payload.lic_id)
            active_tenants = max(1, len(tenants) or 1)
        tenant_id = ctx.payload.tenant_id if ctx.payload else "global"
        active_endpoints = await pilot_store.count_active_endpoints(tenant_id=tenant_id)
    except Exception:
        pass
    proxy = await proxy_source_utilization(ctx)
    return {
        "users": {"active": active_users, "max": max_users},
        "tenants": {"active": active_tenants, "max": max_tenants},
        "endpoints": {"active": active_endpoints, "max": max_endpoints},
        "named_seats": {
            "active": active_users + active_endpoints,
            "max": max_users,  # contract: users+endpoints share the pack seat wall
        },
        "proxy_sources": proxy,
    }


def _about_licence(ctx: LicenseContext, plain: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {"status": plain["status"], "plain": plain["plain"], "message": plain["plain"]}
    story = licence_story(ctx)
    if story:  # OPS-05 r3: never a bare ACTIVE while the paid licence is expired/invalid
        out.update(status=story["status"], plain=story["story"], message=story["story"], running_on=story["running_on"])
    return out


def _appliance_display_name() -> str:
    return (
        (os.getenv("SWG_APPLIANCE_NAME") or "").strip()
        or (getattr(config, "SWG_APPLIANCE_ID", None) or "").strip()
        or (os.getenv("HOSTNAME") or "").strip()
        or "appliance"
    )


def _product_version() -> str:
    """W3-K passes AMASTAN_PRODUCT_IMAGE_TAG into sidecar-a as a plain setting."""
    return (os.getenv("AMASTAN_PRODUCT_IMAGE_TAG") or "").strip() or "unknown"


@router.get("/admin/about")
async def about_box(principal: Identity = Depends(require_role("auditor"))) -> dict[str, Any]:
    """One source for version, edition, seats and modules (W3-C2)."""
    _ = principal
    ctx = await resolve_license_context(force_refresh=True)
    util = await _build_utilization(ctx)
    plain = licence_plain_words(ctx)
    from ..modules import effective_modules_snapshot

    snap = await effective_modules_snapshot()
    modules_on = sorted(
        mod_id
        for mod_id, st in (snap.get("modules") or {}).items()
        if not str(mod_id).startswith("_") and (st or {}).get("state") in ("on", "preview")
    )
    named = util.get("named_seats") or {}
    endpoints = util.get("endpoints") or {}
    users = util.get("users") or {}
    proxy = util.get("proxy_sources") or {}
    return {
        "version": _product_version(),
        "build_date": (os.getenv("AMASTAN_PRODUCT_BUILD_DATE") or "").strip() or None,
        "appliance_name": _appliance_display_name(),
        "edition": about_edition_name(ctx),
        "pack": about_pack_label(ctx),
        "layout": snap.get("layout"),
        "modules_on": modules_on,
        "licence": _about_licence(ctx, plain),
        "seats": {
            "named": named,
            "users": users,
            "enrolled": endpoints,
            "proxy_sources_30d": proxy,
        },
        "max_users": effective_max_users(ctx),
    }



def _clock_reset_audit_details(clock: dict[str, Any], body: ClockResetBody, principal: Identity) -> dict[str, Any]:
    """What the audit row keeps about a licence-clock reset: the licence time it gives back, the reason,
    and (round 3) the path it came through, with the OS user and SSH client of a CLI reset."""
    return {
        "reason": body.reason.strip(),
        "highwater": clock["highwater"],
        "now": clock["now"],
        "licence_clock": clock["licence_clock"],
        "given_back_seconds": clock["behind_seconds"],
        **_clock_reset_origin(body.model_dump(), str(getattr(principal, "user_id", "") or "")),
    }


_CLI_PRINCIPAL = "swg-admin-cli"  # the subject of the token swg-admin signs on the appliance


def _clock_reset_origin(extra: dict[str, Any], principal_id: str = "") -> dict[str, Any]:
    """Where a reset came from: ``console``, ``cli`` or ``api``. Round 5: the CLI's own token means
    ``cli`` (from the token, whatever the body says). Otherwise the path is what the client states and
    ``client_stated`` lists it, as it lists the OS user (SUDO_USER, else USER) and the SSH client address
    of a CLI reset, kept only when well formed. Who reset it is always the signed-in principal."""
    import ipaddress
    import re

    via = str(extra.get("via") or "")
    out: dict[str, Any] = {"via": "api", "client_stated": []}
    if principal_id == _CLI_PRINCIPAL:
        out["via"] = "cli"
    elif via in ("console", "cli"):
        out["via"] = via
        out["client_stated"].append("via")
    if out["via"] != "cli":
        return out
    user = str(extra.get("os_user") or "")
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", user):
        out["os_user"] = user
        out["client_stated"].append("os_user")
    try:
        out["ssh_client"] = str(ipaddress.ip_address(str(extra.get("ssh_client") or "")))
        out["client_stated"].append("ssh_client")
    except ValueError:
        pass
    return out


async def _reset_every_copy(ts: int) -> dict[str, Any]:
    """Reset every copy of the licence clock; a copy that cannot be reset refuses the whole reset."""
    from .clock_guard import reset_highwater

    try:
        return await reset_highwater(ts)
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "LICENSE_STORE_ERROR", "message": f"licence clock not reset: {exc}"},
        ) from exc


async def _announce_clock_reset(details: dict[str, Any], principal: Identity) -> bool:
    """Round 3: every reset raises a bell row and a System chat notice that say who reset it, through
    which path, the licence time given back and the reason. No cap: audit plus visibility is the
    control. One row per reset (a unique key), so a reset is never folded into an earlier one."""
    import logging
    import secrets

    from ..notifications import inbox
    from .clock_guard import human_duration

    who = str(getattr(principal, "user_id", "") or "admin")
    if details["via"] == "console":
        path = "the console (System › Settings › Licence and billing)"
    elif details["via"] == "cli":
        path = "the command line (swg-admin license clock-reset"
        if details.get("os_user"):
            path += f", OS user {details['os_user']}"
        if details.get("ssh_client"):
            path += f", SSH from {details['ssh_client']}"
        path += ")"
    else:
        path = "the admin API"
    if "via" in (details.get("client_stated") or []):
        path += " (as the client states)"
    reason = " ".join(str(details.get("reason") or "").split())
    given_back = human_duration(int(details.get("given_back_seconds") or 0))
    summary = f"{who} reset the licence clock from {path}: {given_back} of licence time given back. Reason: {reason}"
    try:
        await inbox.upsert_firing(
            f"lic:licence.clock_reset:{int(time.time())}:{secrets.token_hex(4)}",
            source="licence",
            name="licence.clock_reset",
            severity="warning",
            summary=summary,
            labels={
                "principal": who,
                "via": details["via"],
                "client_stated": ",".join(details.get("client_stated") or []),  # round 6: the client's own fields
                "given_back_seconds": str(details.get("given_back_seconds")),
            },
        )
    except Exception:
        logging.getLogger(__name__).warning("Licence clock reset notice not raised", exc_info=True)
        return False
    return True


router.include_router(license_router)
