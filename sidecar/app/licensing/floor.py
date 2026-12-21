"""Free-tier floor for Community boxes (OPS-05 round 2, CTO decision 2026-12-21).

A Community image ships a vendor-signed Community Standard licence (``SWG_LICENSE_KEY`` with
``SWG_LICENSE_ACTIVATE_SHIPPED``). When the admin activated a paid licence that is now expired or
invalid, the box must not fall below that free tier: it runs with the shipped pack's limits and
features, exactly like a Community box that never bought a licence. The paid licence stays stored
and its real state (EXPIRED / INVALID / …) travels with the context as ``held_*`` so Settings >
Licence keeps saying so. Renewing (activating a valid paid licence) removes the floor at once.

Business / Company images ship no token, so nothing changes there.
"""

from __future__ import annotations

import logging
import time

from .. import config
from .entitlements import FREE_PACKS, normalize_pack_type
from .schema import LicenseContext, LicensePayload, LicenseStatus
from .verify import verify_license_token

logger = logging.getLogger(__name__)

_RECHECK_SECONDS = 300
_floor_cache: tuple[tuple[str, str], float, LicensePayload | None, LicenseStatus | None] | None = None


class FlooredLicenseContext(LicenseContext):
    """The box runs on the shipped free licence (``status`` / ``payload``); ``held_*`` is the stored
    licence's own state, which the licence page reports."""

    held_status: LicenseStatus
    held_message: str = ""
    held_payload: LicensePayload | None = None


def _shipped_token() -> str:
    if not bool(getattr(config, "SWG_LICENSE_ACTIVATE_SHIPPED", False)):
        return ""
    return (config.SWG_LICENSE_KEY or "").strip()


def shipped_free_licence() -> tuple[LicensePayload, LicenseStatus] | None:
    """The shipped Community licence when it verifies and is a free pack, else None (cached 5 min)."""
    global _floor_cache
    token = _shipped_token()
    if not token:
        return None
    key = (token, str(config.SWG_LICENSE_PUBLIC_KEY_PATH))
    now = time.time()
    if _floor_cache is not None and _floor_cache[0] == key and now - _floor_cache[1] < _RECHECK_SECONDS:
        payload, status = _floor_cache[2], _floor_cache[3]
    else:
        payload, status, message = verify_license_token(token)
        if status not in (LicenseStatus.ACTIVE, LicenseStatus.GRACE):
            logger.warning("Shipped Community licence cannot be the free-tier floor: %s %s", status.value, message)
            payload, status = None, None
        elif normalize_pack_type(payload.pack_type) not in FREE_PACKS:
            # Only a free pack is a floor: a paid token in SWG_LICENSE_KEY never becomes one.
            payload, status = None, None
        _floor_cache = (key, now, payload, status)
    if payload is None or status is None:
        return None
    return payload, status


def apply_free_tier_floor(ctx: LicenseContext) -> LicenseContext:
    """Return ``ctx``, or the shipped free licence with ``ctx``'s state held, when a stored licence
    is not valid on a box that shipped one. MISSING is left alone (start-up installs the shipped one)."""
    if ctx.is_valid or ctx.status == LicenseStatus.MISSING or isinstance(ctx, FlooredLicenseContext):
        return ctx
    floor = shipped_free_licence()
    if floor is None:
        return ctx
    payload, status = floor
    stored_id = ctx.payload.lic_id if ctx.payload else "?"
    return FlooredLicenseContext(
        **{
            **ctx.model_dump(exclude={"status", "payload", "message"}),
            "status": status,
            "payload": payload,
            "message": (
                f"Stored licence {stored_id} is {ctx.status.value}: running with the Community "
                "pack's limits and features until a valid licence is activated"
            ),
            "held_status": ctx.status,
            "held_message": ctx.message,
            "held_payload": ctx.payload,
        }
    )


def licence_story(ctx: LicenseContext) -> dict[str, str] | None:
    """OPS-05 round 3: the one line every licence surface shows while the box is floored
    (licence page, /admin/about, pilot endpoint list and rows, ``swg-admin show license``).
    None when the box runs on its own stored licence."""
    if not isinstance(ctx, FlooredLicenseContext):
        return None
    state = ctx.held_status.value
    # r4: "Paid" only for a held paid pack; an old Community licence or an unreadable token is not one.
    held_pack = normalize_pack_type(ctx.held_payload.pack_type) if ctx.held_payload else ""
    held = "Paid licence" if held_pack and held_pack not in FREE_PACKS else "Stored licence"
    return {
        "status": state,
        "story": f"{held} {state}; running on the Community pack",
        "running_on": normalize_pack_type(ctx.payload.pack_type) if ctx.payload else "",
        "reason": ctx.held_message,
    }


def replaced_licence_audit(ctx: LicenseContext, fallback_lic_id: str | None) -> dict[str, object]:
    """Audit fields for the licence an activation replaces: the stored licence itself (not the
    Community pack the box was running on), and whether the box was running on that pack."""
    held = ctx if isinstance(ctx, FlooredLicenseContext) else None
    if held is not None:
        return {
            "old_lic_id": held.held_payload.lic_id if held.held_payload else fallback_lic_id,
            "old_lic_status": held.held_status.value,
            "was_running_on_community_pack": True,
        }
    return {
        "old_lic_id": fallback_lic_id,
        "old_lic_status": ctx.status.value,
        "was_running_on_community_pack": False,
    }
