"""Derived license/seat fields for admin endpoint listings."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from ..licensing.schema import LicenseContext
from ..util.timezone import utc_aware


def endpoint_consumes_seat(doc: dict[str, Any], *, stale_cutoff: datetime) -> bool:
    """True when the device is active and has a recent heartbeat (counts toward max_endpoints)."""
    if str(doc.get("status") or "") != "active":
        return False
    hb = doc.get("last_heartbeat")
    if hb is None:
        return False
    if isinstance(hb, datetime):
        return utc_aware(hb) >= utc_aware(stale_cutoff)
    return True


def enrich_endpoint(doc: dict[str, Any], ctx: LicenseContext, *, stale_cutoff: datetime) -> dict[str, Any]:
    """Attach appliance + per-seat license fields for admin UI."""
    from .protection import attach_protection_fields

    seat_valid = bool(doc.get("seat_license_valid", True))
    consumes = endpoint_consumes_seat(doc, stale_cutoff=stale_cutoff)
    appliance_ok = ctx.is_valid
    active = str(doc.get("status") or "") == "active"
    license_valid = appliance_ok and seat_valid and active and consumes
    row = attach_protection_fields(doc, stale_cutoff=stale_cutoff)
    row["appliance_license_valid"] = appliance_ok
    row["license_status"] = ctx.status.value
    from ..licensing.floor import licence_story

    story = licence_story(ctx)
    if story:  # OPS-05 r3: never a bare ACTIVE while the paid licence is expired/invalid
        row["license_status"] = story["status"]
        row["licence_story"] = story["story"]
    row["seat_counts_toward_limit"] = consumes
    row["license_valid"] = license_valid
    return row
