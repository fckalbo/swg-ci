"""Derive endpoint protection_state from heartbeat + telemetry ack."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from .. import config
from ..util.timezone import utc_aware, utc_now


def compute_protection_state(doc: dict[str, Any], *, stale_cutoff: datetime | None = None) -> str:
    """Return protected | endpoint_only | offline | unmanaged."""
    status = str(doc.get("status") or "")
    if status in ("revoked", "inactive") or not status:
        if status == "revoked":
            return "unmanaged"
        # inactive / missing → offline if we ever saw a heartbeat, else unmanaged
        if doc.get("last_heartbeat") is None:
            return "unmanaged"

    if status != "active":
        return "unmanaged"

    if stale_cutoff is None:
        stale_cutoff = utc_now() - timedelta(days=config.PILOT_STALE_HEARTBEAT_DAYS)

    hb = doc.get("last_heartbeat")
    if hb is None:
        return "unmanaged"
    if isinstance(hb, datetime) and utc_aware(hb) < utc_aware(stale_cutoff):
        return "offline"

    # The appliance sent proxy_mode "none" (no client gateway address): no proxy on the PC.
    if doc.get("desired_proxy_mode") == "none":
        return "endpoint_only"

    ack = doc.get("desired_state_ack") or {}
    if not isinstance(ack, dict):
        ack = {}
    # Prefer latest heartbeat telemetry snippet when present
    telem = doc.get("telemetry") or {}
    if not isinstance(telem, dict):
        telem = {}

    proxy_ok = telem.get("proxy_ok")
    if proxy_ok is None:
        proxy_ok = ack.get("proxy_ok")
    if proxy_ok is False:
        return "endpoint_only"

    ca_ok = telem.get("ca_ok")
    if ca_ok is None:
        ca_ok = ack.get("ca_ok", True)
    if ca_ok is False:
        return "endpoint_only"

    return "protected"


def attach_protection_fields(doc: dict[str, Any], *, stale_cutoff: datetime | None = None) -> dict[str, Any]:
    """Mutate a copy of endpoint doc with protection_state + bypass_alert."""
    row = dict(doc)
    state = compute_protection_state(row, stale_cutoff=stale_cutoff)
    row["protection_state"] = state
    ack = row.get("desired_state_ack") or {}
    telem = row.get("telemetry") or {}
    spool = telem.get("offline_spool_depth")
    if spool is None:
        spool = telem.get("dlp_spool_depth")
    if spool is None and isinstance(ack, dict):
        spool = ack.get("offline_spool_depth", ack.get("dlp_spool_depth", 0))
    row["offline_spool_depth"] = int(spool or 0)
    proxy_ok = None
    if isinstance(telem, dict) and "proxy_ok" in telem:
        proxy_ok = telem.get("proxy_ok")
    elif isinstance(ack, dict):
        proxy_ok = ack.get("proxy_ok")
    row["proxy_ok"] = proxy_ok
    row["bypass_alert"] = state == "endpoint_only"
    return row
