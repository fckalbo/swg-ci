"""Lightweight UEBA severity boosters for DLP events (not a separate product)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from .. import database


async def boost_severity(
    *,
    tenant_id: str,
    user_id: str,
    channel: str,
    dest_class: str | None,
    sensitivity_class: str | None,
    base_severity: str = "medium",
) -> tuple[str, list[str]]:
    """Raise severity when behavior looks anomalous; returns (severity, reasons)."""
    reasons: list[str] = []
    rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    severity = base_severity if base_severity in rank else "medium"

    def _raise(level: str, reason: str) -> None:
        nonlocal severity
        if rank[level] > rank[severity]:
            severity = level
        reasons.append(reason)

    now = datetime.now(UTC)
    hour = now.hour
    if sensitivity_class in ("Confidential", "Restricted") and (hour < 7 or hour >= 20):
        _raise("high", "after_hours_sensitive_transfer")

    coll = database.dlp_events_collection
    if coll is None:
        return severity, reasons

    since = now - timedelta(days=30)
    prior_usb = await coll.count_documents(
        {
            "tenant_id": tenant_id,
            "user_id": user_id,
            "dest_class": "usb",
            "timestamp": {"$gte": since},
        }
    )
    if dest_class == "usb" and prior_usb == 0:
        _raise("high", "first_usb_use_30d")

    since_day = now - timedelta(hours=24)
    volume = await coll.count_documents(
        {
            "tenant_id": tenant_id,
            "user_id": user_id,
            "channel": channel,
            "timestamp": {"$gte": since_day},
        }
    )
    if volume >= 20:
        _raise("critical" if sensitivity_class == "Restricted" else "high", "volume_spike_24h")

    if sensitivity_class == "Restricted":
        _raise("critical", "restricted_class")

    return severity, reasons


def apply_boost_to_doc(doc: dict[str, Any], severity: str, reasons: list[str]) -> dict[str, Any]:
    doc["severity"] = severity
    if reasons:
        doc.setdefault("extra", {})
        if isinstance(doc["extra"], dict):
            doc["extra"]["ueba_reasons"] = reasons
    return doc
