"""Report schedule persistence (Mongo)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from .. import database
from .catalog import PERIODS, get_report


async def get_schedule(tenant_id: str, report_id: str) -> dict[str, Any] | None:
    coll = getattr(database, "report_schedules_collection", None)
    if coll is None:
        return None
    doc = await coll.find_one({"tenant_id": tenant_id, "report_id": report_id})
    if not doc:
        return None
    doc.pop("_id", None)
    return doc


async def list_schedules(tenant_id: str) -> list[dict[str, Any]]:
    coll = getattr(database, "report_schedules_collection", None)
    if coll is None:
        return []
    out: list[dict[str, Any]] = []
    async for doc in coll.find({"tenant_id": tenant_id}):
        doc.pop("_id", None)
        out.append(doc)
    return out


async def upsert_schedule(
    *,
    tenant_id: str,
    report_id: str,
    enabled: bool,
    cadence: str,
    local_time: str = "08:00",
    weekday: int | None = 0,
    email_enabled: bool = False,
    recipients: list[str] | None = None,
    hourly_email_confirmed: bool = False,
    fmt: str = "csv",
    updated_by: str = "admin",
) -> dict[str, Any]:
    meta = get_report(report_id)
    if not meta:
        raise ValueError("unknown_report")
    cad = (cadence or "").strip().lower()
    if cad not in PERIODS:
        raise ValueError("invalid_cadence")
    # v1: cadence must equal a period allowed for the report
    if cad not in (meta.get("allowed_periods") or PERIODS):
        raise ValueError("cadence_not_allowed")
    fmt_l = (fmt or "csv").strip().lower()
    allowed_fmts = meta.get("formats") or ["csv", "html", "pdf"]
    if fmt_l not in allowed_fmts:
        raise ValueError("format_not_allowed")

    if email_enabled and cad == "hourly" and not hourly_email_confirmed:
        raise ValueError("hourly_email_requires_confirmation")
    # 106: Ops brief never takes hourly email
    if (report_id or "").strip() == "ops_brief" and email_enabled and cad == "hourly":
        raise ValueError("ops_brief_hourly_email_forbidden")

    now = datetime.now(UTC)
    doc = {
        "tenant_id": tenant_id,
        "report_id": report_id,
        "enabled": bool(enabled),
        "cadence": cad,
        "period": cad,  # v1 cadence == period
        "boundary": "rolling",
        "local_time": (local_time or "08:00")[:5],
        "weekday": 0 if weekday is None else int(weekday) % 7,
        "email_enabled": bool(email_enabled),
        "recipients": [str(r).strip() for r in (recipients or []) if str(r).strip()][:20],
        "hourly_email_confirmed": bool(hourly_email_confirmed),
        "updated_at": now,
        "updated_by": updated_by,
        "format": fmt_l,
    }
    coll = getattr(database, "report_schedules_collection", None)
    if coll is not None:
        await coll.update_one(
            {"tenant_id": tenant_id, "report_id": report_id},
            {"$set": doc, "$setOnInsert": {"created_at": now}},
            upsert=True,
        )
    return doc
