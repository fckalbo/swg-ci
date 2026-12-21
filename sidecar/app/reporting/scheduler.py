"""Leader-only report scheduler — fencing via background_leader_value + Mongo claim."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from typing import Any

from .. import config, database
from ..retention_settings import activity_days_for_reads
from . import email_jobs, runner, schedules
from .time_window import period_exceeds_retention

logger = logging.getLogger(__name__)


def _parse_hhmm(value: str) -> tuple[int, int]:
    parts = (value or "08:00").split(":")
    try:
        h = int(parts[0])
        m = int(parts[1]) if len(parts) > 1 else 0
        return max(0, min(23, h)), max(0, min(59, m))
    except ValueError:
        return 8, 0


def _now_in_report_tz(now_utc: datetime) -> datetime:
    """Convert UTC instant to REPORT_TZ wall clock (fixes local_time lie)."""
    tz_name = str(getattr(config, "REPORT_TZ", None) or "UTC").strip() or "UTC"
    try:
        from zoneinfo import ZoneInfo

        return now_utc.astimezone(ZoneInfo(tz_name))
    except Exception:
        return now_utc.astimezone(UTC)


def due_now(sched: dict[str, Any], now: datetime) -> bool:
    """Return True if this minute is a fire time for the schedule (REPORT_TZ local wall)."""
    local = _now_in_report_tz(now if now.tzinfo else now.replace(tzinfo=UTC))
    cadence = str(sched.get("cadence") or "")
    hh, mm = _parse_hhmm(str(sched.get("local_time") or "08:00"))
    if cadence == "hourly":
        return local.minute == 0
    if local.hour != hh or local.minute != mm:
        return False
    if cadence == "daily":
        return True
    if cadence == "weekly":
        return local.weekday() == int(sched.get("weekday") or 0)
    if cadence == "monthly":
        return local.day == 1
    if cadence == "yearly":
        return local.month == 1 and local.day == 1
    return False


def _slot_key(now: datetime) -> str:
    local = _now_in_report_tz(now if now.tzinfo else now.replace(tzinfo=UTC))
    return local.strftime("%Y%m%d%H%M")


async def try_claim_fire(sched: dict[str, Any], slot: str) -> bool:
    """S-12: persistent claim — only one leader fire per tenant/report/slot survives restart."""
    coll = getattr(database, "report_schedules_collection", None)
    if coll is None:
        return True
    tenant = str(sched.get("tenant_id") or "global")
    report_id = str(sched.get("report_id") or "")
    claim = f"{tenant}|{report_id}|{slot}"
    res = await coll.find_one_and_update(
        {
            "tenant_id": tenant,
            "report_id": report_id,
            "enabled": True,
            "$or": [
                {"last_claim_slot": {"$exists": False}},
                {"last_claim_slot": {"$ne": slot}},
                {"last_claim_key": {"$ne": claim}},
            ],
        },
        {
            "$set": {
                "last_claim_slot": slot,
                "last_claim_key": claim,
                "last_fired_at": datetime.now(UTC),
            }
        },
        return_document=False,
    )
    return res is not None


async def _fire(sched: dict[str, Any]) -> None:
    tenant = str(sched.get("tenant_id") or "global")
    report_id = str(sched.get("report_id") or "")
    period = str(sched.get("period") or sched.get("cadence") or "daily")
    retention = await activity_days_for_reads()
    if period_exceeds_retention(period, retention):
        logger.warning(
            "report schedule skipped hard-block report=%s period=%s retention=%s",
            report_id,
            period,
            retention,
        )
        return
    email_on = bool(sched.get("email_enabled"))
    epoch = getattr(database, "background_leader_value", None)
    result = await runner.run_report_job(
        report_id=report_id,
        period=period,
        boundary=str(sched.get("boundary") or "rolling"),
        fmt=str(sched.get("format") or "csv"),
        tenant_id=tenant,
        created_by="scheduler",
        left_network=email_on,
        leader_epoch=str(epoch) if epoch else None,
    )
    if not result.get("ok"):
        logger.warning("scheduled report failed report=%s err=%s", report_id, result.get("error"))
        return
    if email_on and result.get("job_id"):
        mailed = await email_jobs.email_job(
            tenant_id=tenant,
            job_id=str(result["job_id"]),
            recipients=list(sched.get("recipients") or []),
            actor="scheduler",
        )
        if not mailed.get("ok"):
            logger.warning(
                "scheduled report email failed job=%s err=%s",
                result.get("job_id"),
                mailed.get("error"),
            )


async def report_scheduler_task() -> None:
    """Tick once per minute while this worker holds the background leader lock."""
    last_slot: str | None = None
    while True:
        if database.shutdown_event is not None and database.shutdown_event.is_set():
            return
        if not getattr(database, "background_leader", False):
            await asyncio.sleep(5)
            continue
        try:
            now = datetime.now(UTC)
            slot = _slot_key(now)
            if slot != last_slot:
                last_slot = slot
                coll = getattr(database, "report_schedules_collection", None)
                if coll is not None:
                    async for doc in coll.find({"enabled": True}):
                        doc.pop("_id", None)
                        if not due_now(doc, now):
                            continue
                        try:
                            if not await try_claim_fire(doc, slot):
                                continue
                            await _fire(doc)
                        except Exception:
                            logger.exception(
                                "report schedule fire error report=%s",
                                doc.get("report_id"),
                            )
        except Exception:
            logger.exception("report scheduler tick failed")
        await asyncio.sleep(15)
