"""Leader job: raise/resolve ``system.selftest_failed`` from the mounted last report."""

from __future__ import annotations

import asyncio
import logging

from .. import config, database
from ..async_runtime import run_blocking
from ..notifications.service import get_notification_service
from .store import read_last_report, report_failure_count, report_has_failures

logger = logging.getLogger(__name__)

_last_active: bool | None = None


async def reconcile_selftest_notification_once() -> None:
    """Publish or clear the catalog event when fail count changes (or on first read)."""
    global _last_active
    report = await run_blocking(read_last_report, config.SELFTEST_LAST_JSON)
    active = bool(report and report_has_failures(report))
    if _last_active is None and not active:
        _last_active = False
        return
    if active == _last_active:
        return
    _last_active = active
    svc = get_notification_service()
    fields: dict = {}
    if report:
        fields["fail_count"] = report_failure_count(report)
        fields["layout"] = str(report.get("layout") or "")
    try:
        await svc.publish(
            "system.selftest_failed",
            active=active,
            **fields,
        )
    except Exception:
        logger.warning("selftest notification publish failed", exc_info=True)


async def selftest_notification_task() -> None:
    """Poll ``last.json`` on the background leader."""
    interval = max(30, int(getattr(config, "SELFTEST_NOTIFY_INTERVAL_SECONDS", 120) or 120))
    logger.info("Self-test inbox sync started (interval=%ss)", interval)
    while True:
        if database.shutdown_event is not None and database.shutdown_event.is_set():
            return
        if not database.background_leader:
            return
        try:
            await reconcile_selftest_notification_once()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("selftest notification reconcile failed", exc_info=True)
        await asyncio.sleep(interval)
