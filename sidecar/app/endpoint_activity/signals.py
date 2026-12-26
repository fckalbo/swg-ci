"""Endpoint activity failures that are never silent (W7 rule 7; RULING (CTO) W7 RULE 7 SELF-CHECK).

- **Wipe pending (P1):** a deletion an off asked for (box off, group off, install flag 0) that cannot be done yet
  (switch store or activity store down) stays pending in this process and is retried every 30 s
  (``off_paths.RETRY_SECONDS``). The Service status row says how many and since when; past ``GRACE_SECONDS`` it is
  ``fail`` and the sidecar opens the bell row ``endpoint_activity:wipe_overdue`` (once per event; cleared when the
  wipe is done), with no Prometheus needed (RULING (CTO) W7 WIPE ALERT PATH, option A: the Community boxes run
  the Lite layout, whose Prometheus does not load the rule). The gauge
  ``swg_endpoint_activity_wipe_pending_oldest_seconds`` (0 when nothing is pending) feeds
  ``EndpointActivityWipePending`` (monitoring/prometheus/alert-rules-w7-activity.yml, ``for:`` the grace) on the
  HA layout; Alertmanager pages it, and it is kept out of the bell (``inbox.SIDECAR_BELL_ALERTS``): one row.
- **Trail row lost (P2):** rows deleted, but neither the admin trail nor the late-row file could take its trail row.
- **Retention drop failing (P2):** the ``occurred_at_box`` expiry index could not be moved to the saved retention
  (or the saved value could not be read), so rows older than the retention are not dropped as asked.
  Cleared by the next start or save that applies it.

The last two each move a counter and open a bell row (one family, category ``system``). State is per process:
every sidecar worker keeps its own pending deletions; the gauge is the oldest across live workers.
Counts and type names only: no SID, person, path or exception text.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timezone
from typing import Any

from prometheus_client import Counter, Gauge

logger = logging.getLogger(__name__)

# 20 retries at 30 s. The rule's ``for:`` is the same number (test_w7_activity_rule7.py pins both).
GRACE_SECONDS = 600
_BELL_TIMEOUT_S = 5.0
_SWITCH_READ_TIMEOUT_S = 2.0

TRAIL_LOST_KEY = "endpoint_activity:trail_lost"
TRAIL_LOST_NAME = "endpoint_activity.trail_lost"
RETENTION_KEY = "endpoint_activity:retention_failing"
RETENTION_NAME = "endpoint_activity.retention_failing"
WIPE_OVERDUE_KEY = "endpoint_activity:wipe_overdue"
WIPE_OVERDUE_NAME = "endpoint_activity.wipe_overdue"
ALERT_NAME = "EndpointActivityWipePending"

wipe_pending_oldest_seconds = Gauge(
    "swg_endpoint_activity_wipe_pending_oldest_seconds",
    "Age in seconds of the oldest endpoint activity deletion still pending in this process (0 when none)",
    multiprocess_mode="livemax",
)
trail_lost_total = Counter(
    "swg_endpoint_activity_trail_lost_total",
    "Endpoint activity deletions done with no trail row kept (admin trail and late-row file both down)",
)
retention_drop_failures_total = Counter(
    "swg_endpoint_activity_retention_drop_failures_total",
    "Times the endpoint activity retention could not be applied (expiry index not moved, or value unreadable)",
)

# reason -> (state, plain words). ``state``: ok | off | warn | fail. ``status`` follows the Service status vocabulary.
REASONS: dict[str, tuple[str, str]] = {
    "wipe_overdue": (
        "fail",
        "Rows an admin turned off are still stored: their deletion has waited more than 10 minutes. The database "
        "or the switch store does not answer; the appliance retries by itself every 30 seconds.",
    ),
    "wipe_pending": (
        "warn",
        "Rows an admin turned off are waiting to be deleted (the database or the switch store does not answer). "
        "The appliance retries by itself every 30 seconds.",
    ),
    "trail_lost": (
        "warn",
        "Rows were deleted as asked, but no admin trail row could be kept for the deletion.",
    ),
    "retention_failing": (
        "warn",
        "The endpoint activity retention could not be applied: rows older than it are not deleted on time.",
    ),
    "off_install": (
        "off",
        "Endpoint activity is off on this box (installed with it off): nothing is collected and nothing waits "
        "to be deleted.",
    ),
    "off_box": (
        "off",
        "Endpoint activity is switched off on this box: nothing is collected and nothing waits to be deleted.",
    ),
    "ok": ("ok", "Nothing waits to be deleted, no trail row was lost and the retention is applied."),
}
_STATUS = {"ok": "healthy", "off": "not_configured", "warn": "unhealthy", "fail": "unhealthy"}
HONESTY = (
    "Counted by the sidecar process that answered this page; each process opens the bell row for its own "
    f"overdue wipe, and on HA the {ALERT_NAME} alert covers every process. Optional sensor: never gates the proxy."
)

_trail_lost = 0
_trail_lost_at: str | None = None
_retention_failures = 0
_retention_failed_at: str | None = None
_retention_failing = False
_wipe_bell_open = False  # this process opened the wipe_overdue row and has not cleared it yet


def now() -> float:
    """The clock pending ages are measured on (monotonic; tests move it)."""
    return time.monotonic()


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def reset() -> None:
    """Fresh per-process state (tests)."""
    global _trail_lost, _trail_lost_at, _retention_failures, _retention_failed_at, _retention_failing
    global _wipe_bell_open
    _trail_lost, _trail_lost_at = 0, None
    _retention_failures, _retention_failed_at, _retention_failing = 0, None, False
    _wipe_bell_open = False
    wipe_pending_oldest_seconds.set(0)


def _pending() -> tuple[int, float]:
    """``(deletions pending in this process, age in seconds of the oldest)``."""
    from . import off_paths

    since = off_paths.pending_since()
    if not since:
        return 0, 0.0
    return len(since), max(0.0, now() - min(since))


def refresh_gauge() -> None:
    """Pending: the oldest age, at least 1 s (so the rule's ``> 0`` holds from the start). None pending: 0."""
    try:
        count, oldest = _pending()
        wipe_pending_oldest_seconds.set(max(1.0, oldest) if count else 0.0)
    except Exception as exc:  # noqa: BLE001 - a gauge must never fail a deletion path; said loudly
        logger.error("endpoint activity pending-deletion gauge not updated: %s", type(exc).__name__)


async def _bell(key: str, *, name: str | None = None, summary: str = "", labels: dict | None = None,
                link: str = "", severity: str = "warning") -> bool:
    """Open (``name`` given) or resolve one bell row, within ``_BELL_TIMEOUT_S``; ``True`` when written. A bell that
    cannot be written is logged; the counter and the Service status row still say it."""
    from ..notifications import inbox

    try:
        if name is None:
            await asyncio.wait_for(inbox.resolve(key), timeout=_BELL_TIMEOUT_S)
        else:
            await asyncio.wait_for(
                inbox.upsert_firing(key, source="endpoint_activity", name=name, severity=severity,
                                    summary=summary, labels=labels or {}, link=link),
                timeout=_BELL_TIMEOUT_S,
            )
    except Exception as exc:  # noqa: BLE001 - the bell store (Mongo) down or slow
        logger.warning("endpoint activity bell row not written: %s", type(exc).__name__)
        return False
    return True


async def wipe_progress(*, at_start: bool = False) -> None:
    """After every retry tick (and at start): a wipe pending past ``GRACE_SECONDS`` opens the bell row once; none
    pending any more clears it. A write that failed is tried again on the next tick (``wipe_bell_unsettled``
    keeps the retry loop running). At start, with nothing pending, a row an earlier process left open clears."""
    global _wipe_bell_open
    count, oldest = _pending()
    if count and oldest >= GRACE_SECONDS:
        if not _wipe_bell_open:
            _wipe_bell_open = await _bell(
                WIPE_OVERDUE_KEY,
                name=WIPE_OVERDUE_NAME,
                severity="critical",
                summary=f"{count} endpoint activity {'deletion has' if count == 1 else 'deletions have'} waited "
                        "more than 10 minutes: the rows an admin turned off are still stored.",
                labels={"pending": str(count)},
                link="/health",
            )
    elif not count and (_wipe_bell_open or at_start):
        _wipe_bell_open = not await _bell(WIPE_OVERDUE_KEY)


def wipe_bell_unsettled() -> bool:
    """The wipe row is open (or its clearing failed) while nothing is pending: the retry loop must run once more."""
    return _wipe_bell_open


async def trail_row_lost(rows: int) -> None:
    """Rows were deleted and no trail row could be kept. Never cleared by itself: an admin closes the bell row."""
    global _trail_lost, _trail_lost_at
    _trail_lost += 1
    _trail_lost_at = _iso_now()
    trail_lost_total.inc()
    n = int(rows)
    await _bell(
        TRAIL_LOST_KEY,
        name=TRAIL_LOST_NAME,
        summary=f"{n} endpoint activity {'row was' if n == 1 else 'rows were'} deleted with no admin trail row.",
        labels={"rows": str(n)},
        link="/health",
    )


async def retention_drop_failed(reason: str) -> None:
    """The retention could not be applied (``reason``: ``index_not_moved`` | ``retention_unreadable``)."""
    global _retention_failures, _retention_failed_at, _retention_failing
    _retention_failures += 1
    _retention_failed_at = _iso_now()
    _retention_failing = True
    retention_drop_failures_total.inc()
    await _bell(
        RETENTION_KEY,
        name=RETENTION_NAME,
        summary="The endpoint activity retention could not be applied: rows older than it are not deleted on time.",
        labels={"reason": str(reason)},
        link="/settings/retention",
    )


async def retention_drop_applied() -> None:
    """The expiry index follows the saved retention: the bell row clears (also one left by an earlier process)."""
    global _retention_failing
    _retention_failing = False
    await _bell(RETENTION_KEY)


async def _box_on() -> bool | None:
    """The box switch of this appliance's tenant; ``None`` when the switch store cannot tell."""
    from .. import endpoint_switches
    from . import policy

    try:
        doc = await asyncio.wait_for(endpoint_switches.read_document("global", strict=True),
                                     timeout=_SWITCH_READ_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001 - unknown: never called off
        logger.info("endpoint activity box switch unreadable for the service status row: %s", type(exc).__name__)
        return None
    raw = (doc or {}).get(policy.KEY)
    return policy.parse_settings(raw if isinstance(raw, dict) else None).box_on


async def health_row() -> dict[str, Any]:
    """The ``endpoint_activity`` row of ``dashboard_system_health`` (group ``sensor``)."""
    from . import policy

    refresh_gauge()
    count, oldest = _pending()
    if count and oldest >= GRACE_SECONDS:
        reason = "wipe_overdue"
    elif count:
        reason = "wipe_pending"
    elif _trail_lost:
        reason = "trail_lost"  # a lost row stays lost: until this process restarts
    elif _retention_failing:
        reason = "retention_failing"
    elif not policy.install_allowed():
        reason = "off_install"
    else:
        reason = "off_box" if await _box_on() is False else "ok"
    state, detail = REASONS[reason]
    return {
        "name": "Endpoint activity",
        "id": "endpoint_activity",
        "group": "sensor",
        "status": _STATUS[state],
        "state": state,
        "reason": reason,
        "latency_ms": 0.0,
        "detail": detail,
        "wipe_pending": count,
        "wipe_oldest_pending_seconds": int(oldest),
        "grace_seconds": GRACE_SECONDS,
        "trail_lost_total": _trail_lost,
        "trail_lost_last_at": _trail_lost_at,
        "retention_drop_failures_total": _retention_failures,
        "retention_drop_last_failure_at": _retention_failed_at,
        "honesty": HONESTY,
    }
