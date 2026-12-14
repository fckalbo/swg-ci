"""Period + boundary → from_ts / to_ts / tz (v1 UI uses rolling only)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .catalog import PERIOD_SECONDS, PERIODS

BOUNDARIES = ("rolling", "calendar")


def resolve_tz(name: str | None) -> timezone:
    raw = (name or "").strip() or "UTC"
    try:
        return ZoneInfo(raw)
    except ZoneInfoNotFoundError:
        return UTC


def compute_window(
    period: str,
    *,
    boundary: str = "rolling",
    now: datetime | None = None,
    tz_name: str | None = None,
) -> dict[str, Any]:
    """Return from_ts, to_ts (unix float), iso strings, tz, boundary, period."""
    p = (period or "").strip().lower()
    if p not in PERIODS:
        raise ValueError(f"invalid_period:{period}")
    b = (boundary or "rolling").strip().lower()
    if b not in BOUNDARIES:
        raise ValueError(f"invalid_boundary:{boundary}")

    tz = resolve_tz(tz_name)
    now_local = (now or datetime.now(UTC)).astimezone(tz)
    to_dt = now_local

    if b == "rolling":
        from_dt = to_dt - timedelta(seconds=PERIOD_SECONDS[p])
    else:
        # Calendar: start of current hour/day/week(Mon)/month/year → now
        if p == "hourly":
            from_dt = to_dt.replace(minute=0, second=0, microsecond=0)
        elif p == "daily":
            from_dt = to_dt.replace(hour=0, minute=0, second=0, microsecond=0)
        elif p == "weekly":
            start = to_dt.replace(hour=0, minute=0, second=0, microsecond=0)
            from_dt = start - timedelta(days=start.weekday())
        elif p == "monthly":
            from_dt = to_dt.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        else:  # yearly
            from_dt = to_dt.replace(month=1, day=1, hour=0, minute=0, second=0, microsecond=0)

    return {
        "period": p,
        "boundary": b,
        "tz": str(tz),
        "from_ts": from_dt.timestamp(),
        "to_ts": to_dt.timestamp(),
        "from_iso": from_dt.isoformat(),
        "to_iso": to_dt.isoformat(),
        "window_seconds": PERIOD_SECONDS[p],
    }


def period_exceeds_retention(period: str, retention_days: int) -> bool:
    """True when the rolling window is longer than traffic retention."""
    p = (period or "").strip().lower()
    if p not in PERIODS:
        return True
    days = PERIOD_SECONDS[p] / 86400.0
    return days > float(max(0, int(retention_days)))
