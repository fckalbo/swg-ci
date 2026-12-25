"""UTC datetime helpers for Mongo-backed fields (naive vs aware safe)."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone


def utc_now() -> datetime:
    """Timezone-aware UTC now."""
    return datetime.now(timezone.utc)


def utc_aware(dt: datetime | None) -> datetime | None:
    """Normalize Mongo/ISO datetimes to aware UTC for comparisons."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_iso_utc(raw: str | None) -> datetime | None:
    """Parse ISO-8601 string to aware UTC (or None)."""
    if not raw or not str(raw).strip():
        return None
    try:
        return utc_aware(datetime.fromisoformat(str(raw).replace("Z", "+00:00")))
    except (ValueError, TypeError):
        return None


# --- W11 slice 4: API times (``w11-backend-shapes-w8-frames.md`` §c). Storage keeps unix ms; the API speaks
# ISO-8601 UTC. Slices 6, 7 and 10 reuse these two.

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_ONE_MS = timedelta(milliseconds=1)
_ISO_WITH_ZONE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?([Zz]|[+-]\d{2}:\d{2})"
)


def ms_to_iso_utc(ms: int) -> str:
    """Unix ms as ``YYYY-MM-DDTHH:MM:SS.mmmZ`` (UTC, millisecond precision, a literal ``Z``).

    Lossless for every ms from year 1 to year 9999 (negative ms are before 1970). Raises ``TypeError`` for a
    value that is not an int (a bool included) and ``ValueError`` outside years 1 to 9999.
    """
    if not isinstance(ms, int) or isinstance(ms, bool):
        raise TypeError("ms must be an int")
    try:
        dt = _EPOCH + timedelta(milliseconds=ms)
    except OverflowError as exc:
        raise ValueError("ms outside years 1 to 9999") from exc
    return (
        f"{dt.year:04d}-{dt.month:02d}-{dt.day:02d}T{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}"
        f".{dt.microsecond // 1000:03d}Z"
    )


def iso_utc_to_ms(text: str) -> int:
    """``YYYY-MM-DDTHH:MM:SS[.fraction]`` with ``Z`` (or ``z``) or an explicit ``+HH:MM`` / ``-HH:MM``, as unix ms.

    Digits past the millisecond are truncated, not rounded. A naive time (no zone, ambiguous), any other form
    (a date alone, a space for ``T``, ``+0530``, spaces around), an invalid date or time, or a value that is
    not a string raises ``ValueError``.
    """
    if not isinstance(text, str):
        raise ValueError("not a string")
    m = _ISO_WITH_ZONE.fullmatch(text)
    if m is None:
        raise ValueError("not an ISO-8601 time with Z or an offset")
    year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
    millis = int((m.group(7) or "0")[:3].ljust(3, "0"))
    zone = m.group(8)
    if zone in ("Z", "z"):
        tz = timezone.utc
    else:
        hh, mm = int(zone[1:3]), int(zone[4:6])
        if hh > 23 or mm > 59:
            raise ValueError("offset out of range")
        offset = timedelta(hours=hh, minutes=mm)
        tz = timezone(offset if zone[0] == "+" else -offset)
    try:
        dt = datetime(year, month, day, hour, minute, second, millis * 1000, tzinfo=tz)
    except ValueError as exc:
        raise ValueError("not a valid date or time") from exc
    return (dt - _EPOCH) // _ONE_MS
