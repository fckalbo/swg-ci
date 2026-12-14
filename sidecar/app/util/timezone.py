"""UTC datetime helpers for Mongo-backed fields (naive vs aware safe)."""

from __future__ import annotations

from datetime import datetime, timezone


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
