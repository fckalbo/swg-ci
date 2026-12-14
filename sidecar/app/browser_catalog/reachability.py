"""Active Windows fleet filter and unreachable notification."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from .. import config
from ..util.timezone import utc_aware, utc_now

logger = logging.getLogger(__name__)


def unreachable_seconds() -> int:
    return int(getattr(config, "PILOT_UNREACHABLE_SECONDS", 900) or 900)


def is_windows_os(os_name: Any) -> bool:
    return "windows" in str(os_name or "").lower()


def parse_heartbeat(raw: Any) -> datetime | None:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return utc_aware(raw)
    if isinstance(raw, str):
        try:
            return utc_aware(datetime.fromisoformat(raw.replace("Z", "+00:00")))
        except (TypeError, ValueError):
            return None
    return None


def format_heartbeat_label(raw: Any) -> str:
    dt = parse_heartbeat(raw)
    if dt is None:
        return "never"
    return dt.astimezone(timezone.utc).strftime("%d %b %Y, %H:%M UTC")


def _os_of(doc: dict[str, Any]) -> str:
    telem = doc.get("telemetry") or {}
    return str(doc.get("os") or telem.get("os") or "")


def active_windows_rows(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for doc in docs:
        if str(doc.get("status") or "").lower() != "active":
            continue
        if not is_windows_os(_os_of(doc)):
            continue
        out.append(doc)
    return out


def classify_windows_endpoints(
    docs: list[dict[str, Any]],
    *,
    now: datetime | None = None,
    window_seconds: int | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (reachable, unreachable) among active Windows rows."""
    when = utc_aware(now) or utc_now()
    window = timedelta(seconds=window_seconds if window_seconds is not None else unreachable_seconds())
    reachable: list[dict[str, Any]] = []
    unreachable: list[dict[str, Any]] = []
    for doc in active_windows_rows(docs):
        hb = parse_heartbeat(doc.get("last_heartbeat"))
        if hb is not None and hb >= when - window:
            reachable.append(doc)
        else:
            unreachable.append(doc)
    return reachable, unreachable


def unreachable_detail(rows: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for doc in rows[:8]:
        host = str(doc.get("hostname") or doc.get("device_id") or "?").strip() or "?"
        parts.append(f"{host} (last {format_heartbeat_label(doc.get('last_heartbeat'))})")
    extra = len(rows) - len(parts)
    if extra > 0:
        parts.append(f"+{extra} more")
    return ", ".join(parts) or "unknown"


async def sync_unreachable_notification(tenant_id: str = "global") -> None:
    from ..notifications.service import get_notification_service
    from ..pilot import store as endpoint_store

    raw = await endpoint_store.list_endpoints(tenant_id=tenant_id or "global", skip=0, limit=500)
    _reachable, missing = classify_windows_endpoints(raw)
    svc = get_notification_service()
    if missing:
        await svc.publish(
            "endpoint.unreachable",
            active=True,
            detail=unreachable_detail(missing),
            count=len(missing),
        )
        return
    await svc.publish("endpoint.unreachable", active=False, detail="all_reachable", count=0)
