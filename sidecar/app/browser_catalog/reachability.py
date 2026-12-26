"""Active Windows fleet filter (browser deploy) and the Windows + Linux unreachable notification."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from .. import config, database
from ..util.timezone import utc_aware, utc_now

logger = logging.getLogger(__name__)

# W7-LINUX round 3: the leader job (``endpoint_reachability_task``) and the full-fleet read.
REACHABILITY_LOOP_SECONDS = 60
REACHABILITY_PASS_TIMEOUT_SECONDS = 20
REACHABILITY_TENANT = "global"
SYNC_BATCH = 500
# Same bound as one Computers list request (pilot/admin_routes._FLEET_SCAN_MAX).
SYNC_MAX_ROWS = 20000


def unreachable_seconds() -> int:
    return int(getattr(config, "PILOT_UNREACHABLE_SECONDS", 900) or 900)


def is_windows_os(os_name: Any) -> bool:
    return "windows" in str(os_name or "").lower()


def is_linux_os(os_name: Any) -> bool:
    return "linux" in str(os_name or "").lower()


def is_alert_os(os_name: Any) -> bool:
    """W7-LINUX row 7: a silent Windows or Linux PC raises ``endpoint.unreachable``.

    macOS and an unknown OS do not: no agent ships for them, so silence says nothing.
    """
    return is_windows_os(os_name) or is_linux_os(os_name)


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


def _active_rows(docs: list[dict[str, Any]], os_ok: Callable[[Any], bool]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for doc in docs:
        if str(doc.get("status") or "").lower() != "active":
            continue
        if not os_ok(_os_of(doc)):
            continue
        out.append(doc)
    return out


def active_windows_rows(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return _active_rows(docs, is_windows_os)


def classify_windows_endpoints(
    docs: list[dict[str, Any]],
    *,
    now: datetime | None = None,
    window_seconds: int | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (reachable, unreachable) among active Windows rows."""
    return _split_by_heartbeat(active_windows_rows(docs), now=now, window_seconds=window_seconds)


def classify_agent_endpoints(
    docs: list[dict[str, Any]],
    *,
    now: datetime | None = None,
    window_seconds: int | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (reachable, unreachable) among active Windows and Linux rows (the alert set)."""
    return _split_by_heartbeat(_active_rows(docs, is_alert_os), now=now, window_seconds=window_seconds)


def _split_by_heartbeat(
    rows: list[dict[str, Any]],
    *,
    now: datetime | None,
    window_seconds: int | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    when = utc_aware(now) or utc_now()
    window = timedelta(seconds=window_seconds if window_seconds is not None else unreachable_seconds())
    reachable: list[dict[str, Any]] = []
    unreachable: list[dict[str, Any]] = []
    for doc in rows:
        hb = parse_heartbeat(doc.get("last_heartbeat"))
        if hb is not None and hb >= when - window:
            reachable.append(doc)
        else:
            unreachable.append(doc)
    return reachable, unreachable


def _os_name(doc: dict[str, Any]) -> str:
    """W7-LINUX round 2: the alert text is OS-neutral, so each PC's OS is named in the detail."""
    os_name = _os_of(doc)
    if is_windows_os(os_name):
        return "Windows"
    if is_linux_os(os_name):
        return "Linux"
    return "unknown OS"


def unreachable_detail(rows: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for doc in rows[:8]:
        host = str(doc.get("hostname") or doc.get("device_id") or "?").strip() or "?"
        parts.append(f"{host} ({_os_name(doc)}, last {format_heartbeat_label(doc.get('last_heartbeat'))})")
    extra = len(rows) - len(parts)
    if extra > 0:
        parts.append(f"+{extra} more")
    return ", ".join(parts) or "unknown"


async def _all_endpoints(tenant_id: str) -> list[dict[str, Any]]:
    """Every PC of the tenant, ``SYNC_BATCH`` at a time (no 500 cap), each device once.

    Rows are ordered by last heartbeat: a heartbeat between two reads moves a PC to the front and
    pushes the others one place down, so a row can be read twice (counted once here). The PC that
    moved has just reported, so it is reachable; missing it changes nothing.
    """
    from ..pilot import store as endpoint_store

    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    skip = 0
    while skip < SYNC_MAX_ROWS:
        batch = await endpoint_store.list_endpoints(tenant_id=tenant_id, skip=skip, limit=SYNC_BATCH)
        for doc in batch:
            device_id = str(doc.get("device_id") or "")
            if device_id and device_id in seen:
                continue
            if device_id:
                seen.add(device_id)
            rows.append(doc)
        if len(batch) < SYNC_BATCH:
            return rows
        skip += SYNC_BATCH
    logger.warning("endpoint reachability: stopped after %d PCs", SYNC_MAX_ROWS)
    return rows


async def sync_unreachable_notification(tenant_id: str = "global") -> None:
    from ..notifications.service import get_notification_service

    raw = await _all_endpoints(tenant_id or "global")
    _reachable, missing = classify_agent_endpoints(raw)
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


async def endpoint_reachability_task() -> None:
    """Leader-only job (``main._LEADER_BACKGROUND_TASK_NAMES``, cancelled on demotion).

    Refreshes ``endpoint.unreachable`` every ``REACHABILITY_LOOP_SECONDS`` so a silent PC raises
    the alert, and a recovered one clears it, without anyone opening a page. Each pass is bounded
    by ``REACHABILITY_PASS_TIMEOUT_SECONDS``; a failing or slow pass is logged and the loop goes on.
    Publishing the same state again changes nothing (gauge and banner set, inbox upsert keeps its
    state and count). The heartbeat refresh in ``pilot/routes.py`` stays until this is proven live.
    """
    if not database.background_leader:
        return
    while True:
        if database.shutdown_event is not None and database.shutdown_event.is_set():
            return
        try:
            await asyncio.wait_for(
                sync_unreachable_notification(REACHABILITY_TENANT),
                timeout=REACHABILITY_PASS_TIMEOUT_SECONDS,
            )
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - one bad pass (Mongo down, timeout) must not end the job
            logger.warning("endpoint reachability pass failed", exc_info=True)
        await asyncio.sleep(REACHABILITY_LOOP_SECONDS)
