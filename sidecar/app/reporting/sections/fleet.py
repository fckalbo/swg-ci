"""Fleet readiness snapshot section."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any


async def build(
    *,
    tenant_id: str,
    from_ts: float,
    to_ts: float,
    retention_days: int,
) -> dict[str, Any]:
    _ = (from_ts, to_ts, retention_days)
    items: list[dict[str, Any]] = []
    try:
        from ...pilot import store as pilot_store

        items = await pilot_store.list_endpoints(tenant_id=tenant_id, status="live")
    except Exception:
        items = []
    now = datetime.now(UTC)
    stale = 0
    for row in items:
        hb = row.get("last_heartbeat")
        if isinstance(hb, datetime):
            if (now - hb.astimezone(UTC)).total_seconds() > 1800:
                stale += 1
        else:
            stale += 1
    return {
        "title": "Fleet readiness",
        "status": "ok" if items else "empty",
        "headers": ["metric", "value"],
        "rows": [
            ["snapshot_at", now.isoformat()],
            ["enrolled_live", len(items)],
            ["stale_heartbeats", stale],
            ["point_in_time", True],
        ],
        "capped": False,
    }
