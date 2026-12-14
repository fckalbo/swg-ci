"""Traffic verdict + top blocked/RBI sections."""

from __future__ import annotations

from typing import Any

from .. import generators


async def build_verdicts(
    *,
    tenant_id: str,
    from_ts: float,
    to_ts: float,
    retention_days: int,
) -> dict[str, Any]:
    _ = retention_days
    data = await generators._visit_query(tenant_id, from_ts, to_ts)
    counts = data.get("counts") or {}
    if not data.get("available"):
        return {
            "title": "Traffic verdicts",
            "status": "error" if data.get("error") else "empty",
            "reason": data.get("error") or "0 events in window",
            "headers": ["metric", "value"],
            "rows": [["available", False], ["error", data.get("error") or ""]],
            "capped": False,
        }
    total = int(counts.get("total") or 0)
    return {
        "title": "Traffic verdicts",
        "status": "ok" if total else "empty",
        "headers": ["metric", "value"],
        "rows": [
            ["total", total],
            ["allow", counts.get("allow", 0)],
            ["block", counts.get("block", 0)],
            ["rbi", counts.get("rbi", 0)],
        ],
        "capped": False,
    }


async def build_top_blocked(
    *,
    tenant_id: str,
    from_ts: float,
    to_ts: float,
    retention_days: int,
) -> dict[str, Any]:
    _ = retention_days
    data = await generators._visit_query(tenant_id, from_ts, to_ts)
    top = list(data.get("top_blocked") or [])[:25]
    rows = [[host, n] for host, n in top]
    return {
        "title": "Top blocked hosts",
        "status": "ok" if rows else "empty",
        "headers": ["host", "count"],
        "rows": rows or [["note", "0 blocked"]],
        "capped": True,
        "showing": len(rows),
        "cap": 25,
    }
