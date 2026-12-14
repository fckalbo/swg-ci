"""Section 1 — coverage / data window (retention honesty first)."""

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
    _ = tenant_id
    window_days = max(1, int((to_ts - from_ts) / 86400))
    coverage = "full" if window_days <= int(retention_days) else "partial"
    return {
        "title": "Coverage and data window",
        "status": "ok",
        "headers": ["metric", "value"],
        "rows": [
            ["window_from", datetime.fromtimestamp(from_ts, tz=UTC).isoformat()],
            ["window_to", datetime.fromtimestamp(to_ts, tz=UTC).isoformat()],
            ["window_days", window_days],
            ["data_retention_days", retention_days],
            ["coverage", coverage],
            [
                "honesty",
                (
                    "Operational brief for people — not every raw log line, "
                    "not an auditor ZIP, not a SIEM replacement."
                ),
            ],
        ],
        "capped": False,
    }
