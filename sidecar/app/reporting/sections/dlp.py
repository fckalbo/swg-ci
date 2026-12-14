"""DLP detections section — detect-and-alert honesty."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

from ... import config, database


async def build(
    *,
    tenant_id: str,
    from_ts: float,
    to_ts: float,
    retention_days: int,
) -> dict[str, Any]:
    _ = retention_days
    scan_path = "tap_stream" if getattr(config, "DLP_TAP_REDIS_STREAM", False) else "inline"
    coll = getattr(database, "dlp_events_collection", None)
    channels: Counter[str] = Counter()
    events: list[list[Any]] = []
    total = 0
    if coll is not None:
        q = {
            "tenant_id": tenant_id,
            "created_at": {
                "$gte": datetime.fromtimestamp(from_ts, tz=UTC),
                "$lte": datetime.fromtimestamp(to_ts, tz=UTC),
            },
        }
        try:
            cursor = coll.find(q).sort("created_at", -1).limit(100)
            async for doc in cursor:
                total += 1
                ch = str(doc.get("channel") or doc.get("source") or "web").lower()
                channels[ch] += 1
                if len(events) < 100:
                    events.append(
                        [
                            doc.get("created_at") or doc.get("timestamp") or "",
                            doc.get("user") or doc.get("username") or "",
                            ch,
                            doc.get("rule_id") or doc.get("pattern") or "",
                            doc.get("scan_path") or scan_path,
                        ]
                    )
        except Exception as exc:  # noqa: BLE001
            return {
                "title": "DLP detections",
                "status": "error",
                "reason": str(exc)[:160],
                "headers": ["metric", "value"],
                "rows": [["error", str(exc)[:160]]],
            }
    summary = [
        ["scan_path", scan_path],
        ["wording", "detected_alerted" if scan_path == "tap_stream" else "action_per_event"],
        ["total_events", total],
        *[ [f"channel:{c}", n] for c, n in channels.most_common(10) ],
    ]
    return {
        "title": "DLP detections",
        "status": "ok" if total else "empty",
        "headers": ["metric", "value"],
        "rows": summary,
        "extra_headers": ["ts", "user", "channel", "rule", "scan_path"],
        "extra_rows": events,
        "capped": True,
        "showing": len(events),
        "cap": 100,
        "honesty": (
            f"scan_path={scan_path}. "
            + (
                "Detected/alerted — never claims prevented."
                if scan_path == "tap_stream"
                else "Per-event action; not Forcepoint-class prevent."
            )
        ),
    }
