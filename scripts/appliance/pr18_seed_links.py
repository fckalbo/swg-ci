#!/usr/bin/env python3
"""ForceCommand-safe helper: seed DLP+RBI links for a trace (run via docker exec)."""
from __future__ import annotations

import asyncio
import os
import sys
from datetime import datetime, timedelta, timezone


async def main() -> None:
    from app import database
    from app.correlation import store
    from app.dlp import cases as dlp_cases

    trace = os.environ.get("TRACE") or (sys.argv[1] if len(sys.argv) > 1 else "")
    host = os.environ.get("HOST") or (sys.argv[2] if len(sys.argv) > 2 else "chatgpt.com")
    if not trace:
        raise SystemExit("TRACE required")
    await database.init_mongo()
    tenant = "global"
    now = datetime.now(timezone.utc)
    print("FACT start", trace, host, flush=True)
    ins = await database.dlp_events_collection.insert_one(
        {
            "tenant_id": tenant,
            "correlation_id": trace,
            "user_id": "CORP\\Administrator",
            "device_id": "WIN11-01",
            "dest_host": host,
            "triggered_rule": "pr18-test",
            "risk_action": "alert",
            "scan_path": "tap_stream",
            "timestamp": now,
        }
    )
    eid = str(ins.inserted_id)
    print("FACT dlp_event", eid, flush=True)
    await dlp_cases.upsert_case(
        tenant_id=tenant,
        correlation_id=trace,
        event_id=eid,
        case_status="assigned",
        assignee="soc@lab",
        notes="PR18 verify workflow",
    )
    await store.upsert_from_event(
        {
            "kind": "dlp.violation",
            "tenant_id": tenant,
            "trace_id": trace,
            "person": "CORP\\Administrator",
            "device_id": "WIN11-01",
            "host": host,
            "dlp_event_id": eid,
            "summary": "PR18 DLP linked",
            "source_type": "live",
            "ts": now.timestamp(),
        }
    )
    kid = f"pr18-goblin-{trace[-8:]}"
    await database.rbi_sessions_collection.update_one(
        {"rbi_session_id": kid},
        {
            "$set": {
                "rbi_session_id": kid,
                "connect_url": "https://192.168.122.79:4443/#/connect/goblin/pr18",
                "target_url": f"https://{host}/",
                "requester_user_id": "CORP\\Administrator",
                "tenant_id": tenant,
                "purpose": "saas_rbi",
                "status": "active",
                "created_at": now,
                "expires_at": now + timedelta(hours=1),
            }
        },
        upsert=True,
    )
    await store.upsert_from_event(
        {
            "kind": "proxy.rbi",
            "tenant_id": tenant,
            "trace_id": trace,
            "person": "CORP\\Administrator",
            "host": host,
            "summary": "PR18 RBI linked",
            "source_type": "live",
            "extra": {
                "rbi_session_id": kid,
                "connect_url": "https://192.168.122.79:4443/#/connect/goblin/pr18",
            },
            "ts": now.timestamp(),
        }
    )
    print("OK", trace, kid, flush=True)


if __name__ == "__main__":
    asyncio.run(main())
