"""Expire on-demand RBI sessions when their sidecar TTL elapses."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

from .. import config, database
from ..classifier_io import destroy_rbi_session

logger = logging.getLogger(__name__)


async def reap_expired_rbi_sessions_once() -> int:
    """Destroy active RBI sessions past expires_at. Returns number reaped."""
    coll = database.rbi_sessions_collection
    if coll is None:
        return 0
    now = datetime.now(timezone.utc)
    cur = coll.find({"status": "active", "expires_at": {"$lte": now}}).limit(50)
    rows = await cur.to_list(length=50)
    reaped = 0
    for doc in rows:
        kid = doc.get("rbi_session_id") or doc.get("kasm_id")
        if not kid:
            continue
        try:
            await destroy_rbi_session(str(kid))
        except Exception:
            logger.warning("RBI reaper: destroy hop session failed for %s", kid, exc_info=True)
        res = await coll.update_one(
            {
                "status": "active",
                "$or": [{"rbi_session_id": kid}, {"kasm_id": kid}],
            },
            {
                "$set": {
                    "status": "destroyed",
                    "destroyed_at": now,
                    "destroy_reason": "expired",
                }
            },
        )
        if res.modified_count:
            reaped += 1
            logger.info("RBI reaper: expired session %s", kid)
    return reaped


async def rbi_reaper_task() -> None:
    """Leader-only loop: enforce on-demand RBI session durations."""
    interval = max(10, int(getattr(config, "RBI_REAPER_SECONDS", 30) or 30))
    logger.info("RBI reaper started (interval=%ss)", interval)
    while True:
        if database.shutdown_event is not None and database.shutdown_event.is_set():
            return
        if not database.background_leader:
            return
        try:
            await reap_expired_rbi_sessions_once()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("RBI reaper iteration failed")
        await asyncio.sleep(interval)
