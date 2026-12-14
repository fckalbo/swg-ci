"""Leader-only Mongo traffic retention janitor."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone

from .. import config, database

logger = logging.getLogger(__name__)


async def _delete_older_than_batched(cutoff: datetime) -> int:
    """Delete request docs older than ``cutoff`` in bounded batches."""
    coll = database.mongo_collection
    if coll is None:
        return 0

    batch_size = max(1, int(config.TRAFFIC_JANITOR_BATCH_SIZE))
    pause_s = max(0.0, float(config.TRAFFIC_JANITOR_BATCH_PAUSE_SECONDS))
    total_deleted = 0
    filt = {"timestamp": {"$lt": cutoff}}

    while True:
        cursor = coll.find(filt, {"_id": 1}).limit(batch_size)
        ids: list = []
        async for doc in cursor:
            ids.append(doc["_id"])
        if not ids:
            break
        result = await coll.delete_many({"_id": {"$in": ids}})
        n = int(getattr(result, "deleted_count", 0) or 0)
        total_deleted += n
        if n < batch_size:
            break
        if pause_s > 0:
            await asyncio.sleep(pause_s)

    return total_deleted


async def traffic_janitor_task() -> None:
    """Delete classify audit documents older than TRAFFIC_RETENTION_DAYS."""
    logger.info("Traffic janitor task started (retention=%s days)", config.TRAFFIC_RETENTION_DAYS)
    while True:
        if not database.background_leader:
            logger.info("Traffic janitor exiting (leadership lost)")
            break
        try:
            days = max(1, int(config.TRAFFIC_RETENTION_DAYS))
            cutoff = datetime.now(timezone.utc) - timedelta(days=days)
            deleted = await _delete_older_than_batched(cutoff)
            if deleted:
                logger.info(
                    "Traffic janitor deleted %s request docs older than %s (batched)",
                    deleted,
                    cutoff.isoformat(),
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.error("Traffic janitor failed: %s", exc, exc_info=True)
        if not await database.sleep_with_leader_check(86400):
            logger.info("Traffic janitor exiting during sleep (leadership lost)")
            break
