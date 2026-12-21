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


# Retry sooner than the daily run when the saved retention value could not be read.
_UNREADABLE_RETRY_SECONDS = 600


async def traffic_janitor_task() -> None:
    """Delete classify audit documents older than the Activity retention in force.

    BE-02: the day count is read before each run from Settings > Retention (Redis overlay over
    ``TRAFFIC_RETENTION_DAYS``), so a value saved through any worker, or before a restart, is
    the one used. When it cannot be read, nothing is deleted: the install value may be shorter
    than what the admin chose to keep. Each run also puts the saved sign-in log value on its TTL
    index, in case the save could not, and retries an evidence expiry rule that failed or changed.
    """
    from .. import retention_settings

    logger.info("Traffic janitor task started (install retention=%s days)", config.TRAFFIC_RETENTION_DAYS)
    while True:
        if not database.background_leader:
            logger.info("Traffic janitor exiting (leadership lost)")
            break
        sleep_s = 86400
        try:
            try:
                days = max(1, int(await retention_settings.effective_days("activity")))
            except Exception as exc:  # noqa: BLE001 - never delete on a value we could not read
                logger.error(
                    "Traffic janitor skipped: the Activity retention in force cannot be read (%s); "
                    "nothing deleted, retry in %s s",
                    type(exc).__name__,
                    _UNREADABLE_RETRY_SECONDS,
                )
                sleep_s = _UNREADABLE_RETRY_SECONDS
            else:
                cutoff = datetime.now(timezone.utc) - timedelta(days=days)
                deleted = await _delete_older_than_batched(cutoff)
                if deleted:
                    logger.info(
                        "Traffic janitor deleted %s request docs older than %s (%s days, batched)",
                        deleted,
                        cutoff.isoformat(),
                        days,
                    )
                await retention_settings.reconcile_auth_log_ttl()
                try:
                    from ..dlp.evidence_store import retry_lifecycle_if_needed

                    await retry_lifecycle_if_needed()  # evidence expiry rule that failed or changed
                except Exception:  # noqa: BLE001
                    logger.warning("Evidence expiry rule retry failed", exc_info=True)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.error("Traffic janitor failed: %s", exc, exc_info=True)
        if not await database.sleep_with_leader_check(sleep_s):
            logger.info("Traffic janitor exiting during sleep (leadership lost)")
            break
