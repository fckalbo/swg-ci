"""Leader-only scheduled intel sync (OPS-06, broken hunt 2026-12-21).

The phishing check and the email-link check read ``ioc:*`` keys that expire
``THREAT_FEED_BLOCK_TTL_SECONDS`` (48 h) after they are written, and only ``service.refresh()``
writes them. Before this task only a manual Sync now called it, so the lists went dark two days
after the last click. This task runs the same sync on the background leader: every
``THREAT_FEED_INTERVAL_SECONDS`` with jitter, and after a failure it retries sooner, backing off.
``refresh()`` also runs the legacy ``threat:*`` ingestion, so this replaces the old hourly
threat-feed loop (one schedule, not two fetches of the same feeds).
"""

from __future__ import annotations

import logging
import random
from collections.abc import Callable

from .. import config, database
from . import service

logger = logging.getLogger(__name__)

_JITTER = 0.10
_FIRST_SYNC_MAX_DELAY = 60.0


def _interval_seconds() -> float:
    """Configured interval, kept well inside the IOC lifetime so the lists cannot lapse."""
    interval = max(60, int(config.THREAT_FEED_INTERVAL_SECONDS))
    ttl = int(config.THREAT_FEED_BLOCK_TTL_SECONDS)
    ceiling = max(60, ttl // 4)
    if interval > ceiling:
        logger.warning(
            "THREAT_FEED_INTERVAL_SECONDS=%s would let intel lists (TTL %ss) expire: syncing every %ss",
            interval,
            ttl,
            ceiling,
        )
        interval = ceiling
    return float(interval)


def next_delay(failures: int, *, rand: Callable[[], float] = random.random) -> float:
    """Seconds to the next sync: the interval after a success; after ``failures`` failures in a row
    the retry delay doubled ``failures - 1`` times, capped at the interval. Plus up to 10 % jitter."""
    interval = _interval_seconds()
    if failures <= 0:
        base = interval
    else:
        retry = max(1, int(getattr(config, "INTEL_SYNC_RETRY_SECONDS", 300)))
        base = min(interval, float(retry) * (2 ** min(failures - 1, 20)))
    return base + base * _JITTER * rand()


async def _sync_once() -> bool:
    """One sync. True only when it brought lists: an empty fetch is a failure (feeds down)."""
    try:
        result = await service.refresh()
    except Exception:
        logger.warning("Scheduled intel sync failed", exc_info=True)
        return False
    if result.get("ok") and int(result.get("urls") or 0) > 0:
        return True
    logger.warning(
        "Scheduled intel sync brought no lists (reason=%s errors=%s)",
        result.get("reason"),
        (result.get("errors") or [])[:5],
    )
    return False


async def intel_sync_task(*, rand: Callable[[], float] = random.random) -> None:
    """Run ``service.refresh()`` on a schedule while this worker is the background leader."""
    if not database.background_leader:
        return
    logger.info("Intel sync task started (interval %ss)", int(_interval_seconds()))
    try:
        await service.publish_last_sync_from_store()
    except Exception:
        logger.warning("Could not publish the stored intel sync time", exc_info=True)
    failures = 0
    delay = min(_FIRST_SYNC_MAX_DELAY, _interval_seconds() * _JITTER) * rand()
    while True:
        if not await database.sleep_with_leader_check(delay):
            logger.info("Intel sync task exiting (leadership lost)")
            return
        failures = 0 if await _sync_once() else failures + 1
        delay = next_delay(failures, rand=rand)
