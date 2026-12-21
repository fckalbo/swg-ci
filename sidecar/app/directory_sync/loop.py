"""Periodic AD reconcile on the sidecar background-leader loop (no new container).

P5: applies AD changes (snapshot + access recompile) every DIRECTORY_DRIFT_CHECK_SECONDS unless
DIRECTORY_AUTO_SYNC=0, in which case it only reports drift as before.
"""

from __future__ import annotations

import asyncio
import logging
from contextlib import suppress

from .. import config, database
from . import service

logger = logging.getLogger(__name__)


async def directory_drift_task() -> None:
    """Sleep, then reconcile the saved inventory with live AD under the selected OUs.

    LABA-11: the directory reachability check (``reachability.py``, one TCP connect a minute) runs
    beside it on the same leader, and stops with it on demotion or shutdown.
    """
    from . import reachability

    reach = asyncio.create_task(reachability.reachability_loop(), name="directory_reachability")
    try:
        await _directory_drift_loop()
    finally:
        reach.cancel()
        with suppress(asyncio.CancelledError):
            await reach


async def _directory_drift_loop() -> None:
    interval = max(60, int(getattr(config, "DIRECTORY_DRIFT_CHECK_SECONDS", 900) or 900))
    while True:
        if database.shutdown_event is not None and database.shutdown_event.is_set():
            return
        await asyncio.sleep(interval)
        if database.shutdown_event is not None and database.shutdown_event.is_set():
            return
        try:
            await service.reconcile_periodic()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("directory periodic reconcile failed", exc_info=True)
