"""Leader-only periodic edge policy snapshot rebuild and change-lag sampling."""

from __future__ import annotations

import asyncio
import logging
from contextlib import suppress

from .. import config, database
from ..edge_policy.hooks import cover_if_behind, set_periodic_build_covers_through
from ..edge_policy.snapshot_builder import (
    build_edge_policy_snapshot,
    read_change_number,
    refresh_change_lag_metric,
)

logger = logging.getLogger(__name__)

# How often the leader refreshes ``swg_edge_snapshot_change_lag_seconds`` from Redis
# while waiting for the next periodic rebuild. Must be well under the 60 s alert so
# the gauge keeps rising while a change stays uncovered (no note/clear required).
# Same cadence drives ``cover_if_behind`` during a long periodic build (W2-PF28 review P2).
_LAG_REFRESH_SECONDS = 5.0


async def run_edge_policy_snapshot_once(tenant_id: str = "global") -> dict:
    """Build one snapshot; no-op when disabled."""
    if not config.EDGE_POLICY_ENABLED:
        return {"skipped": True}
    return await build_edge_policy_snapshot(tenant_id)


async def _tick_lag_and_coverage(tenant_id: str) -> None:
    try:
        await refresh_change_lag_metric(tenant_id)
    except Exception:
        logger.warning("Edge policy change-lag refresh failed", exc_info=True)
    try:
        await cover_if_behind(tenant_id)
    except Exception:
        logger.warning("Edge policy coverage backstop failed", exc_info=True)


async def edge_policy_snapshot_task():
    """Periodic scheduler; exits when background leadership is lost.

    Lag gauge export: the leader process sets ``swg_edge_snapshot_change_lag_seconds``
    (``multiprocess_mode=livemax``, same as ``swg_edge_snapshot_age_seconds`` and the
    other sidecar gauges) so dead gunicorn workers cannot stick a stale high series.
    Hooks also refresh while a waiter is active.

    Coverage backstop (W2-PF28 / N22): on the same tick the leader compares ``covered`` with
    the change number and starts a covering waiter when it trails, so a change whose
    receiving worker died is covered within one tick, the debounce and one build, not 600 s.
    The tick runs after the periodic starts, concurrently during the rebuild, and
    immediately before the first sleep so an orphan mid-build cannot miss the 15 s bound
    (W2-PF28 review P2). While the periodic is in flight, ``cover_if_behind`` skips changes
    at or below the generation G read just before ``build_task`` (pf18-E) — the leader must
    not start a waiter for a change its own build already covers. G is cleared when the
    build finishes; a FAILED build still gets one coverage tick without that skip.
    """
    logger.info("Edge policy snapshot task started")
    tenant_id = "global"
    while True:
        if not database.background_leader:
            logger.info("Edge policy snapshot task exiting (leadership lost)")
            break
        # Read G immediately before starting the periodic; start build, then tick.
        g = await read_change_number(tenant_id)
        if g is not None:
            set_periodic_build_covers_through(tenant_id, int(g))
        # Periodic rebuild with concurrent coverage ticks (5 s cadence continues in flight).
        build_task = asyncio.create_task(
            run_edge_policy_snapshot_once(tenant_id),
            name=f"edge_policy_periodic:{tenant_id}",
        )
        # Start the build, then tick (G skip applies for change_number <= G).
        await _tick_lag_and_coverage(tenant_id)
        try:
            while not build_task.done():
                sleeper = asyncio.create_task(
                    database.sleep_with_leader_check(_LAG_REFRESH_SECONDS),
                    name=f"edge_policy_cover_tick:{tenant_id}",
                )
                done, pending = await asyncio.wait(
                    {build_task, sleeper},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if sleeper in pending:
                    sleeper.cancel()
                    with suppress(asyncio.CancelledError):
                        await sleeper
                else:
                    still_leader = True
                    with suppress(asyncio.CancelledError, Exception):
                        still_leader = bool(sleeper.result())
                    if not still_leader:
                        build_task.cancel()
                        with suppress(asyncio.CancelledError):
                            await build_task
                        set_periodic_build_covers_through(tenant_id, None)
                        logger.info(
                            "Edge policy snapshot task exiting during rebuild (leadership lost)"
                        )
                        return
                    await _tick_lag_and_coverage(tenant_id)
            await build_task
        except Exception as exc:
            logger.error("Edge policy snapshot rebuild failed: %s", exc, exc_info=True)
        finally:
            # Clear G before the post-build tick so a FAILED periodic never waits 600 s
            # for coverage, and a successful one still covers orphans > G on this tick.
            set_periodic_build_covers_through(tenant_id, None)
        # Cover immediately when entering the sleep loop (before the first 5 s sleep).
        # After a failure this tick runs without the G skip (cleared above).
        await _tick_lag_and_coverage(tenant_id)
        # Sleep the rebuild interval in short chunks so lag keeps advancing past 60 s
        # even when EDGE_POLICY_SNAPSHOT_SECONDS is large (600 s on the appliance).
        remaining = float(config.EDGE_POLICY_SNAPSHOT_SECONDS)
        while remaining > 0:
            chunk = min(_LAG_REFRESH_SECONDS, remaining)
            if not await database.sleep_with_leader_check(chunk):
                logger.info("Edge policy snapshot task exiting during sleep (leadership lost)")
                return
            await _tick_lag_and_coverage(tenant_id)
            remaining -= chunk
