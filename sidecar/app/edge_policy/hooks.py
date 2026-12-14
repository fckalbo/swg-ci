"""Debounced edge-policy rebuild after list changes.

A list change (block list, allow list, categories) must reach the Wasm snapshot
quickly: the snapshot version is part of the Wasm L2 verdict-cache key, so until
it changes a cached "allow" keeps answering for up to the cache TTL.

The rebuild runs on whichever worker received the change. It used to run only on
the background leader, so on a multi-worker sidecar most changes waited for
the leader's periodic rebuild (``EDGE_POLICY_SNAPSHOT_SECONDS``, 600 s on the
appliance). Concurrent writers are already serialised by the cluster-wide build
lock in ``snapshot_builder``; when that lock is held, the build here waits and
retries until a build that **read** the change's number has raised ``covered``.

Coverage is by monotonic change number (``swg:policy_generation``), never by
absence of a pending marker or by a Redis error looking like "covered" (F-331 /
W2-PF26 round 2).

A build that raises (Redis error mid-read) is logged and retried, never the end of
the waiter; and because the waiter lives only in the worker that received the
change, the background leader's 5 s tick calls ``cover_if_behind`` so a change whose
worker died is still covered (W2-PF28 / N22).

After every backoff the waiter re-reads coverage before building again; a short
cluster-wide covering marker lets other waiters wait on ``covered`` instead of
starting their own full builds (W2-PF28 review P3).
"""

from __future__ import annotations

import asyncio
import logging

from .. import config
from ..async_runtime import create_tracked_task
from .snapshot_builder import (
    _SNAPSHOT_BUILD_LOCK_RENEW_SECONDS,
    build_edge_policy_snapshot,
    clear_covering_build,
    covering_build_in_progress,
    note_pending_list_change,
    read_change_number,
    read_covered_change_number,
    refresh_change_lag_metric,
    renew_covering_build,
    try_claim_covering_build,
)

# Tests may replace ``hooks.asyncio`` with a sim-clock sleep namespace; keep real
# Event/Task primitives so the covering renew loop can still be scheduled.
_real_asyncio = asyncio


async def _covering_renew_loop(tenant_id: str, stop: asyncio.Event) -> None:
    """Renew the covering marker every build-lock renew interval until ``stop``.

    Uses ``asyncio.sleep`` (not ``wait_for``) so sim-clock tests that replace
    ``hooks.asyncio.sleep`` advance renewals on the same timeline as the build.
    """
    while not stop.is_set():
        await asyncio.sleep(_SNAPSHOT_BUILD_LOCK_RENEW_SECONDS)
        if stop.is_set():
            return
        await renew_covering_build(tenant_id)

logger = logging.getLogger(__name__)

DEBOUNCE_SECONDS = 2.0
LOCK_RETRY_SECONDS = 0.5
# Backoff ceiling, sized with the build lock TTL (``snapshot_builder``, 5 s) against a ~7 s
# build: a change accepted right after a lock holder dies is covered within
# 5 + 2 + 7.3 = 14.3 s (W2-PF28 / N24). The debounce runs inside the dead lock's TTL.
LOCK_RETRY_MAX_SECONDS = 2.0

# Per-worker coalesce: rapid list/override changes share one rebuild, then at most one
# rerun so the last change is what ends up live (PF12). LDS memory under those rebuilds
# is bounded separately in ``wasm_envoy_patch`` (policy-only bumps skip listeners.yaml).

_pending: dict[str, asyncio.Task] = {}
_rerun: set[str] = set()
# Lower bound for the leader's in-flight periodic build (pf18-E): while set,
# ``cover_if_behind`` skips starting a waiter for ``change_number <= G`` — the
# periodic already covers those. A change > G still gets a waiter (P2 15 s).
_periodic_build_covers_through: dict[str, int] = {}


def set_periodic_build_covers_through(tenant_id: str, change_number: int | None) -> None:
    """Record or clear the generation the leader's in-flight periodic build covers."""
    tid = (tenant_id or "global").strip() or "global"
    if change_number is None:
        _periodic_build_covers_through.pop(tid, None)
        return
    _periodic_build_covers_through[tid] = int(change_number)


async def _covered_at_least(tid: str, change_number: int) -> bool:
    covered = await read_covered_change_number(tid)
    return covered is not None and covered >= change_number


async def _build_with_lock_retry(tid: str, change_number: int, *, precheck: bool = True) -> None:
    """Retry until ``covered >= change_number`` is read successfully from Redis.

    Bounded exponential backoff (never a silent give-up). Lock-held, lock-lost,
    ``empty_redis_read``, ``overrides_unreadable``, Redis/circuit errors reading
    covered, a build that raises (W2-PF28 / N22), and any other non-covering outcome
    keep the loop going. Absence of a pending stamp is never treated as covered.
    Coverage is re-read before every build (including after each backoff), not only on
    the first attempt. A short covering-build marker lets peers wait on ``covered``
    instead of stampeding into full builds (W2-PF28 review P3); when the marker expires
    it never suppresses a new build.
    """
    delay = LOCK_RETRY_SECONDS
    claimed = False
    # ``precheck`` gates only the first pass; after every backoff we always re-read
    # coverage before building again (W2-PF28 review P3).
    check_before_build = precheck
    # Renew the covering marker on the same 1 s cadence as the build-lock renew loop
    # for the whole claim (W2-PF28 r4 review P3); TTL stays 5 s so a dead claimer
    # stops suppressing within 5 s.
    stop_covering_renew: asyncio.Event | None = None
    covering_renew_task: asyncio.Task | None = None
    try:
        while True:
            # Generation 0 is "never bumped" (or no Redis): always build then.
            if check_before_build and change_number > 0 and await _covered_at_least(tid, change_number):
                return
            if not claimed:
                if await covering_build_in_progress(tid):
                    await asyncio.sleep(delay)
                    delay = min(delay * 2.0, LOCK_RETRY_MAX_SECONDS)
                    check_before_build = True
                    continue
                claimed = await try_claim_covering_build(tid)
                if not claimed:
                    await asyncio.sleep(delay)
                    delay = min(delay * 2.0, LOCK_RETRY_MAX_SECONDS)
                    check_before_build = True
                    continue
                stop_covering_renew = _real_asyncio.Event()
                covering_renew_task = _real_asyncio.create_task(
                    _covering_renew_loop(tid, stop_covering_renew),
                    name=f"edge_covering_renew:{tid}",
                )
            try:
                await build_edge_policy_snapshot(tid)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.warning(
                    "Edge policy rebuild attempt failed tenant=%s change=%s; retrying",
                    tid,
                    change_number,
                    exc_info=True,
                )
            try:
                await refresh_change_lag_metric(tid)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.warning("Edge policy change-lag refresh failed tenant=%s", tid, exc_info=True)
            if await _covered_at_least(tid, change_number):
                return
            await asyncio.sleep(delay)
            delay = min(delay * 2.0, LOCK_RETRY_MAX_SECONDS)
            check_before_build = True
    finally:
        if stop_covering_renew is not None:
            stop_covering_renew.set()
        if covering_renew_task is not None:
            covering_renew_task.cancel()
            try:
                await covering_renew_task
            except _real_asyncio.CancelledError:
                pass
            except Exception:
                logger.warning(
                    "Edge covering renew task failed tenant=%s", tid, exc_info=True
                )
        if claimed:
            await clear_covering_build(tid)


async def _resolve_change_number(tid: str) -> int:
    """Read the tenant's change number; keep trying on Redis errors (never invent coverage)."""
    delay = LOCK_RETRY_SECONDS
    while True:
        n = await read_change_number(tid)
        if n is not None:
            return int(n)
        await refresh_change_lag_metric(tid)
        await asyncio.sleep(delay)
        delay = min(delay * 2.0, LOCK_RETRY_MAX_SECONDS)


def schedule_edge_policy_rebuild(tenant_id: str = "global") -> None:
    """Coalesce rapid list updates into one rebuild per tenant (on this worker)."""
    if not config.EDGE_POLICY_ENABLED:
        return
    tid = (tenant_id or "global").strip() or "global"
    existing = _pending.get(tid)
    if existing and not existing.done():
        # A rebuild is already queued or running; it may have read the lists
        # before this change, so run once more after it.
        _rerun.add(tid)
        create_tracked_task(note_pending_list_change(tid), name=f"edge_policy_pending:{tid}")
        return
    _start_waiter(tid)


async def cover_if_behind(tenant_id: str = "global") -> bool:
    """Leader backstop (W2-PF28 / N22): start a covering waiter when ``covered`` trails.

    The waiter for a change lives in the worker that received it; if that worker dies the
    change would wait for the next change or the leader's periodic rebuild (600 s). The
    background leader calls this on its 5 s tick: two key reads, and a waiter only when
    ``covered`` is below the change number and none runs in this process yet. The waiter
    debounces like any other, so a change still being built elsewhere is not built twice.
    Returns True when it started one.
    """
    if not config.EDGE_POLICY_ENABLED:
        return False
    tid = (tenant_id or "global").strip() or "global"
    existing = _pending.get(tid)
    if existing and not existing.done():
        return False
    change_number = await read_change_number(tid)
    if change_number is None:
        return False
    covered = await read_covered_change_number(tid)
    if covered is None or covered >= change_number:
        return False
    # Own in-flight periodic already covers this change (lower bound; may build
    # twice for a later gen, never miss). Cleared when the periodic finishes.
    covers_through = _periodic_build_covers_through.get(tid)
    if covers_through is not None and change_number <= covers_through:
        return False
    logger.warning(
        "Edge policy change %s not covered (covered=%s) tenant=%s; leader starts a covering rebuild",
        change_number,
        covered,
        tid,
    )
    _start_waiter(tid)
    return True


def _start_waiter(tid: str) -> None:
    async def _run() -> None:
        try:
            await note_pending_list_change(tid)
            change_number = await _resolve_change_number(tid)
            first = True
            while True:
                _rerun.discard(tid)
                await asyncio.sleep(DEBOUNCE_SECONDS)
                # A later change may have bumped the generation while we waited.
                latest = await read_change_number(tid)
                if latest is not None and latest > change_number:
                    change_number = int(latest)
                # First attempt may skip when already covered; a forced rerun (change
                # during the previous build) always builds. Inside the retry loop,
                # coverage is re-read after every backoff before the next build.
                await _build_with_lock_retry(tid, change_number, precheck=first)
                first = False
                if tid not in _rerun:
                    break
                latest = await read_change_number(tid)
                if latest is not None and latest > change_number:
                    change_number = int(latest)
                else:
                    change_number = await _resolve_change_number(tid)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.error("Debounced edge policy rebuild failed tenant=%s", tid, exc_info=True)
        finally:
            _pending.pop(tid, None)
            _rerun.discard(tid)

    _pending[tid] = create_tracked_task(_run(), name=f"edge_policy_debounce:{tid}")
