"""The AI pack's daily job (leader only): seal, prune, verify, and keep the result for the doctor."""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Awaitable, Callable

from .. import config, database
from ..notifications import inbox
from ..redis_call import redis_call
from . import ai_chain, drill, envoy_admin, gate

logger = logging.getLogger(__name__)

STATUS_KEY = "ai:chain:status"
RUN_HOUR, RUN_MINUTE = 0, 10  # UTC
IDLE_S = 60.0
DRILL_EVERY_S = 3600.0
GAP_EVERY_S = 60.0
GAP_LAST_KEY = "ai:gap:last"
GAP_READ_KEY = "ai:gap:read_at"   # when the counters were last read successfully (the doctor row needs it)
DRILL_RETRY_S = 300.0   # after a failure to even look or start: do not retry every minute


def next_run_after(now: float) -> float:
    """The next 00:10 UTC strictly after ``now``."""
    d = datetime.fromtimestamp(now, timezone.utc)
    t = d.replace(hour=RUN_HOUR, minute=RUN_MINUTE, second=0, microsecond=0)
    if t.timestamp() <= now:
        t += timedelta(days=1)
    return t.timestamp()


async def has_data() -> bool:
    """Do the chain or the ai_prompt dlp_events hold anything? Retention applies to them whether or not the
    module is on (§12.1: events are kept 6 months), so this, not the gate, decides whether the run is needed."""
    from .internal_routes import EVENT_CHANNEL, EVENT_TENANT

    chain = database.authenticated_collection(ai_chain.CHAIN)
    if chain is not None and await chain.find_one({}, {"_id": 1}) is not None:
        return True
    events = database.dlp_events_collection
    return events is not None and await events.find_one(
        {"tenant_id": EVENT_TENANT, "channel": EVENT_CHANNEL}, {"_id": 1}) is not None


async def _store_status(status: dict) -> None:
    if database.redis_client is not None:
        await redis_call(database.redis_client.set, STATUS_KEY, json.dumps(status, separators=(",", ":")))


async def run_once(now: float | None = None) -> dict:
    """Checkpoint, prune, verify, and store the result in Redis. Every step is tried even if an earlier one
    failed, and the status is always written: a failure leaves ``ok: false`` and an error class, never a stale
    ok. Raises the first failure after the status is stored."""
    now = time.time() if now is None else now
    first_error: Exception | None = None
    cp = None
    pruned = 0
    try:
        cp = await ai_chain.make_checkpoint(now=now)
    except Exception as exc:  # noqa: BLE001
        first_error = first_error or exc
    try:
        pruned = await ai_chain.prune(retention_days=config.AI_EVENT_RETENTION_DAYS, now=now)
    except Exception as exc:  # noqa: BLE001
        first_error = first_error or exc
    result: dict = {"ok": False}
    try:
        result = await ai_chain.verify(now=now, retention_days=config.AI_EVENT_RETENTION_DAYS)
    except Exception as exc:  # noqa: BLE001
        first_error = first_error or exc
    status = {"ran_at": now, "checkpoint_seq": cp["seq_to"] if cp else None, "pruned": pruned, **result}
    if first_error is not None:
        status["ok"] = False
        status["error"] = type(first_error).__name__
    await _store_status(status)
    if first_error is not None:
        raise first_error
    return status


async def maybe_drill(now: float) -> bool:
    """The hourly leak drill: only while the guard is available and on (the daily seal does not wait for the
    gate, this does), and when the last run is older than an hour. A failed run is stored as ok false by the
    drill itself. Returns True when a run was started here."""
    if not gate.ai_guard_available():
        return False
    last = await drill.last_run()
    if last is not None and isinstance(last.get("finished_at"), (int, float)) and now - last["finished_at"] < DRILL_EVERY_S:
        return False
    try:
        await drill.run_exclusive(secrets.token_hex(8))
    except drill.DrillRunning:
        return False
    return True


def _delta(current: int, last: int) -> int:
    """What Envoy counted since the last read. A lower value means Envoy restarted: take what it has now."""
    return current - last if current >= last else current


async def gap_step(now: float) -> bool:
    """Read Envoy's fail-open / fail-closed counters and add what is new to today's ``_envoy`` usage row
    (``passed_unchecked`` and ``refused_guard_down``). Only while the guard is available. The last values are
    kept in Redis and move only after the usage row is written, so a failed write is counted on the next read.
    Returns True when counters were read and stored."""
    if not gate.ai_guard_available():
        # Envoy's counters keep running while the module is off: the next read after it comes back is a new
        # baseline, not today's gap.
        if database.redis_client is not None:
            try:
                await redis_call(database.redis_client.delete, GAP_LAST_KEY)
            except Exception as exc:  # noqa: BLE001
                logger.warning("ai gap baseline not cleared (%s)", type(exc).__name__)
        return False
    counters = await envoy_admin.guard_gap_counters()
    if counters is None or database.redis_client is None:
        return False
    raw = await redis_call(database.redis_client.get, GAP_LAST_KEY)
    baseline = not raw
    try:
        last = json.loads(raw.decode() if isinstance(raw, bytes) else raw) if raw else {}
    except ValueError:
        last = {}
    last = last if isinstance(last, dict) else {}

    def prev(name: str) -> int:
        v = last.get(name)
        return v if type(v) is int and v >= 0 else 0

    passed = _delta(counters["passed_unchecked"], prev("passed_unchecked"))
    refused = _delta(counters["refused"], prev("refused"))
    if baseline:   # the first read only sets the baseline: Envoy's total since it started is not today's
        passed = refused = 0
    if passed or refused:
        coll = database.authenticated_collection(ai_chain.USAGE)
        if coll is None:
            return False
        day = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")
        await coll.update_one({"day": day, "app": "_envoy"},
                              {"$inc": {"passed_unchecked": passed, "refused_guard_down": refused}}, upsert=True)
    await redis_call(database.redis_client.set, GAP_LAST_KEY, json.dumps(counters, separators=(",", ":")))
    await redis_call(database.redis_client.set, GAP_READ_KEY, str(now))
    return True


async def sync_alerts() -> None:
    """Open and resolve the AI guard's inbox alerts from the doctor rows, on the leader at every loop tick (the
    same cadence as the drill and gap data the rows read). The bell's GET /inbox also syncs, but only while someone
    has the Admin UI open: from here a failed drill or a dead guard opens its alert, and notify_dispatch mails it,
    with nobody logged in (§13.2 "the admin is alerted")."""
    await inbox.sync_ai_guard()


async def ai_pack_task(
    *,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    is_leader: Callable[[], bool] | None = None,
) -> None:
    """Runs once a day at 00:10 UTC, on the leader, whenever the chain or the ai_prompt events hold rows (also
    with the module off: retention must not stop). A failed run is logged once (class only) and retried the
    next day. It never ends the task. Every tick (at most 60 s apart) also checks the hourly drill, reads the gap
    counters and syncs the AI inbox alerts."""
    leader = is_leader or (lambda: bool(database.background_leader))
    due = next_run_after(clock())
    drill_after = 0.0
    gap_after = 0.0
    while True:
        if not leader():
            logger.info("ai pack task exiting (leadership lost)")
            return
        now = clock()
        if now >= drill_after:
            try:
                if await maybe_drill(now):
                    drill_after = clock() + DRILL_RETRY_S   # whatever it stored, not again within minutes
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - class only
                logger.error("ai drill check failed (%s)", type(exc).__name__)
                drill_after = now + DRILL_RETRY_S
        if now >= gap_after:
            gap_after = now + GAP_EVERY_S
            try:
                await gap_step(now)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - class only; the loop goes on
                logger.error("ai gap read failed (%s)", type(exc).__name__)
        try:
            await sync_alerts()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - class only; the loop goes on
            logger.error("ai alerts sync failed (%s)", type(exc).__name__)
        if now < due:
            await sleep(min(IDLE_S, due - now))
            continue
        try:
            if await has_data():
                await run_once(now)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - class only: no event content in logs
            logger.error("ai chain daily run failed (%s); retrying tomorrow", type(exc).__name__)
        due = next_run_after(max(now, clock()))
