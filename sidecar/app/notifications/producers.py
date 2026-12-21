"""Inbox producers for the rows the console bell shows (W8 review R1), run by the background sync.

Every row says what the appliance measured, with a link to the page that has the detail. The bell itself
never carries a file name, a destination, a person or a PC name (R2): those stay behind the linked page,
which runs its own role and licence gates.

- Data leak: files flagged by DLP in the last 24 hours (detect-and-flag, never "blocked"); only when the
  DLP module is on and licensed. Link: Data leaks.
- PC agent: enrolled PCs that have not checked in for N days. Link: Computers.
- Security: look-alike sites blocked by the policy check in the last 24 hours, counted in Redis by the
  classify path (``count_lookalike_block``). Link: Activity.

Each ``sync_*`` returns what it found, or ``None`` when it could not tell (the row is then left as is and
the summary lists the check as not checked).
"""

from __future__ import annotations

import logging
import os
import time
from datetime import UTC, datetime, timedelta

from .. import database
from . import inbox

logger = logging.getLogger(__name__)

DLP_KEY = "dlp:files_flagged"
DLP_NAME = "dlp.files_flagged"
DLP_WINDOW_HOURS = 24

AGENT_KEY = "agent:not_checked_in"
AGENT_NAME = "agent.not_checked_in"
AGENT_NOT_CHECKED_IN_DAYS = max(1, int(os.getenv("INBOX_AGENT_NOT_CHECKED_IN_DAYS", "3") or 3))

LOOKALIKE_KEY = "security:lookalike_blocked"
LOOKALIKE_NAME = "security.lookalike_blocked"
LOOKALIKE_WINDOW_HOURS = 24
_LOOKALIKE_REDIS_PREFIX = "swg:inbox:lookalike_blocks:"
_LOOKALIKE_BUCKET_TTL = (LOOKALIKE_WINDOW_HOURS + 2) * 3600


def _plural(n: int, one: str, many: str) -> str:
    return one if n == 1 else many


async def _dlp_licensed() -> bool:
    from ..licensing.schema import Feature
    from ..licensing.store import resolve_license_context
    from ..modules import module_enabled

    if not module_enabled("dlp"):
        return False
    ctx = await resolve_license_context()
    return bool(ctx.has_feature(Feature.DLP_SCANNING))


async def sync_dlp_flags() -> int | None:
    """One row while DLP flagged files in the last 24 h. Count only: no file, destination or person."""
    from ..dlp.events_query import build_dlp_events_match

    if not await _dlp_licensed():
        await inbox.resolve(DLP_KEY)  # never a data leak row on a box without DLP
        return 0
    coll = database.dlp_events_collection
    if coll is None:
        return None
    since = datetime.now(UTC) - timedelta(hours=DLP_WINDOW_HOURS)
    n = int(await coll.count_documents(build_dlp_events_match(base={"timestamp": {"$gte": since}})))
    if n <= 0:
        await inbox.resolve(DLP_KEY)
        return 0
    await inbox.upsert_firing(
        DLP_KEY,
        source="dlp",
        name=DLP_NAME,
        severity="warning",
        summary=f"{n} {_plural(n, 'file', 'files')} flagged in the last {DLP_WINDOW_HOURS} hours (data leak).",
        labels={"count": str(n), "window_hours": str(DLP_WINDOW_HOURS)},
        link="/data-leaks",
    )
    return n


async def sync_agents_not_checked_in() -> int | None:
    """One row while enrolled (active) PCs have not checked in for N days. Count only, no PC names."""
    coll = database.authenticated_collection("pilot_endpoints")
    if coll is None:
        return None
    cutoff = datetime.now(UTC) - timedelta(days=AGENT_NOT_CHECKED_IN_DAYS)
    n = int(await coll.count_documents({"status": "active", "last_heartbeat": {"$lt": cutoff}}))
    if n <= 0:
        await inbox.resolve(AGENT_KEY)
        return 0
    days = AGENT_NOT_CHECKED_IN_DAYS
    await inbox.upsert_firing(
        AGENT_KEY,
        source="agent",
        name=AGENT_NAME,
        severity="warning",
        summary=f"{n} {_plural(n, 'PC has', 'PCs have')} not checked in for {days} days or more.",
        labels={"count": str(n), "days": str(days)},
        link="/computers",
    )
    return n


def _hour_bucket(ts: float | None = None) -> int:
    return int((ts if ts is not None else time.time()) // 3600)


async def count_lookalike_block() -> None:
    """Classify path (background task): one more look-alike block in this hour's Redis bucket."""
    from ..redis_call import redis_call_or_none

    r = database.redis_client
    if r is None:
        return
    key = f"{_LOOKALIKE_REDIS_PREFIX}{_hour_bucket()}"
    try:
        if await redis_call_or_none(r.incr, key) is not None:
            await redis_call_or_none(r.expire, key, _LOOKALIKE_BUCKET_TTL)
    except Exception:  # noqa: BLE001 - a counter must never fail a classify
        logger.debug("look-alike block counter not written", exc_info=True)


async def sync_lookalike_blocks() -> int | None:
    """One info row while look-alike sites were blocked in the last 24 h (Redis down: unknown, row kept)."""
    from ..redis_call import redis_call_or_none

    r = database.redis_client
    if r is None:
        return None
    now = _hour_bucket()
    keys = [f"{_LOOKALIKE_REDIS_PREFIX}{h}" for h in range(now - LOOKALIKE_WINDOW_HOURS + 1, now + 1)]
    raw = await redis_call_or_none(r.mget, keys)
    if raw is None:
        return None
    n = 0
    for v in raw:
        try:
            n += int(v) if v is not None else 0
        except (TypeError, ValueError):
            continue
    if n <= 0:
        await inbox.resolve(LOOKALIKE_KEY)
        return 0
    await inbox.upsert_firing(
        LOOKALIKE_KEY,
        source="policy",
        name=LOOKALIKE_NAME,
        severity="info",
        summary=(
            f"Look-alike sites (fake brand names) were blocked {n} {_plural(n, 'time', 'times')} "
            f"in the last {LOOKALIKE_WINDOW_HOURS} hours."
        ),
        labels={"count": str(n), "window_hours": str(LOOKALIKE_WINDOW_HOURS)},
        link="/activity",
    )
    return n
