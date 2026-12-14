"""Wall-clock high-water for licence verify (Phase 4 / X5).

Detects obvious clock rollback that would re-activate expired tokens.
Stores ``swg:license:clock:highwater`` in Redis; skew from
``SWG_LICENSE_CLOCK_SKEW_SECONDS`` (default 300).
"""

from __future__ import annotations

import logging
import time

from .. import config, database

logger = logging.getLogger(__name__)

HIGHWATER_KEY = "swg:license:clock:highwater"


async def check_and_bump_clock(now: int | None = None) -> str | None:
    """Return a reason string when the clock looks rolled back; else bump high-water.

    Missing Redis → no check (fail open for lab without store); never raise.
    """
    ts = int(now if now is not None else time.time())
    client = database.redis_client
    if client is None:
        return None
    skew = int(getattr(config, "SWG_LICENSE_CLOCK_SKEW_SECONDS", 300) or 300)
    try:
        raw = await client.get(HIGHWATER_KEY)
        high = int(raw) if raw is not None else 0
    except Exception:
        logger.warning("License clock high-water read failed", exc_info=True)
        return None
    if high and ts + skew < high:
        return (
            f"System clock appears rolled back "
            f"(now={ts}, highwater={high}, skew={skew}s)"
        )
    try:
        if ts > high:
            await client.set(HIGHWATER_KEY, str(ts))
    except Exception:
        logger.warning("License clock high-water write failed", exc_info=True)
    return None


async def clock_state(now: int | None = None) -> dict[str, int | bool | None]:
    """Read-only view for the Admin UI / support: is the guard currently tripping?"""
    ts = int(now if now is not None else time.time())
    skew = int(getattr(config, "SWG_LICENSE_CLOCK_SKEW_SECONDS", 300) or 300)
    high: int | None = None
    client = database.redis_client
    if client is not None:
        try:
            raw = await client.get(HIGHWATER_KEY)
            high = int(raw) if raw is not None else None
        except Exception:
            logger.warning("License clock high-water read failed", exc_info=True)
    return {
        "now": ts,
        "highwater": high,
        "skew_seconds": skew,
        "rolled_back": bool(high and ts + skew < high),
    }


async def reset_highwater(now: int | None = None) -> dict[str, int | None]:
    """Set the high-water to the current clock (after a VM snapshot revert or a clock that ran ahead).

    Caller must audit first; this does not. Raises when Redis is unavailable.
    """
    ts = int(now if now is not None else time.time())
    client = database.redis_client
    if client is None:
        raise RuntimeError("license store unavailable")
    raw = await client.get(HIGHWATER_KEY)
    previous = int(raw) if raw is not None else None
    await client.set(HIGHWATER_KEY, str(ts))
    logger.warning("License clock high-water reset: previous=%s new=%s", previous, ts)
    return {"previous": previous, "new": ts}
