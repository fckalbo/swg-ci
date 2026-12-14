"""Redis verdict cache + inflight coalescing for file scans."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from .. import config, database
from ..redis_call import redis_call_or_none

logger = logging.getLogger(__name__)

_VERDICT_PREFIX = "scan:verdict:"
_INFLIGHT_PREFIX = "scan:inflight:"

_local_lock = asyncio.Lock()
_local_waiters: dict[str, asyncio.Event] = {}


def verdict_key(sha256: str) -> str:
    return f"{_VERDICT_PREFIX}{sha256}"


def inflight_key(sha256: str) -> str:
    return f"{_INFLIGHT_PREFIX}{sha256}"


def ttl_for_verdict(verdict: str) -> int:
    """TTL seconds: infected 3600; clean/error/skipped use SCAN_VERDICT_TTL_SECONDS."""
    if verdict == "infected":
        return int(config.SCAN_INFECTED_TTL_SECONDS)
    return int(config.SCAN_VERDICT_TTL_SECONDS)


async def get_cached_verdict(sha256: str) -> dict[str, Any] | None:
    """Return cached verdict payload or None."""
    if database.redis_client is None:
        return None
    raw = await redis_call_or_none(database.redis_client.get, verdict_key(sha256))
    if not raw:
        return None
    try:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        data = json.loads(raw)
        if isinstance(data, dict):
            return data
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        logger.debug("scan cache decode skip: %s", exc)
    return None


async def set_cached_verdict(sha256: str, payload: dict[str, Any]) -> None:
    """Store verdict JSON with TTL derived from verdict."""
    if database.redis_client is None:
        return
    verdict = str(payload.get("verdict") or "skipped")
    ttl = ttl_for_verdict(verdict)
    body = json.dumps(payload, separators=(",", ":"), default=str)
    await redis_call_or_none(database.redis_client.setex, verdict_key(sha256), ttl, body)


async def try_begin_inflight(sha256: str) -> bool:
    """SETNX inflight key. True if this caller owns the scan."""
    if database.redis_client is None:
        async with _local_lock:
            if sha256 in _local_waiters:
                return False
            _local_waiters[sha256] = asyncio.Event()
            return True
    ok = await redis_call_or_none(
        database.redis_client.set,
        inflight_key(sha256),
        "1",
        nx=True,
        ex=int(config.SCAN_INFLIGHT_TTL_SECONDS),
    )
    return bool(ok)


async def end_inflight(sha256: str) -> None:
    """Clear inflight key / local waiter."""
    if database.redis_client is None:
        async with _local_lock:
            ev = _local_waiters.pop(sha256, None)
            if ev is not None:
                ev.set()
        return
    await redis_call_or_none(database.redis_client.delete, inflight_key(sha256))
    async with _local_lock:
        ev = _local_waiters.pop(sha256, None)
        if ev is not None:
            ev.set()


async def wait_for_cached(
    sha256: str,
    *,
    timeout: float | None = None,
    poll: float = 0.05,
) -> dict[str, Any] | None:
    """Poll/wait until cached verdict appears or timeout."""
    to = float(timeout if timeout is not None else config.SCAN_INFLIGHT_TTL_SECONDS)
    deadline = asyncio.get_event_loop().time() + to
    while asyncio.get_event_loop().time() < deadline:
        cached = await get_cached_verdict(sha256)
        if cached is not None:
            return cached
        async with _local_lock:
            ev = _local_waiters.get(sha256)
        if ev is not None:
            try:
                await asyncio.wait_for(ev.wait(), timeout=min(poll, max(0.01, deadline - asyncio.get_event_loop().time())))
            except asyncio.TimeoutError:
                pass
        else:
            await asyncio.sleep(poll)
    return await get_cached_verdict(sha256)
