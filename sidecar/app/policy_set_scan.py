"""Non-blocking Redis SET member loads via SSCAN (avoids SMEMBERS on large sets)."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator

from . import database

logger = logging.getLogger(__name__)


async def scan_set_members(
    redis_key: str,
    *,
    count: int = 1000,
    timeout: float | None = None,
) -> frozenset[str]:
    """Load all members of a Redis SET using incremental SSCAN."""
    r = database.redis_client
    if r is None:
        return frozenset()

    async def _load() -> frozenset[str]:
        members: set[str] = set()
        cursor = 0
        while True:
            cursor, batch = await r.sscan(redis_key, cursor=cursor, count=count)
            for raw in batch:
                if isinstance(raw, bytes):
                    line = raw.decode("utf-8", errors="replace").strip()
                else:
                    line = str(raw).strip()
                if line:
                    members.add(line.lower())
            if cursor == 0:
                break
        return frozenset(members)

    try:
        if timeout is not None and timeout > 0:
            return await asyncio.wait_for(_load(), timeout=timeout)
        return await _load()
    except Exception as exc:
        logger.warning("SSCAN failed key=%s: %s", redis_key, exc)
        raise


async def scan_set_members_sorted(redis_key: str, *, count: int = 1000) -> list[str]:
    """Return sorted lowercase members from SSCAN."""
    snap = await scan_set_members(redis_key, count=count, timeout=None)
    return sorted(snap)


async def iter_set_members(redis_key: str, *, batch: int = 500) -> AsyncIterator[str]:
    """Stream SET members one at a time (for export/search)."""
    r = database.redis_client
    if r is None:
        return
    cursor = 0
    while True:
        cursor, members = await r.sscan(redis_key, cursor=cursor, count=batch)
        for raw in members:
            if isinstance(raw, bytes):
                line = raw.decode("utf-8", errors="replace").strip()
            else:
                line = str(raw).strip()
            if line:
                yield line
        if cursor == 0:
            break


async def find_set_member_matching(
    redis_key: str,
    *,
    predicate,
    count: int = 500,
) -> str | None:
    """SSCAN until ``predicate(member)`` is true; avoids loading the full set."""
    r = database.redis_client
    if r is None:
        return None
    cursor = 0
    while True:
        cursor, batch = await r.sscan(redis_key, cursor=cursor, count=count)
        for raw in batch:
            member = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
            if member and predicate(member):
                return member
        if cursor == 0:
            break
    return None
