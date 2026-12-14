"""Stream Redis policy set members as plain-text export (one domain per line)."""

from __future__ import annotations

from collections.abc import AsyncIterator

from . import database


async def iter_set_members_text(redis_key: str, *, batch: int = 500) -> AsyncIterator[str]:
    """Yield domain lines from a Redis SET via SSCAN (memory-safe for large sets)."""
    r = database.redis_client
    if r is None:
        return
    cursor = 0
    while True:
        cursor, members = await r.sscan(redis_key, cursor, count=batch)
        for raw in members:
            if isinstance(raw, bytes):
                line = raw.decode("utf-8", errors="replace").strip()
            else:
                line = str(raw).strip()
            if line:
                yield line + "\n"
        if cursor == 0:
            break
