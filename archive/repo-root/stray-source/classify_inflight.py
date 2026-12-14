"""Coalesce concurrent /classify requests for the same logical key."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, TypeVar
from urllib.parse import urlparse

T = TypeVar("T")

_lock = asyncio.Lock()
_inflight: dict[str, "_InflightEntry"] = {}


@dataclass
class _InflightEntry:
    event: asyncio.Event = field(default_factory=asyncio.Event)
    result: Any = None
    error: BaseException | None = None


def classify_dedup_key(*, tenant_id: str, url: str, method: str, channel: str = "") -> str:
    """Stable key for in-flight coalescing (host + method + tenant)."""
    host = (urlparse(url).hostname or url).lower().strip(".")
    meth = (method or "GET").upper()
    tenant = (tenant_id or "global").strip() or "global"
    ch = (channel or "default").strip() or "default"
    return f"{tenant}:{host}:{meth}:{ch}"


async def coalesce_classify(key: str, fn: Callable[[], Awaitable[T]]) -> T:
    """Run ``fn`` once per ``key``; concurrent waiters share the same result."""
    async with _lock:
        entry = _inflight.get(key)
        if entry is None:
            entry = _InflightEntry()
            _inflight[key] = entry
            leader = True
        else:
            leader = False

    if not leader:
        await entry.event.wait()
        if entry.error is not None:
            raise entry.error
        return entry.result

    try:
        entry.result = await fn()
        return entry.result
    except BaseException as exc:
        entry.error = exc
        raise
    finally:
        entry.event.set()
        async with _lock:
            _inflight.pop(key, None)
