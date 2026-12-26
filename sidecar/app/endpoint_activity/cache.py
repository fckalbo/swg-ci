"""Desired-state cache of who is enabled (W7 AS-2; CTO ruling §9 (d)).

The costly part of the ``activity`` block is reading the directory (the groups and the snapshot with
every user) to find the people of the switched-on groups. That answer is kept per tenant for at most
``TTL_SECONDS``, keyed by:

- the switch document revision (``endpoint_switches.revision``) and the switched-on group keys;
- the directory sync generation (the snapshot's ``synced_at``, read with a one-field projection).

Both are read fresh on every call, so a write on another worker or another sidecar is seen at once;
every switch write in this process also drops the entry (``endpoint_switches.add_write_listener``).

Never stale-on: a key that cannot be read, an entry that cannot be read, or a recompute that fails
raises, and the caller reads **off** for that PC. An old entry is never served in place of a failed
recompute. The cache holds no switch state: the box switch and the group list are read fresh.

Without Mongo (the in-process and Redis fallbacks of the directory store) there is no generation to
key on, so nothing is cached and every call reads the directory.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from .. import database, endpoint_switches

logger = logging.getLogger(__name__)

TTL_SECONDS = 60.0
_READ_TIMEOUT_S = 2.0


class CacheUnreadable(RuntimeError):
    """The cache entry or its key cannot be read: the PC reads off."""


@dataclass(frozen=True)
class _Entry:
    key: tuple
    expires: float
    value: Any


_entries: dict[str, Any] = {}


def _now() -> float:
    return time.monotonic()


def _tenant(tenant_id: str) -> str:
    return (tenant_id or "global").strip() or "global"


def invalidate(tenant_id: str | None = None) -> None:
    """Drop the tenant's entry (every entry when ``None``)."""
    if tenant_id is None:
        _entries.clear()
    else:
        _entries.pop(_tenant(tenant_id), None)


def clear() -> None:
    _entries.clear()


endpoint_switches.add_write_listener(invalidate)


async def directory_generation(tenant_id: str) -> str | None:
    """The directory sync generation, or ``None`` when the directory is not kept in Mongo.

    Raises ``CacheUnreadable`` when Mongo holds it but it cannot be read."""
    from ..directory_sync import store as dstore

    coll = database.authenticated_collection(dstore.SNAPSHOT_COLLECTION)
    if coll is None:
        return None
    try:
        doc = await asyncio.wait_for(
            coll.find_one({"tenant_id": _tenant(tenant_id)}, {"synced_at": 1, "_id": 0}), timeout=_READ_TIMEOUT_S
        )
    except Exception as exc:  # noqa: BLE001 - unreadable key: off for that PC
        raise CacheUnreadable(f"directory generation unreadable: {type(exc).__name__}") from exc
    synced = (doc or {}).get("synced_at") if isinstance(doc, dict) else None
    return str(synced) if synced else None


async def cached(
    tenant_id: str,
    *,
    rev: int,
    groups: list[str],
    compute: Callable[[], Awaitable[Any]],
    valid: Callable[[Any], bool],
) -> Any:
    """``compute()``'s answer for this key, from the cache while it is fresh.

    Raises when the key, the entry or the recompute cannot be read (the caller reads off)."""
    tid = _tenant(tenant_id)
    generation = await directory_generation(tid)
    if generation is None:
        return await compute()
    key = (int(rev), tuple(sorted({g.strip().lower() for g in groups if g and g.strip()})), generation)
    entry = _entries.get(tid)
    if entry is not None:
        if not isinstance(entry, _Entry) or not isinstance(entry.key, tuple) or not valid(entry.value):
            _entries.pop(tid, None)
            raise CacheUnreadable("cache entry unreadable")
        if entry.key == key and entry.expires > _now():
            return entry.value
    value = await compute()
    if not valid(value):
        raise CacheUnreadable("computed value unreadable")
    _entries[tid] = _Entry(key=key, expires=_now() + TTL_SECONDS, value=value)
    return value
