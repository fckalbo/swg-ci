"""Endpoint activity trail rows: off is never blocked by the trail (W7 AS-2; CTO ruling §9 (b)).

- **On** (and every change that is not an off): the trail row first, then the change. Trail down: no
  change (``TrailUnavailable``, the route answers 503).
- **Off** (box off, group off, and the deletions they ask for): applied at once. When the trail cannot
  take the row, the row is kept durably in an append-only file on the sidecar state volume
  (``deferred_path()``, shared by both sidecars) and written to the trail when it returns, in order,
  marked ``recorded_late`` with the time of the change. Until then ``pending_count()`` is above 0 and
  the console and the Health page say "change recorded late" (``None`` when the file cannot be read:
  unknown, never "0 late"). Only when neither the trail nor the file can take the row
  is the off refused: a change never happens without a durable row.

The file holds one JSON object per line: a row ``{"id", "at", "user_id", "tenant_id", "action",
"details"}``, or a marker ``{"done": id}`` (written to the trail) / ``{"cancel": id}`` (the change was
not saved after all). Writing is at least once: a crash between the trail write and its ``done`` marker
writes that row twice, never zero times. When every row is done the file is emptied.

No path, SID, account or exception message goes to a log line here: counts and type names only.
"""

from __future__ import annotations

import asyncio
import fcntl
import json
import logging
import os
import uuid
import weakref
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Request

from .. import admin_audit_chain, config, database
from ..http_client_ip import client_ip_for_rate_limit

logger = logging.getLogger(__name__)

LATE_MESSAGE = (
    "Change recorded late: an endpoint activity change was applied while the admin trail was down. "
    "Its trail row is kept on this box and is written when the trail returns."
)
UNREADABLE_MESSAGE = "Late endpoint activity trail rows cannot be read on this box now."
_FILE_NAME = "trail-deferred.jsonl"


class TrailUnavailable(RuntimeError):
    """No trail row can be written now (and, for an off, none can be kept either)."""


def deferred_path() -> Path:
    """On the sidecar state volume (``BACKUP_DIRECTORY``, shared by sidecar-a/b), never the image."""
    return Path(config.BACKUP_DIRECTORY) / "endpoint-activity" / _FILE_NAME


_locks: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock]" = weakref.WeakKeyDictionary()


def _proc_lock() -> asyncio.Lock:
    """One lock per event loop: this process's coroutines take turns; ``flock`` covers the other process."""
    loop = asyncio.get_running_loop()
    lock = _locks.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _locks[loop] = lock
    return lock


def _open_locked(path: Path, *, create: bool) -> int | None:
    if not create and not path.exists():
        return None
    if create:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_APPEND | (os.O_CREAT if create else 0), 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def _close(fd: int | None) -> None:
    if fd is None:
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _read_all(fd: int) -> bytes:
    os.lseek(fd, 0, os.SEEK_SET)
    chunks = []
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def _append(fd: int, obj: dict[str, Any]) -> None:
    data = _read_all(fd)
    prefix = b"\n" if data and not data.endswith(b"\n") else b""
    line = prefix + json.dumps(obj, sort_keys=True, default=str).encode("utf-8") + b"\n"
    os.write(fd, line)
    os.fsync(fd)


def _pending(data: bytes) -> list[dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    closed: set[str] = set()
    for raw in data.splitlines():
        try:
            obj = json.loads(raw)
        except ValueError:
            continue  # a torn line: its change was never saved (the row is kept before the change)
        if not isinstance(obj, dict):
            continue
        if isinstance(obj.get("done"), str):
            closed.add(obj["done"])
        elif isinstance(obj.get("cancel"), str):
            closed.add(obj["cancel"])
        elif isinstance(obj.get("id"), str) and isinstance(obj.get("action"), str):
            rows.setdefault(obj["id"], obj)
    return [row for rid, row in rows.items() if rid not in closed]


def pending_count() -> int | None:
    """Rows kept on the box and not yet in the trail (0 when the file is absent; ``None`` when it
    cannot be read: unknown, never shown as none late)."""
    path = deferred_path()
    try:
        if not path.exists():
            return 0
        return len(_pending(path.read_bytes()))
    except OSError as exc:
        logger.warning("endpoint activity late trail rows unreadable: %s", type(exc).__name__)
        return None


def status() -> dict[str, Any]:
    pending = pending_count()
    if pending is None:
        return {"recorded_late": None, "message": UNREADABLE_MESSAGE}
    return {"recorded_late": pending, "message": LATE_MESSAGE if pending else None}


async def _keep(row: dict[str, Any]) -> None:
    def _write() -> None:
        fd = _open_locked(deferred_path(), create=True)
        try:
            _append(fd, row)
        finally:
            _close(fd)

    async with _proc_lock():
        await asyncio.to_thread(_write)


async def cancel(row_id: str) -> None:
    """The change of a kept row was not saved: never write that row."""
    try:
        await _keep({"cancel": row_id})
    except OSError as exc:
        logger.error("endpoint activity late trail row could not be cancelled: %s", type(exc).__name__)


async def flush() -> int:
    """Write the kept rows to the trail, in order. The number written. Raises when the trail is down
    (the rows not written stay kept)."""
    path = deferred_path()
    if not path.exists():
        return 0
    written = 0
    async with _proc_lock():
        fd = await asyncio.to_thread(_open_locked, path, create=False)
        if fd is None:
            return 0
        try:
            rows = _pending(await asyncio.to_thread(_read_all, fd))
            for row in rows:
                details = dict(row.get("details") or {})
                details.update({"recorded_late": True, "changed_at": row.get("at"), "deferred_id": row["id"]})
                await admin_audit_chain.append_admin_audit_entry(
                    database.admin_audit_collection,
                    meta_coll=database.admin_audit_meta_collection,
                    user_id=str(row.get("user_id") or "unknown"),
                    tenant_id=str(row.get("tenant_id") or "global"),
                    action=row["action"],
                    details=details,
                )
                await asyncio.to_thread(_append, fd, {"done": row["id"]})
                written += 1
            if not _pending(await asyncio.to_thread(_read_all, fd)):
                await asyncio.to_thread(os.ftruncate, fd, 0)
        finally:
            await asyncio.to_thread(_close, fd)
    if written:
        logger.info("endpoint activity: %d trail rows written late", written)
    return written


async def flush_quietly() -> int:
    try:
        return await flush()
    except Exception as exc:  # noqa: BLE001 - still kept; retried
        logger.warning("endpoint activity late trail rows not written yet: %s", type(exc).__name__)
        return 0


async def record(
    request: Request | None,
    *,
    user_id: str,
    tenant_id: str,
    action: str,
    details: dict[str, Any],
    off: bool,
) -> str | None:
    """One trail row for a change, before the change is saved.

    ``None``: written to the trail now. A string: an off whose row is kept to be written late (its id,
    for ``cancel`` if the change then cannot be saved). Raises ``TrailUnavailable`` when the change
    must not be made: an on with the trail down, or an off with neither the trail nor the file."""
    await flush_quietly()  # rows kept earlier go first, so the trail keeps the order of changes
    try:
        await admin_audit_chain.record_admin_change(
            request, user_id=user_id, tenant_id=tenant_id, action=action, details=details
        )
        return None
    except Exception as exc:  # noqa: BLE001 - decided below
        if not off:
            logger.error("%s trail write failed; change refused: %s", action, type(exc).__name__)
            raise TrailUnavailable(type(exc).__name__) from exc
        logger.warning("%s trail write failed; off applied, row kept for later: %s", action, type(exc).__name__)
    now = datetime.now(timezone.utc)
    row = {
        "id": uuid.uuid4().hex,
        "at": f"{now:%Y-%m-%dT%H:%M:%S}.{now.microsecond // 1000:03d}Z",
        "user_id": user_id or "unknown",
        "tenant_id": (tenant_id or "global").strip() or "global",
        "action": action,
        "details": {**details, "source_ip": client_ip_for_rate_limit(request) if request is not None else "unknown"},
    }
    try:
        await _keep(row)
    except OSError as exc:
        logger.error("%s: trail down and the late row could not be kept; change refused: %s", action, type(exc).__name__)
        raise TrailUnavailable(type(exc).__name__) from exc
    return row["id"]
