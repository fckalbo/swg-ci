"""Shared Mongo-backed task store (TTL 30 days + row cap) with host import.

Every gunicorn worker and restart reads/writes the same ``tasks`` collection.
The in-process dict is only a read cache refreshed from Mongo. When Mongo is
unavailable the store raises ``TaskStoreUnavailable`` so the API can return 503
instead of a per-worker partial list.

Terminal rows never reopen: one conditional write path
(``state`` not in done/failed/cancelled, or new state equals old) used by
adapters and host refresh alike.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError, PyMongoError

from .. import database
from .host_import import DEFAULT_HOST_TASKS_DIR, import_host_tasks

logger = logging.getLogger(__name__)

TTL_DAYS = 30
TTL_SECONDS = TTL_DAYS * 24 * 3600
ROW_CAP = 2000
INDEX_RETRY_SECONDS = 300
HOST_POLL_SECONDS = 15
TASKS_COLLECTION = "tasks"
_TERMINAL_STATES = frozenset({"done", "failed", "cancelled"})


class TaskStoreUnavailable(RuntimeError):
    """Shared Mongo task store cannot be reached."""

    def __init__(self, message: str = "task list unavailable") -> None:
        super().__init__(message)


def _parse_iso(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _doc_to_row(doc: dict[str, Any]) -> dict[str, Any]:
    row = {k: v for k, v in doc.items() if k != "_id"}
    if "id" not in row:
        row["id"] = str(doc.get("_id") or "")
    ua = row.get("updated_at")
    if isinstance(ua, datetime):
        row["updated_at"] = _iso(ua)
    return row


def _row_to_fields(row: dict[str, Any]) -> dict[str, Any]:
    """Mongo ``$set`` payload: API shape plus datetime ``updated_at`` for TTL."""
    fields = dict(row)
    fields.pop("_id", None)
    tid = str(fields.get("id") or "").strip()
    fields["id"] = tid
    ua = _parse_iso(fields.get("updated_at")) or datetime.now(timezone.utc)
    fields["updated_at"] = ua
    return fields


class TaskStore:
    """Mongo-backed store shared across workers. Host files merge read-only on refresh."""

    def __init__(
        self,
        *,
        host_dir: Path | str | None = DEFAULT_HOST_TASKS_DIR,
        collection: Any | None = None,
    ) -> None:
        self._lock = asyncio.Lock()
        self._by_id: dict[str, dict[str, Any]] = {}
        self._host_dir = Path(host_dir) if host_dir is not None else None
        self._last_host_refresh = 0.0
        self._host_skipped = 0
        self._collection_override = collection
        self._indexes_ensured = False
        self._indexes_retry_at = 0.0

    def _collection(self):
        if self._collection_override is not None:
            return self._collection_override
        return database.authenticated_collection(TASKS_COLLECTION)

    def _require_collection(self):
        coll = self._collection()
        if coll is None:
            raise TaskStoreUnavailable("task list unavailable")
        return coll

    async def _ensure_indexes(self, coll) -> None:
        if self._indexes_ensured:
            return
        now = time.monotonic()
        if now < self._indexes_retry_at:
            return
        try:
            await database.ensure_ttl_index(
                coll,
                keys=[("updated_at", 1)],
                expire_after_seconds=TTL_SECONDS,
                name="updated_at_ttl",
            )
        except Exception:  # noqa: BLE001 — index ensure must not block reads/writes forever
            # Retry later (not on every write); _enforce_bounds still deletes expired rows meanwhile.
            self._indexes_retry_at = now + INDEX_RETRY_SECONDS
            logger.warning("tasks: could not ensure TTL index on %s", TASKS_COLLECTION, exc_info=True)
            return
        self._indexes_ensured = True

    async def upsert(self, task: dict[str, Any]) -> dict[str, Any]:
        """Write a task row atomically. Terminal rows never change to a different state."""
        tid = str(task.get("id") or "").strip()
        if not tid:
            raise ValueError("task id required")
        row = dict(task)
        row["id"] = tid
        new_state = row.get("state")
        fields = _row_to_fields(row)
        coll = self._require_collection()
        await self._ensure_indexes(coll)

        # Conditional update: non-terminal, or same terminal state (field refresh).
        filt: dict[str, Any] = {
            "_id": tid,
            "$or": [
                {"state": {"$nin": list(_TERMINAL_STATES)}},
                {"state": new_state},
            ],
        }
        try:
            updated = await coll.find_one_and_update(
                filt,
                {"$set": fields},
                upsert=False,
                return_document=ReturnDocument.AFTER,
            )
        except (PyMongoError, OSError) as exc:
            raise TaskStoreUnavailable("task list unavailable") from exc

        if updated is not None:
            out = _doc_to_row(updated)
            async with self._lock:
                self._by_id[tid] = dict(out)
                await self._enforce_bounds(coll)
            return dict(out)

        try:
            existing = await coll.find_one({"_id": tid})
        except (PyMongoError, OSError) as exc:
            raise TaskStoreUnavailable("task list unavailable") from exc

        if existing is not None:
            old_state = existing.get("state")
            logger.warning(
                "tasks: refusing transition of terminal task id=%s from %s to %s",
                tid,
                old_state,
                new_state,
            )
            out = _doc_to_row(existing)
            async with self._lock:
                self._by_id[tid] = dict(out)
            return dict(out)

        # Missing: insert. DuplicateKeyError → raced with another writer; retry once.
        doc = {"_id": tid, **fields}
        try:
            await coll.insert_one(doc)
        except DuplicateKeyError:
            try:
                updated = await coll.find_one_and_update(
                    filt,
                    {"$set": fields},
                    upsert=False,
                    return_document=ReturnDocument.AFTER,
                )
            except (PyMongoError, OSError) as exc:
                raise TaskStoreUnavailable("task list unavailable") from exc
            if updated is not None:
                out = _doc_to_row(updated)
                async with self._lock:
                    self._by_id[tid] = dict(out)
                    await self._enforce_bounds(coll)
                return dict(out)
            try:
                existing = await coll.find_one({"_id": tid})
            except (PyMongoError, OSError) as exc:
                raise TaskStoreUnavailable("task list unavailable") from exc
            if existing is None:
                raise TaskStoreUnavailable("task list unavailable")
            logger.warning(
                "tasks: refusing transition of terminal task id=%s from %s to %s",
                tid,
                existing.get("state"),
                new_state,
            )
            out = _doc_to_row(existing)
            async with self._lock:
                self._by_id[tid] = dict(out)
            return dict(out)
        except (PyMongoError, OSError) as exc:
            raise TaskStoreUnavailable("task list unavailable") from exc

        out = _doc_to_row(doc)
        async with self._lock:
            self._by_id[tid] = dict(out)
            await self._enforce_bounds(coll)
        return dict(out)

    async def get(self, task_id: str) -> dict[str, Any] | None:
        tid = str(task_id).strip()
        coll = self._require_collection()
        try:
            doc = await coll.find_one({"_id": tid})
        except (PyMongoError, OSError) as exc:
            raise TaskStoreUnavailable("task list unavailable") from exc
        if not doc:
            async with self._lock:
                self._by_id.pop(tid, None)
            return None
        out = _doc_to_row(doc)
        async with self._lock:
            self._by_id[tid] = dict(out)
        return dict(out)

    async def list_all(self) -> list[dict[str, Any]]:
        coll = self._require_collection()
        try:
            cursor = coll.find({})
            if hasattr(cursor, "to_list"):
                docs = await cursor.to_list(length=ROW_CAP + 100)
            else:
                docs = [doc async for doc in cursor]
        except (PyMongoError, OSError, TypeError) as exc:
            raise TaskStoreUnavailable("task list unavailable") from exc
        rows = [_doc_to_row(d) for d in docs]
        async with self._lock:
            self._by_id = {str(r["id"]): dict(r) for r in rows if r.get("id")}
        return [dict(r) for r in rows]

    async def delete(self, task_id: str) -> None:
        tid = str(task_id).strip()
        coll = self._require_collection()
        try:
            await coll.delete_one({"_id": tid})
        except (PyMongoError, OSError) as exc:
            raise TaskStoreUnavailable("task list unavailable") from exc
        async with self._lock:
            self._by_id.pop(tid, None)

    async def refresh_host_tasks(self, *, force: bool = False) -> int:
        if self._host_dir is None:
            return 0
        now = time.monotonic()
        if not force and (now - self._last_host_refresh) < HOST_POLL_SECONDS:
            return 0
        self._last_host_refresh = now
        # Ensure Mongo is reachable before merging host files (no partial worker view).
        self._require_collection()
        result = import_host_tasks(self._host_dir)
        self._host_skipped = result.skipped
        for task in result.tasks:
            tid = str(task["id"])
            try:
                existing = await self.get(tid)
            except TaskStoreUnavailable:
                raise
            if existing and existing.get("source") != "host":
                # Sidecar-owned id wins; do not overwrite with host file.
                continue
            # Same atomic write path as adapters (terminal never reopens).
            await self.upsert(dict(task))
        if result.skipped:
            logger.info(
                "host tasks import: imported=%s skipped=%s dir=%s",
                result.imported,
                result.skipped,
                self._host_dir,
            )
        return result.imported

    async def _enforce_bounds(self, coll) -> None:
        """Drop expired rows (TTL backup) and enforce the row cap."""
        cutoff = datetime.now(timezone.utc) - timedelta(days=TTL_DAYS)
        try:
            await coll.delete_many({"updated_at": {"$lt": cutoff}})
            count = await coll.count_documents({})
        except (PyMongoError, OSError, TypeError):
            logger.debug("tasks: bound enforcement skipped", exc_info=True)
            return
        if count <= ROW_CAP:
            return
        try:
            cursor = coll.find({})
            if hasattr(cursor, "to_list"):
                docs = await cursor.to_list(length=count + 10)
            else:
                docs = [doc async for doc in cursor]
        except (PyMongoError, OSError, TypeError):
            return
        # Only finished rows are ever evicted (oldest first): a running/waiting task is never
        # dropped to make room. If live rows alone exceed the cap, keep them and say so.
        finished = sorted(
            (d for d in docs if d.get("state") in _TERMINAL_STATES),
            key=lambda d: (
                _parse_iso(d.get("ended_at"))
                or _parse_iso(d.get("updated_at"))
                or datetime.min.replace(tzinfo=timezone.utc),
            ),
        )
        drop_n = max(0, len(docs) - ROW_CAP)
        if drop_n > len(finished):
            logger.warning(
                "tasks: %s rows exceed cap %s; only %s finished rows can be evicted, live rows kept",
                len(docs),
                ROW_CAP,
                len(finished),
            )
        for doc in finished[:drop_n]:
            tid = doc.get("_id") or doc.get("id")
            if tid is None:
                continue
            try:
                await coll.delete_one({"_id": tid})
            except (PyMongoError, OSError):
                continue
            self._by_id.pop(str(tid), None)


_STORE: TaskStore | None = None


def get_store() -> TaskStore:
    global _STORE
    if _STORE is None:
        _STORE = TaskStore()
    return _STORE


def reset_store_for_tests(store: TaskStore | None = None) -> TaskStore:
    global _STORE
    _STORE = store if store is not None else TaskStore(host_dir=None)
    return _STORE
