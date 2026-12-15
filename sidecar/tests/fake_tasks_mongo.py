"""In-process Mongo stand-in for the shared ``tasks`` collection (W4-TASKS)."""

from __future__ import annotations

import asyncio
import copy
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

from pymongo.errors import DuplicateKeyError


def _match(doc: dict[str, Any], flt: dict[str, Any]) -> bool:
    if not flt:
        return True
    if "$or" in flt:
        rest = {k: v for k, v in flt.items() if k != "$or"}
        if rest and not _match(doc, rest):
            return False
        return any(_match(doc, branch) for branch in flt["$or"])
    for k, v in flt.items():
        cur = doc.get(k)
        if isinstance(v, dict):
            if "$ne" in v and cur == v["$ne"]:
                return False
            if "$in" in v and cur not in v["$in"]:
                return False
            if "$nin" in v and cur in v["$nin"]:
                return False
            if "$exists" in v:
                exists = k in doc
                if bool(v["$exists"]) != exists:
                    return False
            if "$lte" in v:
                if cur is None or cur > v["$lte"]:
                    return False
            if "$gte" in v:
                if cur is None or cur < v["$gte"]:
                    return False
            if "$lt" in v:
                if cur is None or cur >= v["$lt"]:
                    return False
            if "$gt" in v:
                if cur is None or cur <= v["$gt"]:
                    return False
        elif cur != v:
            return False
    return True


class _Cursor:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows

    def sort(self, key: str, direction: int = 1):
        self.rows.sort(key=lambda r: r.get(key) or datetime.min.replace(tzinfo=timezone.utc), reverse=direction < 0)
        return self

    def limit(self, n: int):
        self.rows = self.rows[:n]
        return self

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        if length is None:
            return list(self.rows)
        return list(self.rows[:length])

    def __aiter__(self):
        self._it = iter(self.rows)
        return self

    async def __anext__(self):
        try:
            return next(self._it)
        except StopIteration as exc:
            raise StopAsyncIteration from exc


class FakeTasksColl:
    """Motor-ish collection with atomic ``find_one_and_update`` for terminal guards."""

    name = "tasks"

    def __init__(self) -> None:
        self.docs: dict[Any, dict[str, Any]] = {}
        self.indexes: list[tuple[Any, dict[str, Any]]] = []
        self._lock = asyncio.Lock()
        self.fail_reads = False
        self.fail_writes = False

    def _raise_if_down(self, *, write: bool = False) -> None:
        if write and self.fail_writes:
            raise RuntimeError("mongo write failed")
        if (not write) and self.fail_reads:
            raise RuntimeError("mongo read failed")

    async def find_one(self, flt: dict[str, Any], projection=None):
        self._raise_if_down()
        async with self._lock:
            for d in self.docs.values():
                if _match(d, flt):
                    return copy.deepcopy(d)
            return None

    def find(self, flt: dict[str, Any] | None = None, projection=None):
        self._raise_if_down()
        flt = flt or {}
        rows = [copy.deepcopy(d) for d in self.docs.values() if _match(d, flt)]
        return _Cursor(rows)

    async def insert_one(self, doc: dict[str, Any]):
        self._raise_if_down(write=True)
        async with self._lock:
            _id = doc["_id"]
            if _id in self.docs:
                raise DuplicateKeyError("E11000 duplicate key")
            self.docs[_id] = copy.deepcopy(doc)
            return SimpleNamespace(inserted_id=_id)

    async def delete_one(self, flt: dict[str, Any]):
        self._raise_if_down(write=True)
        async with self._lock:
            for key, d in list(self.docs.items()):
                if _match(d, flt):
                    self.docs.pop(key, None)
                    return SimpleNamespace(deleted_count=1)
            return SimpleNamespace(deleted_count=0)

    async def delete_many(self, flt: dict[str, Any]):
        self._raise_if_down(write=True)
        async with self._lock:
            keys = [k for k, d in self.docs.items() if _match(d, flt)]
            for k in keys:
                self.docs.pop(k, None)
            return SimpleNamespace(deleted_count=len(keys))

    async def count_documents(self, flt: dict[str, Any] | None = None) -> int:
        self._raise_if_down()
        flt = flt or {}
        async with self._lock:
            return sum(1 for d in self.docs.values() if _match(d, flt))

    def _apply_update(self, target: dict[str, Any], update: dict[str, Any]) -> None:
        target.update(update.get("$set", {}))
        for k, n in update.get("$inc", {}).items():
            target[k] = target.get(k, 0) + n
        for k in update.get("$unset", {}):
            target.pop(k, None)

    async def find_one_and_update(
        self,
        flt: dict[str, Any],
        update: dict[str, Any],
        upsert: bool = False,
        return_document: Any = None,
        **_kw: Any,
    ):
        self._raise_if_down(write=True)
        async with self._lock:
            target = next((d for d in self.docs.values() if _match(d, flt)), None)
            if target is None:
                if not upsert:
                    return None
                _id = flt.get("_id")
                if _id is None:
                    raise AssertionError("upsert without _id")
                if _id in self.docs:
                    raise DuplicateKeyError("E11000 duplicate key")
                target = {"_id": _id}
                self.docs[_id] = target
                target.update(update.get("$setOnInsert", {}))
            self._apply_update(target, update)
            return copy.deepcopy(target)

    async def update_one(self, flt: dict[str, Any], update: dict[str, Any], upsert: bool = False):
        self._raise_if_down(write=True)
        async with self._lock:
            target = next((d for d in self.docs.values() if _match(d, flt)), None)
            inserted = False
            if target is None:
                if not upsert:
                    return SimpleNamespace(modified_count=0, matched_count=0)
                _id = flt.get("_id")
                if _id is None:
                    raise AssertionError("upsert without _id")
                if _id in self.docs:
                    raise DuplicateKeyError("E11000 duplicate key")
                target = {"_id": _id}
                self.docs[_id] = target
                inserted = True
            if inserted:
                target.update(update.get("$setOnInsert", {}))
            self._apply_update(target, update)
            return SimpleNamespace(modified_count=1, matched_count=1)

    def list_indexes(self):
        async def _empty():
            if False:  # pragma: no cover
                yield {}

        return _empty()

    async def create_index(self, keys, **kwargs):
        self.indexes.append((keys, dict(kwargs)))
        return kwargs.get("name") or "idx"

    async def drop_index(self, name: str) -> None:
        return None


def install_tasks_mongo(monkeypatch, database_mod, *, also: dict[str, Any] | None = None) -> FakeTasksColl:
    """Patch ``authenticated_collection`` so ``tasks`` (and optional others) use fakes."""
    tasks = FakeTasksColl()
    extra = dict(also or {})

    def _auth(name: str):
        key = str(name or "").strip()
        if key == "tasks":
            return tasks
        if key in extra:
            return extra[key]
        return None

    monkeypatch.setattr(database_mod, "authenticated_collection", _auth)
    return tasks
