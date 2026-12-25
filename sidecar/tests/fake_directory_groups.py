"""W11 slice 3 round 5: an in-memory ``directory_groups`` Mongo collection for the directory tests.

Mongo is the only copy of the group member lists (``store.list_groups(members=True)`` reads nothing
else), so a test that builds the member index from the store needs one. It does what ``store.py`` uses:
``find(query, projection)`` with ``sort`` / ``limit``, and ``update_one(filter, {"$set": ...}, upsert)``.
``fail_find`` / ``fail_update_at`` make a read, or the n-th write (1-based), raise.
"""

from __future__ import annotations

import copy
from typing import Any


class _Cursor:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self._docs = docs

    def sort(self, key: str, direction: int = 1) -> _Cursor:
        self._docs.sort(key=lambda d: str(d.get(key) or ""), reverse=direction < 0)
        return self

    def limit(self, n: int) -> _Cursor:
        self._docs = self._docs[: int(n)]
        return self

    def __aiter__(self) -> _Cursor:
        return self

    async def __anext__(self) -> dict[str, Any]:
        if not self._docs:
            raise StopAsyncIteration
        return self._docs.pop(0)


class FakeGroupsCollection:
    def __init__(self, docs: list[dict[str, Any]] | None = None, *, fail_find: Exception | None = None,
                 fail_update_at: int | None = None, error: Exception | None = None) -> None:
        self.docs: list[dict[str, Any]] = docs if docs is not None else []
        self.fail_find = fail_find
        self.fail_update_at = fail_update_at
        self.error = error or RuntimeError("database write failed")
        self.updates = 0
        self.finds: list[tuple[dict[str, Any], Any]] = []

    @staticmethod
    def _matches(doc: dict[str, Any], query: dict[str, Any]) -> bool:
        return all(doc.get(k) == v for k, v in query.items())

    def find(self, query: dict[str, Any] | None = None, projection: dict[str, int] | None = None) -> _Cursor:
        self.finds.append((dict(query or {}), projection))
        if self.fail_find is not None:
            raise self.fail_find
        out = []
        for doc in self.docs:
            if self._matches(doc, query or {}):
                row = copy.deepcopy(doc)
                for field, keep in (projection or {}).items():
                    if not keep:
                        row.pop(field, None)
                out.append(row)
        return _Cursor(out)

    async def find_one(self, query: dict[str, Any] | None = None, *_a: Any, **_k: Any) -> dict[str, Any] | None:
        return next((copy.deepcopy(d) for d in self.docs if self._matches(d, query or {})), None)

    async def update_one(self, filt: dict[str, Any], update: dict[str, Any], upsert: bool = False) -> None:
        self.updates += 1
        if self.fail_update_at is not None and self.updates >= self.fail_update_at:
            raise self.error
        changes = copy.deepcopy(update.get("$set") or {})
        for doc in self.docs:
            if self._matches(doc, filt):
                doc.update(changes)
                return
        if upsert:
            self.docs.append({"_id": f"oid-{len(self.docs) + 1}", **copy.deepcopy(filt), **changes})

    def rows(self, tenant: str = "global") -> list[dict[str, Any]]:
        return [d for d in self.docs if d.get("tenant_id") == tenant]
