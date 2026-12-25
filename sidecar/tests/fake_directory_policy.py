"""W11 slice 3 round 6: an in-memory ``directory_sync_policy`` Mongo collection for the directory tests.

The sync policy is saved to Mongo or not at all (``store.PolicyNotSaved``), and a database error never
reads as the in-process copy (``store.PolicyUnreadable``), so a test that saves or reads the policy needs
one. It does what ``store.py`` uses: ``find_one({"tenant_id": ...})`` and
``update_one({"tenant_id": ...}, {"$set": ...}, upsert=True)``. ``fail_find`` / ``fail_update`` raise.
"""

from __future__ import annotations

from typing import Any


class FakePolicyCollection:
    def __init__(self, docs: dict[str, dict[str, Any]] | None = None) -> None:
        self.docs: dict[str, dict[str, Any]] = {tid: {**doc, "tenant_id": tid} for tid, doc in (docs or {}).items()}
        self.finds = 0
        self.updates: list[tuple[dict[str, Any], dict[str, Any]]] = []
        self.fail_find: Exception | None = None
        self.fail_update: Exception | None = None

    async def find_one(self, query: dict[str, Any], *_a: Any, **_k: Any) -> dict[str, Any] | None:
        self.finds += 1
        if self.fail_find is not None:
            raise self.fail_find
        doc = self.docs.get(query.get("tenant_id"))
        return dict(doc) if doc else None

    async def update_one(self, filt: dict[str, Any], update: dict[str, Any], **_k: Any) -> None:
        if self.fail_update is not None:
            raise self.fail_update
        self.updates.append((filt, update))
        tid = filt["tenant_id"]
        self.docs[tid] = {**self.docs.get(tid, {}), **update["$set"]}
