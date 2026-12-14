"""In-memory RBI sessions collection with MongoDB upsert semantics."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from bson import ObjectId


class FakeRbiMongoStore:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    def _matches(self, doc: dict[str, Any], filt: dict[str, Any]) -> bool:
        for key, expected in filt.items():
            if key == "$or":
                continue
            val = doc.get(key)
            if isinstance(expected, dict):
                if "$gt" in expected and not (val is not None and val > expected["$gt"]):
                    return False
                if "$gt" in expected:
                    continue
                if "$exists" in expected and bool(val is not None) != bool(expected["$exists"]):
                    return False
                if "$nin" in expected and val in (expected["$nin"] or []):
                    return False
                if "$ne" in expected and val == expected["$ne"]:
                    return False
            elif val != expected:
                return False
        return True

    async def find_one(self, filt: dict[str, Any], **kwargs: Any) -> dict[str, Any] | None:
        _ = kwargs
        or_list = filt.get("$or")
        matched = [d for d in self.docs if self._matches(d, {k: v for k, v in filt.items() if k != "$or"})]
        if or_list:
            matched = [d for d in matched if any(self._matches(d, sub) for sub in or_list)]
        if not matched:
            return None
        sort = kwargs.get("sort")
        if sort:
            key, direction = sort[0]
            matched.sort(key=lambda d: d.get(key) or "", reverse=direction < 0)
        return matched[0]

    async def count_documents(self, filt: dict[str, Any]) -> int:
        if "$or" in filt:
            return sum(
                1
                for d in self.docs
                if all(
                    k == "$or" or self._matches(d, {k: v})
                    for k, v in filt.items()
                    if k != "$or"
                )
                and any(self._matches(d, sub) for sub in filt["$or"])
            )
        return sum(1 for d in self.docs if self._matches(d, filt))

    async def insert_one(self, doc: dict[str, Any]):
        self.docs.append(dict(doc))
        return SimpleNamespace(inserted_id=ObjectId())

    async def update_one(self, filt: dict[str, Any], update: dict[str, Any], upsert: bool = False):
        set_doc = dict(update.get("$set") or {})
        set_on_insert = dict(update.get("$setOnInsert") or {})
        overlap = set(set_doc.keys()) & set(set_on_insert.keys())
        if overlap:
            raise ValueError(
                f"Updating the path '{next(iter(overlap))}' would create a conflict at '{next(iter(overlap))}'"
            )

        existing = await self.find_one(filt)
        if existing is None:
            if not upsert:
                return SimpleNamespace(modified_count=0, matched_count=0, upserted_id=None)
            new_doc = dict(set_on_insert)
            new_doc.update(set_doc)
            if "rbi_session_id" in filt:
                new_doc["rbi_session_id"] = filt["rbi_session_id"]
            if "kasm_id" in filt:
                new_doc["kasm_id"] = filt["kasm_id"]
            self.docs.append(new_doc)
            return SimpleNamespace(modified_count=0, matched_count=0, upserted_id=ObjectId())

        existing.update(set_doc)
        return SimpleNamespace(modified_count=1, matched_count=1, upserted_id=None)

    def _query_match(self, doc: dict[str, Any], filt: dict[str, Any]) -> bool:
        for key, expected in filt.items():
            if key == "$or":
                if not any(self._query_match(doc, sub) for sub in expected):
                    return False
                continue
            val = doc.get(key)
            if isinstance(expected, dict):
                if "$gt" in expected and not (val is not None and val > expected["$gt"]):
                    return False
                if "$exists" in expected and bool(val is not None) != bool(expected["$exists"]):
                    return False
                if "$ne" in expected and val == expected["$ne"]:
                    return False
                if "$nin" in expected and val in (expected["$nin"] or []):
                    return False
            elif val != expected:
                return False
        return True

    def find(self, filt: dict[str, Any]):
        store = self

        class _Cur:
            def sort(self, *_a, **_k):
                return self

            def limit(self, *_n):
                return self

            def skip(self, *_n):
                return self

            async def to_list(self, length=None):
                out = [d for d in store.docs if store._query_match(d, filt)]
                return out[: (length or 200)]

        return _Cur()