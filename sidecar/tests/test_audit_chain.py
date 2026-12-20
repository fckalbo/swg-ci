"""audit_chain: write_audit_entry, compute_entry_hash, verify_chain (mock Motor-style collection)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from bson import ObjectId

from sidecar.app import config as config_mod
from sidecar.app.audit_chain import compute_entry_hash, verify_chain, write_audit_entry


class _MemCursor:
    def __init__(self, parent: "MemoryColl", query: dict[str, Any]) -> None:
        self._parent = parent
        self._query = query
        self._sort_key = "seq"
        self._sort_dir = 1
        self._lim: int | None = None

    def sort(self, key: str, direction: int) -> "_MemCursor":
        self._sort_key = key
        self._sort_dir = direction
        return self

    def limit(self, n: int) -> "_MemCursor":
        self._lim = n
        return self

    def _filtered(self) -> list[dict[str, Any]]:
        rows = list(self._parent.rows)
        eh = self._query.get("entry_hash")
        if isinstance(eh, dict) and eh.get("$exists") is True:
            rows = [r for r in rows if r.get("entry_hash") is not None]
        return rows

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        rev = self._sort_dir == -1

        def keyf(d: dict[str, Any]):
            return d.get(self._sort_key)

        out = sorted(self._filtered(), key=keyf, reverse=rev)
        if self._lim is not None:
            out = out[: self._lim]
        return out


class MemoryColl:
    """Minimal async collection for audit_chain unit tests."""

    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    def find(self, query: dict[str, Any] | None = None) -> _MemCursor:
        return _MemCursor(self, dict(query or {}))

    async def insert_one(self, doc: dict[str, Any]) -> Any:
        row = dict(doc)
        if "_id" not in row:
            row["_id"] = ObjectId()
        self.rows.append(row)

        class _Ins:
            def __init__(self, oid: ObjectId) -> None:
                self.inserted_id = oid

        return _Ins(row["_id"])

    async def update_one(self, filt: dict[str, Any], upd: dict[str, Any]) -> Any:
        for r in self.rows:
            if r.get("_id") == filt.get("_id"):
                r.update(upd.get("$set", {}))
                return type("R", (), {"modified_count": 1})()
        return type("R", (), {"modified_count": 0})()


class _FakeMeta:
    def __init__(self) -> None:
        self.doc: dict[str, Any] | None = None

    @property
    def _seq(self) -> int:
        return int((self.doc or {}).get("last_seq") or 0)

    @_seq.setter
    def _seq(self, value: int) -> None:
        if self.doc is None:
            self.doc = {"_id": "singleton", "last_seq": 0, "head_hash": None}
        self.doc["last_seq"] = int(value)

    @property
    def _head_hash(self) -> str | None:
        return (self.doc or {}).get("head_hash")

    @_head_hash.setter
    def _head_hash(self, value: str | None) -> None:
        if self.doc is None:
            self.doc = {"_id": "singleton", "last_seq": 0, "head_hash": None}
        self.doc["head_hash"] = value

    async def find_one(self, filt: dict | None = None, **_kw: Any) -> dict | None:
        if self.doc is None:
            return None
        if (filt or {}).get("_id") == "singleton":
            return dict(self.doc)
        return dict(self.doc)

    async def find_one_and_update(self, _filt: dict, upd: dict, upsert: bool = True, **_kw: Any) -> dict:
        if self.doc is None:
            self.doc = {"_id": "singleton", "last_seq": 0, "head_hash": None}
        self.doc["last_seq"] += upd["$inc"]["last_seq"]
        return dict(self.doc)

    async def update_one(self, _filt: dict, upd: dict, **_kw: Any) -> Any:
        assert self.doc is not None
        self.doc.update(upd.get("$set") or {})
        return type("R", (), {"modified_count": 1})()


@pytest.mark.asyncio
async def test_write_audit_entry_computes_entry_hash_and_nonce() -> None:
    """Verify write audit entry computes entry hash and nonce."""
    coll = MemoryColl()
    meta = _FakeMeta()
    doc = await write_audit_entry(
        coll,
        meta,
        {"user_id": "u", "tenant_id": "t", "action": "x", "details": {"a": 1}},
    )
    assert doc.get("entry_hash") and len(doc["entry_hash"]) == 64
    assert doc.get("nonce") and len(doc["nonce"]) == 32
    assert doc.get("prev_hash") is None
    row = coll.rows[0]
    assert row.get("entry_hash") == doc["entry_hash"]
    exp = compute_entry_hash(None, row)
    assert exp == row["entry_hash"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "n_rows,tamper",
    [
        (0, None),
        (1, None),
        (3, None),
        (2, "mutate_hash"),
        (2, "remove_first"),
    ],
    ids=["empty", "single", "multi", "tampered_entry", "missing_first"],
)
@pytest.mark.parametrize("signed", [True, False], ids=["key", "no_key"])
async def test_verify_chain_parametrized(
    n_rows: int, tamper: str | None, signed: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify verify chain parametrized."""
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "k" * 44 if signed else "")
    coll = MemoryColl()
    meta = _FakeMeta()
    for i in range(n_rows):
        await write_audit_entry(
            coll,
            meta,
            {
                "user_id": "u",
                "tenant_id": "t",
                "action": f"act_{i}",
                "details": {"i": i},
            },
        )
    if tamper == "mutate_hash" and coll.rows:
        coll.rows[-1]["entry_hash"] = "0" * 64
    if tamper == "remove_first" and len(coll.rows) >= 2:
        coll.rows.pop(0)

    ok, issues = await verify_chain(coll)
    def _hard(iss):
        return [i for i in iss if i.get("reason") not in ("_status", "message")]

    if tamper is None:
        # W6-R (ruling L3141): the links hold either way, but only a signed trail (or an empty one
        # with a key) is ok; nobody can prove unsigned rows were not edited.
        assert _hard(issues) == []
        assert ok is signed
    else:
        assert not ok
        assert issues
