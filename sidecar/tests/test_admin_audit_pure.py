"""audit_chain helpers and verify_audit_chain."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from sidecar.app import config as config_mod
from sidecar.app.admin_audit_chain import list_recent_audit_entries, verify_audit_chain
from sidecar.app.audit_chain import canonical_json_for_hash, compute_entry_hash


def test_canonical_json_for_hash_stable() -> None:
    """Verify canonical json for hash stable."""
    ts = datetime(2024, 1, 2, 3, 4, 5, tzinfo=UTC)
    doc = {
        "seq": 1,
        "timestamp": ts,
        "user_id": "u",
        "tenant_id": "t",
        "action": "act",
        "details": {"a": 1},
        "prev_hash": "abc",
        "nonce": "n1",
    }
    s = canonical_json_for_hash(doc)
    assert "seq" in s and "abc" in s and "nonce" in s
    signed = {**doc, "entry_hash": "deadbeef", "entry_signature": "sig"}
    assert canonical_json_for_hash(signed) == s


def test_compute_entry_hash_prefix_and_nonce() -> None:
    """Verify compute entry hash prefix and nonce."""
    doc = {
        "seq": 1,
        "timestamp": datetime.now(UTC),
        "user_id": "u",
        "tenant_id": "t",
        "action": "a",
        "details": {},
        "prev_hash": None,
        "nonce": "aa",
    }
    h1 = compute_entry_hash(None, doc)
    doc2 = {**doc, "nonce": "bb"}
    h2 = compute_entry_hash(None, doc2)
    assert len(h1) == 64 and len(h2) == 64
    assert h1 != h2


@pytest.mark.asyncio
async def test_verify_audit_chain_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify verify audit chain empty: ok with a signing key, unsigned (not ok) without one (W6-R)."""
    class FakeCursor:
        def __init__(self, rows):
            self._rows = rows

        def sort(self, *_a, **_k):
            return self

        def limit(self, *_a, **_k):
            return self

        async def to_list(self, length=None):
            return list(self._rows)

    class FakeColl:
        def find(self, _q):
            return FakeCursor([])

    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "k" * 44)
    ok, issues = await verify_audit_chain(FakeColl())
    assert ok
    assert [i for i in issues if i.get("reason") not in ("_status", "message")] == []
    assert issues[0] == {"reason": "_status", "status": "empty"}

    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    ok, issues = await verify_audit_chain(FakeColl())
    assert ok is False
    assert issues[0] == {"reason": "_status", "status": "unsigned"}


@pytest.mark.asyncio
async def test_list_recent_audit_entries() -> None:
    """Verify list recent audit entries."""
    class Cursor:
        def sort(self, _k, _d):
            return self

        def limit(self, _n):
            return self

        async def to_list(self, length=None):
            return [{"seq": 2}]

    class Coll:
        def __init__(self):
            self.last_filt = None

        def find(self, filt):
            self.last_filt = filt
            return Cursor()

    c = Coll()
    rows = await list_recent_audit_entries(c, limit=5, tenant_id_filter="acme")
    assert rows == [{"seq": 2}]
    assert c.last_filt == {"tenant_id": "acme"}
