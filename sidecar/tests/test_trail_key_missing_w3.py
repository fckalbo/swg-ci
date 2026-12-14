"""W3-S2 / F-149: with the trail key missing, unsigned lag is never adopted.

Unsigned rows after the signed end are reported as ``unsigned_after_seq N``; the head
signature is kept.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from sidecar.app import audit_chain
from sidecar.app import config as config_mod
from sidecar.tests.test_audit_chain_verify_w2 import KEY, MemColl, MemMeta, _write


@pytest.fixture
def signing_key(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    return KEY


def _freeze_signed_head(coll: MemColl, meta: MemMeta, head_seq: int) -> str:
    """Point the signed head at ``head_seq`` and return the head_signature that must survive."""
    row = coll.by_seq(head_seq)
    head_at = row["timestamp"].isoformat() if isinstance(row["timestamp"], datetime) else str(row["timestamp"])
    kid = audit_chain.signing_key_id()
    fs = meta.doc.get("first_signed_seq")
    sig = audit_chain.compute_head_signature(
        head_seq, row["entry_hash"], head_at, kid, first_signed_seq=fs
    )
    meta.doc.update(
        {
            "head_seq": head_seq,
            "head_hash": row["entry_hash"],
            "head_at": head_at,
            "head_signing_key_id": kid,
            "head_signature": sig,
            "last_seq": int(meta.doc.get("last_seq") or head_seq),
        }
    )
    return str(sig)


async def _append_unsigned_beyond_head(coll: MemColl, meta: MemMeta, *, head_seq: int) -> None:
    """Simulate a crash: unsigned row exists past the signed head (no head meta update)."""
    prev = coll.by_seq(head_seq)
    seq = head_seq + 1
    rec = {
        "seq": seq,
        "timestamp": datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc),
        "user_id": "attacker",
        "tenant_id": "global",
        "action": "forged_unsigned",
        "details": {"state": "completed"},
        "prev_hash": prev["entry_hash"],
        "nonce": "a" * 32,
        "signing_state": "unsigned",
    }
    rec["entry_hash"] = audit_chain.compute_entry_hash(prev["entry_hash"], rec)
    coll.rows.append(rec)
    meta.doc["last_seq"] = seq


@pytest.mark.asyncio
async def test_key_missing_unsigned_lag_is_not_adopted(signing_key: str, monkeypatch) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    kept_sig = _freeze_signed_head(coll, meta, 2)
    # Crash: unsigned tip beyond the signed head (row 3), head meta still at 2.
    await _append_unsigned_beyond_head(coll, meta, head_seq=2)
    assert int(meta.doc["head_seq"]) == 2
    assert int(meta.doc["last_seq"]) == 3

    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    repaired = await audit_chain.repair_lagging_audit_head(coll, meta)
    assert repaired == 0
    assert int(meta.doc["head_seq"]) == 2
    assert meta.doc.get("head_signature") == kept_sig


@pytest.mark.asyncio
async def test_key_missing_reports_unsigned_after_seq(signing_key: str, monkeypatch) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    kept_sig = _freeze_signed_head(coll, meta, 2)
    await _append_unsigned_beyond_head(coll, meta, head_seq=2)

    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    # Repair must not adopt (same as the sibling test); verify reports the boundary.
    assert await audit_chain.repair_lagging_audit_head(coll, meta) == 0
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["status"] == "key_missing"
    assert rep.get("unsigned_after_seq") == 2
    assert meta.doc.get("head_signature") == kept_sig
    assert rep["ok"] is False
