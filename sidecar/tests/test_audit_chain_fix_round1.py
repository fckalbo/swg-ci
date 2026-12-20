"""W2-G fix round 1 (CTO review): unsigned production, signed head, other_key, rollback detection."""

from __future__ import annotations

import hashlib
import hmac
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sidecar.app import admin_audit_chain
from sidecar.app import audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.tests.test_audit_chain_verify_w2 import BoxKey, KEY, MemColl, MemMeta, T0, _write

KEY_B = "b" * 44
OTHER_KEY = "c" * 44


def _kid(key_text: str) -> str:
    return hashlib.sha256(key_text.encode()).hexdigest()[:16]


def _import_chain(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    root = Path(__file__).resolve().parents[2]
    child = os.environ.copy()
    for key in ("PYTHONPATH", "AUDIT_CHAIN_SIGNING_KEY"):
        child.pop(key, None)
    child.update(
        {
            "ENVIRONMENT": "production",
            "DEV_MODE": "false",
            "METRICS_REQUIRE_AUTH": "true",
            "ADMIN_PASSWORD_HASH": "$2b$12$testhashforproductionguardchecks",
            "CLASSIFY_RATE_LIMIT_RPS": "100",
            "ADMIN_ALLOW_BASIC_AUTH": "false",
            "SWG_LICENSE_AUTO_ACTIVATE": "false",
            **env,
        }
    )
    child.setdefault("PYTHONPATH", str(root))
    return subprocess.run(
        [sys.executable, "-c", "from sidecar.app import audit_chain"],
        cwd=str(root),
        env=child,
        capture_output=True,
        text=True,
        timeout=120,
    )


# --- P1: production starts without key; unsigned rows; verify unsigned ---


def test_production_imports_and_starts_without_signing_key() -> None:
    res = _import_chain({})
    assert res.returncode == 0, (res.stderr + res.stdout)[-2000:]


@pytest.mark.asyncio
async def test_rows_are_explicitly_unsigned_without_signing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    coll, meta = MemColl(), MemMeta()
    row = await audit_chain.write_audit_entry(
        coll, meta, {"user_id": "u", "tenant_id": "global", "action": "test", "details": {}}
    )
    assert row.get("signing_state") == "unsigned"
    assert "entry_signature" not in row or row.get("entry_signature") is None


@pytest.mark.asyncio
async def test_verify_reports_unsigned_not_intact_without_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    coll, meta = MemColl(), MemMeta()
    await audit_chain.write_audit_entry(coll, meta, {"user_id": "u", "tenant_id": "t", "action": "a", "details": {}})
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["status"] == "unsigned"
    assert rep["status"] != "intact"
    assert any("no usable signing key" in str(m).lower() for m in rep.get("messages", []))


@pytest.mark.asyncio
async def test_verify_is_intact_with_key_present(signing_key: str, monkeypatch: pytest.MonkeyPatch) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 3)
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["ok"] is True and rep["status"] == "intact"


@pytest.mark.asyncio
async def test_signing_stopped_after_key_had_been_used(signing_key: str, monkeypatch: pytest.MonkeyPatch) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    # simulate unsigned row after signed era (append without sig)
    row = dict(coll.by_seq(2))
    third = {
        "seq": 3,
        "timestamp": datetime(2026, 11, 30, 9, 0, tzinfo=timezone.utc),
        "user_id": "u",
        "tenant_id": "global",
        "action": "after",
        "details": {},
        "prev_hash": row["entry_hash"],
        "nonce": "deadbeefdeadbeef",
        "signing_state": "unsigned",
    }
    third["entry_hash"] = audit_chain.compute_entry_hash(row["entry_hash"], third)
    coll.rows.append(third)
    meta.doc["head_hash"] = third["entry_hash"]
    meta.doc["head_seq"] = 3
    meta.doc["last_seq"] = 3
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["ok"] is False
    assert rep["status"] in ("key_missing", "tampered")
    assert {"seq": 3, "reason": "signing_stopped_at"} in rep["issues"], rep["issues"]
    assert any("signing stopped at row 3" in m.lower() for m in rep.get("messages", []))


# --- P2: signed head + checkpoint rollback attack ---


@pytest.mark.asyncio
async def test_checkpoint_tail_rollback_is_not_intact(signing_key: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Checkpoint at 500, rows to 1200, delete 501-1200, rewind meta head: must fail verify."""
    coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
    await _write(coll, meta, 500)
    monkeypatch.setattr(admin_audit_chain, "get_box_identity", lambda: box)
    cp = await audit_chain.make_checkpoint(coll, cps, identity=box, now=T0)
    assert cp is not None and cp["_id"] == 500
    await _write(coll, meta, 700, start=500)
    # Attack: rewind to row 500 only
    keep = {r["seq"]: r for r in coll.rows if r["seq"] <= 500}
    coll.rows = list(keep.values())
    head500 = coll.by_seq(500)
    meta.doc.update(
        {
            "last_seq": 500,
            "head_hash": head500["entry_hash"],
            "head_seq": 500,
            "head_at": head500["timestamp"].isoformat()
            if isinstance(head500["timestamp"], datetime)
            else str(head500["timestamp"]),
        }
    )
    # Forge unsigned meta head (attacker has Mongo, not .env key)
    meta.doc.pop("head_signature", None)
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta, checkpoints_coll=cps, public_pem=box.public_pem)
    assert rep["ok"] is False
    assert rep["status"] not in ("intact",)


@pytest.mark.asyncio
async def test_meta_last_seq_must_match_highest_row(signing_key: str) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 5)
    meta.doc["last_seq"] = 4
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["ok"] is False
    assert any(i.get("reason") == "meta_seq_mismatch" for i in rep["issues"])


# --- P4: other_key vs tampered ---


@pytest.mark.asyncio
async def test_rows_signed_with_other_key_report_other_key_not_intact(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", OTHER_KEY)
    coll, meta = MemColl(), MemMeta()
    kid_other = _kid(OTHER_KEY)
    # row signed under OTHER_KEY
    row = await audit_chain.write_audit_entry(
        coll, meta, {"user_id": "u", "tenant_id": "global", "action": "old", "details": {}}
    )
    assert row["signing_key_id"] == kid_other
    # verify with current key (OTHER_KEY) — intact
    assert (await audit_chain.verify_chain_report(coll, meta_coll=meta))["status"] == "intact"
    # new appliance key, same mongo
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY_B)
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["status"] == "other_key"
    assert rep["ok"] is False
    assert not any(i.get("reason") == "signature_mismatch" for i in rep["issues"])


@pytest.mark.asyncio
async def test_signature_mismatch_with_current_key_id_is_tampered(signing_key: str) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 1)
    doc = coll.by_seq(1)
    doc["entry_signature"] = "0" * 64
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["status"] == "tampered"
    assert any(i.get("reason") == "signature_mismatch" for i in rep["issues"])


@pytest.fixture
def signing_key(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    return KEY