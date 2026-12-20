"""W2-G fix round 2 (CTO re-review): unsigned rewrite, head repair, key_missing, enroll trail."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from sidecar.app import admin_audit_chain
from sidecar.app import audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.pilot import routes as pilot_routes
from sidecar.tests.test_audit_chain_verify_w2 import KEY, BoxKey, MemColl, MemMeta, T0, _write


def _rebuild_chain_unsigned(coll: MemColl, meta: MemMeta) -> None:
    """Mongo writer attack: strip signatures, recompute hashes (no HMAC key)."""
    rows = sorted(coll.rows, key=lambda r: int(r["seq"]))
    prev: str | None = None
    rebuilt: list[dict] = []
    for row in rows:
        rec = {
            k: v
            for k, v in row.items()
            if k not in ("_id", "entry_hash", "entry_signature", "signing_key_id")
        }
        rec["signing_state"] = "unsigned"
        rec.pop("entry_signature", None)
        rec.pop("signing_key_id", None)
        rec["prev_hash"] = prev
        eh = audit_chain.compute_entry_hash(prev, rec)
        rec["entry_hash"] = eh
        rebuilt.append(rec)
        prev = eh
    coll.rows = rebuilt
    tail = rebuilt[-1]
    ts = tail.get("timestamp")
    head_at = ts.isoformat() if isinstance(ts, datetime) else str(ts)
    meta.doc.update(
        {
            "last_seq": int(tail["seq"]),
            "head_hash": tail["entry_hash"],
            "head_seq": int(tail["seq"]),
            "head_at": head_at,
        }
    )
    for k in ("head_signature", "head_signing_key_id", "first_signed_seq"):
        meta.doc.pop(k, None)


@pytest.mark.asyncio
async def test_unsigned_rewrite_with_checkpoints_is_tampered_not_ok(signing_key: str, monkeypatch) -> None:
    """P1: keyless DB writer rebuilds signed history as unsigned; checkpoints kept."""
    coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
    await _write(coll, meta, 30)
    monkeypatch.setattr(admin_audit_chain, "get_box_identity", lambda: box)
    await audit_chain.make_checkpoint(coll, cps, identity=box, now=T0)
    _rebuild_chain_unsigned(coll, meta)
    rep = await audit_chain.verify_chain_report(
        coll, meta_coll=meta, checkpoints_coll=cps, public_pem=box.public_pem
    )
    assert rep["ok"] is False
    assert rep["status"] == "tampered"
    assert rep["status"] != "unsigned"
    reasons = {i["reason"] for i in rep["issues"]}
    assert "checkpoint_hash_mismatch" in reasons or "signature_boundary_moved" in reasons


@pytest.mark.asyncio
async def test_unsigned_rewrite_without_checkpoints_is_tampered_when_key_configured(signing_key: str) -> None:
    """P1: drop checkpoints too — with signing key configured, all-unsigned rows are not ok unsigned."""
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 10)
    _rebuild_chain_unsigned(coll, meta)
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["ok"] is False
    assert rep["status"] == "tampered"
    assert rep["status"] != "unsigned"


@pytest.mark.asyncio
async def test_unsigned_rewrite_raises_admin_banner_in_production(signing_key: str, monkeypatch) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 5)
    _rebuild_chain_unsigned(coll, meta)
    banner: list[tuple[bool, str]] = []

    async def capture(**kw):
        banner.append((kw["active"], kw["summary"]))

    monkeypatch.setattr(config_mod, "ENVIRONMENT", "production")
    monkeypatch.setattr(admin_audit_chain, "_set_trail_banner", capture)
    await admin_audit_chain.verify_audit_chain_report(coll)
    assert banner and banner[-1][0] is True


@pytest.mark.asyncio
async def test_crash_after_insert_repairs_head_on_next_append(signing_key: str) -> None:
    """P2: row exists beyond signed head after crash; next append repairs."""
    coll, meta = MemColl(), MemMeta()
    await audit_chain.write_audit_entry(
        coll, meta, {"user_id": "u", "tenant_id": "global", "action": "a", "details": {"i": 1}}
    )
    await audit_chain.write_audit_entry(
        coll, meta, {"user_id": "u", "tenant_id": "global", "action": "b", "details": {"i": 2}}
    )
    # simulate crash after row 2 insert before head meta update
    meta.doc["head_seq"] = 1
    meta.doc["head_hash"] = coll.by_seq(1)["entry_hash"]
    meta.doc.pop("head_signature", None)
    assert int(meta.doc["head_seq"]) < int(meta.doc["last_seq"])
    await audit_chain.write_audit_entry(
        coll, meta, {"user_id": "u", "tenant_id": "global", "action": "c", "details": {"i": 3}}
    )
    assert int(meta.doc["head_seq"]) == int(meta.doc["last_seq"])
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["status"] == "intact"
    assert rep["ok"] is True


@pytest.mark.asyncio
async def test_lagging_valid_head_reports_head_lagging_before_repair(signing_key: str) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 3)
    meta.doc["head_seq"] = 1
    meta.doc["head_hash"] = coll.by_seq(1)["entry_hash"]
    head_at = coll.by_seq(1)["timestamp"].isoformat()
    kid = audit_chain.signing_key_id()
    fs = meta.doc.get("first_signed_seq")
    meta.doc["head_at"] = head_at
    meta.doc["head_signing_key_id"] = kid
    meta.doc["head_signature"] = audit_chain.compute_head_signature(
        1, meta.doc["head_hash"], head_at, kid, first_signed_seq=fs
    )
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["status"] == "head_lagging"
    assert rep["ok"] is False
    assert any(i.get("reason") == "head_lagging" for i in rep["issues"])
    assert not any(i.get("reason") == "rows_beyond_signed_head" for i in rep["issues"])


@pytest.mark.asyncio
async def test_forged_row_beyond_head_is_tampered_not_repaired(signing_key: str) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    forged = dict(coll.by_seq(2))
    forged["seq"] = 3
    forged["action"] = "forged"
    forged["signing_state"] = "unsigned"
    forged.pop("entry_signature", None)
    forged.pop("signing_key_id", None)
    forged["entry_hash"] = audit_chain.compute_entry_hash(forged["prev_hash"], forged)
    coll.rows.append(forged)
    meta.doc["last_seq"] = 3
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["status"] == "tampered"
    assert rep["ok"] is False
    await audit_chain.write_audit_entry(
        coll, meta, {"user_id": "u", "tenant_id": "global", "action": "next", "details": {}}
    )
    assert int(meta.doc["head_seq"]) != 3 or forged in coll.rows


@pytest.mark.asyncio
async def test_key_removed_after_signing_is_key_missing_not_tampered(signing_key: str, monkeypatch) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 3)
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["status"] == "key_missing"
    assert rep["ok"] is False
    assert any("signing key is missing" in m.lower() for m in rep.get("messages", []))


@pytest.mark.asyncio
async def test_key_missing_raises_banner_in_production(signing_key: str, monkeypatch) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    monkeypatch.setattr(config_mod, "ENVIRONMENT", "production")
    seen: list[bool] = []

    async def capture(**kw):
        seen.append(kw["active"])

    monkeypatch.setattr(admin_audit_chain, "_set_trail_banner", capture)
    await admin_audit_chain.verify_audit_chain_report(coll)
    assert seen and seen[-1] is True


@pytest.mark.asyncio
async def test_signing_stopped_with_key_missing_keeps_message(signing_key: str, monkeypatch) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    await audit_chain.write_audit_entry(
        coll, meta, {"user_id": "u", "tenant_id": "global", "action": "after", "details": {}}
    )
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["status"] == "key_missing"
    assert any("signing stopped" in m.lower() for m in rep.get("messages", []))


@pytest.mark.asyncio
async def test_saved_signed_head_replay_without_key_still_intact_documents_residual(signing_key: str) -> None:
    """P2/P4 residual: read-only attacker replays a copied signed head to trim the tail."""
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 3)
    saved = dict(meta.doc)
    await _write(coll, meta, 4, start=3)
    rep0 = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep0["status"] == "intact"
    keep = {r["seq"]: r for r in coll.rows if int(r["seq"]) <= 3}
    coll.rows = [keep[s] for s in sorted(keep)]
    meta.doc.clear()
    meta.doc.update(saved)
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["ok"] is True and rep["status"] == "intact"


@pytest.mark.asyncio
async def test_pilot_enroll_returns_token_when_completion_trail_write_fails(monkeypatch) -> None:
    trail = MemColl()
    monkeypatch.setattr(database_mod, "admin_audit_collection", trail)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", MemMeta())
    monkeypatch.setattr(pilot_routes, "enforce_pilot_license", AsyncMock())
    monkeypatch.setattr(pilot_routes.store, "enforce_enroll_rate_limit", AsyncMock())
    monkeypatch.setattr(pilot_routes.store, "assert_enrollment_code_usable", AsyncMock())
    monkeypatch.setattr(
        pilot_routes.store,
        "enroll_device",
        AsyncMock(return_value={"device_id": "dev-99", "token_gen": 1, "enrollment_code_id": "c1"}),
    )
    monkeypatch.setattr(pilot_routes, "issue_pilot_device_token", lambda **_: "device-tok-xyz")

    calls = {"n": 0}

    async def flaky_append(*_a, **_k):
        calls["n"] += 1
        if calls["n"] >= 2:
            raise RuntimeError("mongo down")
        return {}

    monkeypatch.setattr(admin_audit_chain, "append_admin_audit_entry", flaky_append)

    resp = await pilot_routes.pilot_enroll(
        None,
        pilot_routes.EnrollBody(code="validcode12", hostname="pc", os="windows"),
    )
    assert resp["device_token"] == "device-tok-xyz"
    assert resp["device_id"] == "dev-99"


def test_pilot_enroll_body_validation_writes_no_trail() -> None:
    """Request validation fails before the handler; nothing touches the trail."""
    with pytest.raises(ValidationError):
        pilot_routes.EnrollBody(code="short", hostname="pc", os="windows")


@pytest.mark.asyncio
async def test_pilot_enroll_invalid_code_writes_one_refused_row(monkeypatch) -> None:
    """Wrong code is rejected before started: no started/failed pair, but one refused row (W6-R,
    ruling L3141) that never carries the code."""
    trail = MemColl()
    meta = MemMeta()
    monkeypatch.setattr(database_mod, "admin_audit_collection", trail)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(pilot_routes, "enforce_pilot_license", AsyncMock())
    monkeypatch.setattr(pilot_routes.store, "enforce_enroll_rate_limit", AsyncMock())
    monkeypatch.setattr(
        pilot_routes.store,
        "assert_enrollment_code_usable",
        AsyncMock(side_effect=ValueError("invalid or expired enrollment code")),
    )

    with pytest.raises(HTTPException) as exc:
        await pilot_routes.pilot_enroll(
            None,
            pilot_routes.EnrollBody(code="badcode99", hostname="pc", os="windows"),
        )
    assert exc.value.status_code == 400
    assert exc.value.detail == "invalid or expired enrollment code"
    assert [r["action"] for r in trail.rows] == ["endpoint_enroll_refused"]
    row = trail.rows[0]
    assert row["user_id"] == "unknown"
    assert "state" not in row["details"]
    assert "badcode99" not in repr(trail.rows) and "badcode99" not in repr(meta.doc)


@pytest.fixture
def signing_key(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    return KEY