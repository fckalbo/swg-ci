"""W2-G fix round 3: enroll pre-auth, sticky incomplete, head-repair visibility, Redis-down limit."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from sidecar.app import admin_audit_chain
from sidecar.app import audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.pilot import routes as pilot_routes
from sidecar.app.pilot import store as pilot_store
from sidecar.tests.test_audit_chain_verify_w2 import KEY, MemColl, MemMeta, _write


@pytest.fixture
def signing_key(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    return KEY


@pytest.mark.asyncio
async def test_key_missing_plus_signed_lag_is_key_missing_not_tampered(
    signing_key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2 re-review2: without the key, valid-looking signed lag must not false-alarm as tampered."""
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 3)
    row = coll.by_seq(1)
    head_at = row["timestamp"].isoformat()
    kid = audit_chain.signing_key_id()
    fs = meta.doc.get("first_signed_seq")
    meta.doc.update(
        {
            "head_seq": 1,
            "head_hash": row["entry_hash"],
            "head_at": head_at,
            "head_signing_key_id": kid,
            "head_signature": audit_chain.compute_head_signature(
                1, row["entry_hash"], head_at, kid, first_signed_seq=fs
            ),
        }
    )
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["status"] == "key_missing"
    assert rep["ok"] is False
    assert rep["status"] != "tampered"


@pytest.mark.asyncio
async def test_tampered_mid_row_raises_banner_with_plain_message(
    signing_key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 3)
    coll.by_seq(2)["details"] = {"altered": True}
    monkeypatch.setattr(config_mod, "ENVIRONMENT", "production")
    banners: list[tuple[bool, str]] = []

    async def capture(**kw):
        banners.append((kw["active"], kw["summary"]))

    monkeypatch.setattr(admin_audit_chain, "_set_trail_banner", capture)
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    rep = await admin_audit_chain.verify_audit_chain_report(coll)
    assert rep["status"] == "tampered"
    assert rep["messages"], "tampered must always carry a plain message"
    assert banners and banners[-1][0] is True and banners[-1][1]


@pytest.mark.asyncio
async def test_other_key_raises_banner(signing_key: str, monkeypatch: pytest.MonkeyPatch) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "z" * 44)
    monkeypatch.setattr(config_mod, "ENVIRONMENT", "production")
    banners: list[tuple[bool, str]] = []

    async def capture(**kw):
        banners.append((kw["active"], kw["summary"]))

    monkeypatch.setattr(admin_audit_chain, "_set_trail_banner", capture)
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    rep = await admin_audit_chain.verify_audit_chain_report(coll)
    assert rep["status"] == "other_key"
    assert banners and banners[-1][0] is True


@pytest.mark.asyncio
async def test_pilot_enroll_invalid_code_writes_one_refused_row(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Wrong code (data-network :8010): no started/failed pair, one refused row without the code
    (W6-R, ruling L3141); the refusal metric still counts it."""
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
    before = pilot_store.enroll_auth_failures_total()
    with caplog.at_level(logging.INFO):
        with pytest.raises(HTTPException) as exc:
            await pilot_routes.pilot_enroll(
                None,
                pilot_routes.EnrollBody(code="badcode99", hostname="attacker-pc", os="windows"),
            )
    assert exc.value.status_code == 400
    assert exc.value.detail == "invalid or expired enrollment code"
    assert [r["action"] for r in trail.rows] == ["endpoint_enroll_refused"]
    details = trail.rows[0]["details"]
    assert details["hostname"] == "attacker-pc"
    assert "state" not in details
    assert "badcode99" not in repr(trail.rows) and "badcode99" not in repr(meta.doc)
    assert pilot_store.enroll_auth_failures_total() == before + 1


@pytest.mark.asyncio
async def test_pilot_enroll_good_code_still_returns_token_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    """Good-code enrol response shape unchanged (frozen agent contract)."""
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
    monkeypatch.setattr(admin_audit_chain, "append_admin_audit_entry", AsyncMock(return_value={}))
    # The Windows agent aborts an enrolment whose answer has no appliance fingerprints (F-002).
    from sidecar.app.pilot import software_signing

    pin = {"ca_sha256": "aa" * 32, "box_key_sha256": "bb" * 32}
    monkeypatch.setattr(software_signing, "appliance_pin", AsyncMock(return_value=pin))

    resp = await pilot_routes.pilot_enroll(
        None,
        pilot_routes.EnrollBody(code="validcode12", hostname="pc", os="windows"),
    )
    assert resp == {
        "device_id": "dev-99",
        "device_token": "device-tok-xyz",
        "tenant_id": "global",
        "status": "active",
        "appliance_pin": pin,
    }


@pytest.mark.asyncio
async def test_enroll_rate_limit_without_redis_uses_in_process_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_mod, "PILOT_ENROLL_RATE_LIMIT_PER_HOUR", 2)
    monkeypatch.setattr(database_mod, "redis_client", None)
    pilot_store._reset_in_process_enroll_limiter_for_tests()
    await pilot_store.enforce_enroll_rate_limit("10.213.0.9")
    await pilot_store.enforce_enroll_rate_limit("10.213.0.9")
    with pytest.raises(PermissionError, match="rate limit"):
        await pilot_store.enforce_enroll_rate_limit("10.213.0.9")


@pytest.mark.asyncio
async def test_head_repair_increments_metric_and_writes_trail_entry(signing_key: str) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 3)
    meta.doc["head_seq"] = 1
    meta.doc["head_hash"] = coll.by_seq(1)["entry_hash"]
    before = audit_chain.audit_head_repairs_total()
    n = await audit_chain.repair_lagging_audit_head(coll, meta)
    assert n == 2
    assert audit_chain.audit_head_repairs_total() == before + 1
    repaired = [r for r in coll.rows if r.get("action") == "audit_head_repaired"]
    assert repaired, coll.rows
    summary = str((repaired[-1].get("details") or {}).get("summary") or "")
    assert "audit head repaired: 2 entries" in summary.lower()


@pytest.mark.asyncio
async def test_acknowledge_incomplete_clears_sticky_state(
    signing_key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 1)
    meta.doc["incomplete_started"] = [
        {
            "seq": 1,
            "action": "backup_create",
            "at": (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),
        }
    ]
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    await admin_audit_chain.acknowledge_incomplete_trail(
        None, user_id="super-1", tenant_id="global", seqs=[1]
    )
    assert meta.doc.get("incomplete_started") in (None, [])
    assert any(r.get("action") == "audit_incomplete_acknowledged" for r in coll.rows)
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["status"] != "incomplete"
