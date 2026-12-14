"""W2-G: POST /admin/audit/incomplete/acknowledge (the only way out of the "trail incomplete" state).

A superadmin signed in at the console; never an admin, never an API token. The acknowledgement
is itself written to the signed trail.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from sidecar.app import admin as admin_mod
from sidecar.app import audit_chain
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.api_tokens import path_requires_interactive_session
from sidecar.app.auth import Identity
from sidecar.tests.test_admin_routes_coverage import (
    PolicyRedis,
    _audit_setup,
    _mint_bearer,
    _patch_lifespan_deps,
)
from sidecar.tests.test_audit_chain_verify_w2 import KEY, MemColl, MemMeta, _write

PATH = "/admin/audit/incomplete/acknowledge"


@pytest.fixture
def trail(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(audit_chain.config, "AUDIT_CHAIN_SIGNING_KEY", KEY, raising=False)
    return MemColl(), MemMeta()


async def _sticky(coll: MemColl, meta: MemMeta, monkeypatch: pytest.MonkeyPatch) -> None:
    await _write(coll, meta, 2)
    meta.doc["incomplete_started"] = [
        {"seq": 1, "action": "backup_create", "at": (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()},
        {"seq": 2, "action": "cert_rotate", "at": (datetime.now(timezone.utc) - timedelta(minutes=4)).isoformat()},
    ]
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)


def _superadmin(**claims) -> Identity:
    return Identity(tenant_id="global", user_id="root-admin", claims=dict(claims), roles=["superadmin"])


@pytest.mark.asyncio
async def test_superadmin_session_clears_the_state_and_signs_the_acknowledgement(trail, monkeypatch) -> None:
    coll, meta = trail
    await _sticky(coll, meta, monkeypatch)
    assert (await audit_chain.verify_chain_report(coll, meta_coll=meta))["status"] == "incomplete"

    out = await admin_mod.audit_acknowledge_incomplete(None, None, _superadmin())

    assert sorted(out["acked_seqs"]) == [1, 2] and out["remaining"] == 0
    acks = [r for r in coll.rows if r.get("action") == "audit_incomplete_acknowledged"]
    assert acks and all(r.get("user_id") == "root-admin" for r in acks)
    report = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert report["status"] == "intact" and report["ok"] is True


@pytest.mark.asyncio
async def test_only_the_named_entries_are_acknowledged(trail, monkeypatch) -> None:
    coll, meta = trail
    await _sticky(coll, meta, monkeypatch)
    out = await admin_mod.audit_acknowledge_incomplete(
        None, admin_mod.AuditIncompleteAckBody(seqs=[1]), _superadmin()
    )
    assert out["acked_seqs"] == [1] and out["remaining"] == 1
    assert [i["seq"] for i in meta.doc["incomplete_started"]] == [2]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "principal",
    [
        Identity(tenant_id="global", user_id="token:abc", claims={}, roles=["superadmin"]),
        Identity(tenant_id="global", user_id="root-admin", claims={"api_token_id": "t1"}, roles=["superadmin"]),
    ],
)
async def test_an_api_token_is_refused_and_nothing_changes(trail, monkeypatch, principal) -> None:
    coll, meta = trail
    await _sticky(coll, meta, monkeypatch)
    rows_before = len(coll.rows)
    with pytest.raises(HTTPException) as exc:
        await admin_mod.audit_acknowledge_incomplete(None, None, principal)
    assert exc.value.status_code == 403
    assert len(coll.rows) == rows_before
    assert len(meta.doc["incomplete_started"]) == 2


@pytest.mark.asyncio
async def test_entry_numbers_must_be_positive(trail, monkeypatch) -> None:
    coll, meta = trail
    await _sticky(coll, meta, monkeypatch)
    with pytest.raises(HTTPException) as exc:
        await admin_mod.audit_acknowledge_incomplete(
            None, admin_mod.AuditIncompleteAckBody(seqs=[0, 2]), _superadmin()
        )
    assert exc.value.status_code == 422
    assert len(meta.doc["incomplete_started"]) == 2


def test_the_route_is_on_the_interactive_only_list() -> None:
    assert path_requires_interactive_session(PATH)


@pytest.mark.parametrize("role", ["auditor", "policy_editor", "admin"])
def test_anyone_below_superadmin_gets_403(monkeypatch: pytest.MonkeyPatch, tmp_path, role: str) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    tok = _mint_bearer(monkeypatch, tmp_path, roles=[role])
    with TestClient(app_main.app) as client:
        r = client.post(PATH, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403


def test_no_session_gets_401(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.post(PATH)
    assert r.status_code == 401
