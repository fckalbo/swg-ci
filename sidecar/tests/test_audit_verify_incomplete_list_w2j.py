"""W2-J: GET /admin/audit/verify returns unfinished entries from meta.incomplete_started."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from sidecar.app import admin as admin_mod
from sidecar.app import audit_chain
from sidecar.app import database as database_mod
from sidecar.app.auth import Identity
from sidecar.tests.test_audit_chain_verify_w2 import KEY, MemColl, MemMeta, _write


@pytest.mark.asyncio
async def test_verify_includes_incomplete_started_list(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(audit_chain.config, "AUDIT_CHAIN_SIGNING_KEY", KEY, raising=False)
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    at1 = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    at2 = (datetime.now(timezone.utc) - timedelta(minutes=4)).isoformat()
    sticky = [
        {"seq": 1, "action": "backup_create", "at": at1},
        {"seq": 2, "action": "cert_rotate", "at": at2},
    ]
    meta.doc["incomplete_started"] = sticky
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(database_mod, "background_leader", False)

    from sidecar.app import admin_audit_chain

    monkeypatch.setattr(admin_audit_chain, "_checkpoints_coll", lambda: None)

    principal = Identity(tenant_id="global", user_id="admin", claims={}, roles=["admin"])
    body = await admin_mod.audit_verify_chain(principal)

    assert "incomplete_started" in body
    assert body["incomplete_started"] == sticky
    assert body.get("status") == "incomplete" or any(
        i.get("status") == "incomplete" or i.get("reason") == "_status"
        for i in body.get("issues") or []
    )


@pytest.mark.asyncio
async def test_verify_incomplete_started_empty_when_intact(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(audit_chain.config, "AUDIT_CHAIN_SIGNING_KEY", KEY, raising=False)
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(database_mod, "background_leader", False)

    from sidecar.app import admin_audit_chain

    monkeypatch.setattr(admin_audit_chain, "_checkpoints_coll", lambda: None)

    principal = Identity(tenant_id="global", user_id="admin", claims={}, roles=["admin"])
    body = await admin_mod.audit_verify_chain(principal)
    assert body.get("incomplete_started") == []
