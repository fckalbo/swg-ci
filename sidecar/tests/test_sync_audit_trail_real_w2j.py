"""W2-J: sync_audit_trail() against the real verify_audit_chain_report + in-memory trail."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from sidecar.app import admin_audit_chain
from sidecar.app import audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.notifications import inbox
from sidecar.tests.test_audit_chain_verify_w2 import KEY, MemColl, MemMeta, _write


async def _run_sync(
    monkeypatch: pytest.MonkeyPatch,
    *,
    coll: MemColl,
    meta: MemMeta,
) -> tuple[list[dict], list[str]]:
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(database_mod, "background_leader", False)
    monkeypatch.setattr(admin_audit_chain, "_checkpoints_coll", lambda: None)

    class _Coll:
        database = {"admin_audit": object(), "admin_audit_meta": object()}

    monkeypatch.setattr(database_mod, "mongo_collection", _Coll())

    fired: list[dict] = []
    resolved: list[str] = []

    async def _fire(key, **kwargs):
        fired.append({"key": key, **kwargs})

    async def _resolve(key):
        resolved.append(key)

    monkeypatch.setattr(inbox, "upsert_firing", _fire)
    monkeypatch.setattr(inbox, "resolve", _resolve)
    await inbox.sync_audit_trail()
    return fired, resolved


@pytest.mark.asyncio
async def test_sync_audit_trail_intact_resolves_banner_items(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 3)
    fired, resolved = await _run_sync(monkeypatch, coll=coll, meta=meta)
    assert not any(f.get("labels", {}).get("status") == "incomplete" for f in fired)
    assert not any(f.get("name") == "audit.trail_incomplete" for f in fired)
    assert "audit:incomplete" in resolved
    assert "audit:unsigned" in resolved


@pytest.mark.asyncio
async def test_sync_audit_trail_unsigned_fires_inbox(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 3)
    fired, resolved = await _run_sync(monkeypatch, coll=coll, meta=meta)
    assert any(f.get("name") == "audit.trail_unsigned" for f in fired)
    assert any(f.get("labels", {}).get("status") == "unsigned" for f in fired)
    assert "audit:incomplete" in resolved


@pytest.mark.asyncio
async def test_sync_audit_trail_incomplete_fires_inbox(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    meta.doc["incomplete_started"] = [
        {
            "seq": 1,
            "action": "backup_create",
            "at": (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),
        }
    ]
    fired, resolved = await _run_sync(monkeypatch, coll=coll, meta=meta)
    assert any(f.get("name") == "audit.trail_incomplete" for f in fired)
    assert any(f.get("labels", {}).get("status") == "incomplete" for f in fired)
    assert "audit:unsigned" in resolved


def test_incomplete_guidance_names_health_ack_action() -> None:
    title, todo = inbox.audit_trail_guidance("incomplete")
    blob = f"{title} {todo}".lower()
    assert "superadmin" in blob
    assert "system › service status" in blob  # the page, by its console path (RULING (CTO) W8 SWEEP EXTENSION)
    assert "reviewed these changes" in blob or "i have reviewed" in blob
    # Must not tell the admin to "acknowledge the incomplete trail on Health" without the action.
    assert "acknowledge the incomplete trail on health" not in blob
