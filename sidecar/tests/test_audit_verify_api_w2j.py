"""W2-J: admin-trail state from verify_audit_chain_report() (no args)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from sidecar.app.notifications import inbox

AUDIT_STATES = (
    "empty",
    "unsigned",
    "key_missing",
    "intact",
    "head_lagging",
    "tampered",
    "other_key",
    "incomplete",
)


@pytest.mark.parametrize("status", AUDIT_STATES)
@pytest.mark.asyncio
async def test_sync_audit_trail_uses_verify_audit_chain_report(
    monkeypatch: pytest.MonkeyPatch, status: str
) -> None:
    report = {
        "ok": status in {"empty", "intact"},
        "status": status,
        "messages": [f"msg-{status}"],
        "incomplete_count": 1 if status == "incomplete" else 0,
        "checked_at": "2026-01-01T00:00:00Z",
    }

    async def _fake_report():
        return report

    import types
    import sys

    fake_mod = types.ModuleType("sidecar.app.admin_audit_chain")
    fake_mod.verify_audit_chain_report = _fake_report  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "sidecar.app.admin_audit_chain", fake_mod)

    from sidecar.app import database as database_mod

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

    if inbox.audit_trail_raises_banner(status):
        assert any(f.get("name") == inbox._AUDIT_STATUS_GUIDANCE[status] for f in fired), (
            status,
            fired,
        )
    else:
        assert not any(f.get("labels", {}).get("status") == status for f in fired)


def test_unsigned_guidance_has_no_env_var_name() -> None:
    title, todo = inbox.audit_trail_guidance("unsigned")
    blob = f"{title} {todo}"
    assert "AUDIT_CHAIN_SIGNING_KEY" not in blob
    assert "restart" in todo.lower() or "system" in todo.lower()
