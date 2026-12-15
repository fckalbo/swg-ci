"""W4-U: update status/start API — superadmin, shared prechecks, audit."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import update_api as update_mod
from sidecar.app.licensing.schema import LicenseContext, LicenseStatus
from sidecar.tests.test_admin_audit_rbac import _FakeAuditColl, _FakeMetaColl
from sidecar.tests.test_logs_api import _FakeRedis, _mint_bearer, _patch_lifespan_deps


class _Meta:
    def __init__(self, created_at: datetime | None) -> None:
        self._doc = {"created_at": created_at} if created_at is not None else None

    async def find_one(self, *_a: Any, **_k: Any) -> dict | None:
        return self._doc


def _wire(monkeypatch: pytest.MonkeyPatch, tmp_path, *, backup_age_ok: bool = True) -> _FakeAuditColl:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    rds = _FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    mongo = MagicMock()
    mongo.admin.command = AsyncMock(return_value={"ok": 1})
    monkeypatch.setattr(database_mod, "mongo_client", mongo)
    trail = _FakeAuditColl()
    monkeypatch.setattr(database_mod, "admin_audit_collection", trail)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())
    created = datetime.now(timezone.utc) if backup_age_ok else None
    monkeypatch.setattr(database_mod, "backups_meta_collection", _Meta(created))
    monkeypatch.setattr(update_mod, "_appliance_ca_status", lambda: (True, ""))
    monkeypatch.setattr(
        "sidecar.app.licensing.guard.get_license_context",
        AsyncMock(return_value=LicenseContext(status=LicenseStatus.ACTIVE, message="ok")),
    )
    monkeypatch.setattr(
        "sidecar.app.console_security.two_step_signin_enabled",
        AsyncMock(return_value=False),
    )
    # Shared pre-check: Lite layout → HA N/A; health probe bypassed via edge_ready mock.
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    monkeypatch.setattr(update_mod, "_health_ok", AsyncMock(return_value=(True, "ok")))
    monkeypatch.setattr(update_mod, "_ha_peer_ok", AsyncMock(return_value=(True, "n/a")))
    state = tmp_path / "state.json"
    state.write_text('{"phase":"idle"}\n', encoding="utf-8")
    update_mod.set_state_path_for_test(state)
    return trail


@pytest.fixture(autouse=True)
def _clear_update_overrides():
    yield
    update_mod.set_host_runner_for_test(None)
    update_mod.set_state_path_for_test(None)
    update_mod.set_update_bin_for_test(None)


def test_status_superadmin_only(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _wire(monkeypatch, tmp_path)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    r = client.get("/api/update/status", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    r = client.get("/api/update/status", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    body = r.json()
    assert body["pinned_key"] == "/etc/amastan/release/cosign.pub"
    assert body["agent_apply"] is False
    assert body["backup_max_age_seconds"] == 30 * 60


def test_start_refuses_missing_backup(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    trail = _wire(monkeypatch, tmp_path, backup_age_ok=False)
    called = {"n": 0}

    async def runner(action: str, body: dict[str, Any]) -> dict[str, Any]:
        called["n"] += 1
        return {"exit": 0}

    update_mod.set_host_runner_for_test(runner)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    r = client.post(
        "/api/update/start",
        headers={"Authorization": f"Bearer {token}"},
        json={"path": "/var/lib/amastan/update/incoming/bundle", "action": "apply"},
    )
    assert r.status_code == 409
    assert called["n"] == 0
    assert not any((row.get("details") or {}).get("state") == "completed" for row in trail.rows)
    # P2: refuse still writes audit (started → failed), no host apply.
    states = [(row.get("details") or {}).get("state") for row in trail.rows if row.get("action") == "update.start"]
    assert "started" in states
    assert "failed" in states


def test_start_refuses_ha_peer(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    trail = _wire(monkeypatch, tmp_path)
    monkeypatch.setenv("SWG_LAYOUT", "ha")
    monkeypatch.setattr(update_mod, "_ha_peer_ok", AsyncMock(return_value=(False, "envoy-b down")))
    called = {"n": 0}

    async def runner(action: str, body: dict[str, Any]) -> dict[str, Any]:
        called["n"] += 1
        return {"exit": 0}

    update_mod.set_host_runner_for_test(runner)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    r = client.post(
        "/api/update/start",
        headers={"Authorization": f"Bearer {token}"},
        json={"path": "/var/lib/amastan/update/incoming/bundle", "action": "apply"},
    )
    assert r.status_code == 409
    assert "HA peer" in r.json()["detail"]
    assert called["n"] == 0
    states = [(row.get("details") or {}).get("state") for row in trail.rows if row.get("action") == "update.start"]
    assert "failed" in states


def test_start_applies_with_audit(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    trail = _wire(monkeypatch, tmp_path)

    async def runner(action: str, body: dict[str, Any]) -> dict[str, Any]:
        assert action == "apply"
        assert body["path"].startswith("/var/lib/amastan/update/")
        return {"exit": 0, "stdout": "{}"}

    update_mod.set_host_runner_for_test(runner)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    r = client.post(
        "/api/update/start",
        headers={"Authorization": f"Bearer {token}"},
        json={"path": "/var/lib/amastan/update/incoming/bundle", "action": "apply"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["agent_deferred"] is True
    states = [(row.get("details") or {}).get("state") for row in trail.rows if row.get("action") == "update.start"]
    assert "started" in states and "completed" in states


def test_start_refuses_path_outside_update_root(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _wire(monkeypatch, tmp_path)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    r = client.post(
        "/api/update/start",
        headers={"Authorization": f"Bearer {token}"},
        json={"path": "/tmp/evil", "action": "apply"},
    )
    assert r.status_code == 400


def test_start_refuses_path_with_dotdot(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _wire(monkeypatch, tmp_path)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    r = client.post(
        "/api/update/start",
        headers={"Authorization": f"Bearer {token}"},
        json={"path": "/var/lib/amastan/update/incoming/../evil", "action": "apply"},
    )
    assert r.status_code == 400
