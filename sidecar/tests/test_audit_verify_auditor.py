"""W3-S2 / F-098: GET /admin/audit/verify is available to auditor and above (read-only).

Acknowledge remains superadmin + interactive session (unchanged).

Founder condition (W3-S2-r2): a role below auditor gets 403 on verify; acknowledge stays
superadmin-only (403 for auditor and admin).
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import (
    PolicyRedis,
    _audit_setup,
    _mint_bearer,
    _patch_lifespan_deps,
)

ACK_PATH = "/admin/audit/incomplete/acknowledge"


def test_auditor_can_verify_the_trail(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/audit/verify", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert "ok" in body
    assert "status" in body
    assert "incomplete_started" in body


def test_admin_can_still_verify(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/audit/verify", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200


def test_policy_editor_cannot_verify(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Auditor-and-above means audit_reader, not policy_editor."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/audit/verify", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403


@pytest.mark.parametrize("role", ["policy_editor"])
def test_role_below_auditor_gets_403_on_verify(
    monkeypatch: pytest.MonkeyPatch, tmp_path, role: str
) -> None:
    """Founder condition: verify stays auditor+; below auditor is refused."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    tok = _mint_bearer(monkeypatch, tmp_path, roles=[role])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/audit/verify", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403
    assert r.json().get("detail") == "Insufficient permissions"


@pytest.mark.parametrize("role", ["auditor", "admin"])
def test_acknowledge_stays_superadmin_only_for_auditor_and_admin(
    monkeypatch: pytest.MonkeyPatch, tmp_path, role: str
) -> None:
    """Founder condition: acknowledge remains superadmin-only (403 for auditor and admin)."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    tok = _mint_bearer(monkeypatch, tmp_path, roles=[role])
    with TestClient(app_main.app) as client:
        r = client.post(ACK_PATH, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403
