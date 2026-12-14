"""Admin API RBAC via auth.require_role (JWT role sets)."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _UserCursor, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


@pytest.mark.parametrize(
    "roles,required,expected",
    [
        (["admin"], "admin", True),
        (["superadmin"], "admin", True),
        (["policy_editor"], "admin", False),
        (["auditor"], "admin", False),
        (["admin"], "policy_editor", True),
        (["policy_editor"], "policy_editor", True),
        (["auditor"], "policy_editor", False),
        (["admin"], "audit_reader", True),
        (["auditor"], "audit_reader", True),
        (["policy_editor"], "audit_reader", False),
        (["policy_editor"], "auditor", True),
        (["auditor"], "auditor", True),
        ([], "auditor", False),
        (["policy_editor"], "directory_reader", True),
        (["auditor"], "directory_reader", True),
        (["admin"], "directory_reader", True),
        (["superadmin"], "directory_reader", True),
        ([], "directory_reader", False),
    ],
)
def test_principal_satisfies_admin_required_role(roles: list[str], required: str, expected: bool) -> None:
    """Verify principal satisfies admin required role."""
    p = Identity(tenant_id="t", user_id="u", claims={}, roles=roles)
    assert auth_mod.principal_satisfies_admin_required_role(p, required) is expected


def test_jwt_admin_role_can_mutate_policy_and_trigger_learner(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify jwt admin role can mutate policy and trigger learner."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr("sidecar.app.admin.run_manual_learner_if_leader", AsyncMock(return_value=True))

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="ops")
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/blocklist/add",
            json={"domain": "blocked.example"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200

    with TestClient(app_main.app) as client:
        r2 = client.post("/admin/trigger-learner", headers={"Authorization": f"Bearer {tok}"})
    assert r2.status_code == 200


def test_jwt_auditor_can_audit_cannot_mutate_blocklist(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify jwt auditor can audit cannot mutate blocklist."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr("sidecar.app.admin.list_recent_audit_entries", AsyncMock(return_value=[]))

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        ok = client.get("/admin/audit", headers={"Authorization": f"Bearer {tok}"})
    assert ok.status_code == 200

    with TestClient(app_main.app) as client:
        denied = client.post(
            "/admin/blocklist/add",
            json={"domain": "x.com"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert denied.status_code == 403
    assert denied.json().get("detail") == "Insufficient permissions"


def test_jwt_policy_editor_cannot_view_audit(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify jwt policy editor cannot view audit."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/audit", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403
    assert r.json().get("detail") == "Insufficient permissions"


def test_jwt_empty_roles_forbidden_on_protected_admin(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify jwt empty roles forbidden on protected admin."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())

    tok = _mint_bearer(monkeypatch, tmp_path, roles=[])
    with TestClient(app_main.app) as client:
        g = client.get("/admin/whitelist", headers={"Authorization": f"Bearer {tok}"})
    assert g.status_code == 403

    with TestClient(app_main.app) as client:
        a = client.post(
            "/admin/whitelist/add",
            json={"domain": "z.com"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert a.status_code == 403


def test_jwt_admin_role_user_list_ok(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify jwt admin role user list ok."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())

    # Actor must exist in the account store for console JWT binding; list may still be empty of others.
    from sidecar.tests.fake_admin_users import FakeUsers, account

    users = FakeUsers([account("root", ["admin"], auth_changed_at=0)])
    monkeypatch.setattr(database_mod, "admin_users_collection", users)

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="root")
    with TestClient(app_main.app) as client:
        lst = client.get("/admin/users", headers={"Authorization": f"Bearer {tok}"})
    assert lst.status_code == 200
