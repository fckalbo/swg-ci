"""Admin LDAP (Keycloak) and DNS resolver routes."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def test_ldap_get_without_keycloak_returns_unconfigured(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify ldap get without keycloak returns unconfigured."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", "")
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_PASSWORD", "")
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/identity/ldap", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    body = r.json()
    assert body.get("configured") is False
    assert "detail" in body
    assert body.get("keycloakAdminOk") is False
    assert "SSO" in (body.get("honesty") or "") or "MFA" in (body.get("honesty") or "")
    assert "replace" in (body.get("honesty") or "").lower()
    banned = ("SSO replaced", "MFA replaced", "replaces SSO", "replaces MFA")
    hon = body.get("honesty") or ""
    assert not any(b.lower() in hon.lower() for b in banned)
    claims = body.get("claims") or {}
    assert claims.get("replaces_sso") is False
    assert claims.get("replaces_mfa") is False
    assert claims.get("crm") is False


def test_ldap_get_forbidden_for_policy_editor(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify ldap get forbidden for policy editor."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", "")
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/identity/ldap", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403


def test_dns_put_get_roundtrip(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify dns put get roundtrip."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "ENVOY_ADMIN_URLS", [])
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        p = client.put(
            "/admin/network/dns",
            json={"resolvers": ["1.1.1.1", "8.8.8.8"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert p.status_code == 200
    raw = rds.kv.get("swg:dns_resolvers")
    assert raw is not None
    assert set(json.loads(raw)) == {"1.1.1.1", "8.8.8.8"}

    with TestClient(app_main.app) as client:
        g = client.get("/admin/network/dns", headers={"Authorization": f"Bearer {tok}"})
    assert g.status_code == 200
    assert sorted(g.json()["resolvers"]) == ["1.1.1.1", "8.8.8.8"]


def test_dns_put_invalid_ip(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify dns put invalid ip."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/network/dns",
            json={"resolvers": ["not-an-ip"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 422


def test_dns_verify_requires_prior_config(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify dns verify requires prior config."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        # Startup bootstraps default resolvers; remove them to exercise the "not configured" path.
        rds.kv.pop("swg:dns_resolvers", None)
        r = client.post(
            "/admin/network/dns/verify",
            json={"hostname": "example.com"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 422
