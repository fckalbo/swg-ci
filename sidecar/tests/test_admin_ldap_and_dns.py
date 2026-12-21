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


def _guard(tmp_path, monkeypatch: pytest.MonkeyPatch):
    from sidecar.app import admin_network_dns

    path = tmp_path / "dynamic" / "proxy-dns.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "resolvers": [{"address": "10.9.8.7", "port": 53}],
                "resolver_source": "/run/systemd/resolve/resolv.conf",
                "appliance_addresses": ["10.20.0.5"],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(admin_network_dns, "GUARD_FILE", path)
    return path


def test_dns_get_reads_resolvers_in_force_and_put_is_gone(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """C-04: GET shows the resolvers the gateways use (proxy-dns.json); there is no PUT any more."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    _guard(tmp_path, monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        p = client.put(
            "/admin/network/dns",
            json={"resolvers": ["1.1.1.1", "8.8.8.8"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
        g = client.get("/admin/network/dns", headers={"Authorization": f"Bearer {tok}"})
    assert p.status_code == 405
    assert rds.kv.get("swg:dns_resolvers") is None
    assert g.status_code == 200
    assert g.json()["resolvers"] == ["10.9.8.7"]
    assert g.json()["read_only"] is True


def test_dns_verify_without_resolver_file_is_503(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """C-04: no proxy-dns.json, no lookup test (never a made-up default resolver)."""
    from sidecar.app import admin_network_dns

    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(admin_network_dns, "GUARD_FILE", tmp_path / "absent" / "proxy-dns.json")
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/network/dns/verify",
            json={"hostname": "example.com"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 503
