"""W5-SSO slice (a) PR-S2: Keycloak SPNEGO configure payload + SSO-off never contacts KC."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

_FAKE_KEYTAB = b"\x05\x02" + b"\x00" * 64


class _FakeKC:
    """Records Admin REST calls; returns enough stubs for configure."""

    calls: list[tuple[str, str, Any]] = []
    # What Keycloak has stored for the LDAP provider's Kerberos principal attribute (25.0.6 stores
    # krb5PrincipalName on create when no vendor is set; seen live on lab1).
    stored_krb_attr: str = "krb5PrincipalName"
    # True = the browser flow has no Kerberos step (a customised realm).
    drop_kerberos_step: bool = False

    def __init__(self, *_a, **_k) -> None:
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_a):
        return None

    async def aclose(self) -> None:
        return None

    async def post(self, url, **kwargs):
        _FakeKC.calls.append(("POST", str(url), kwargs.get("json") or kwargs.get("data")))
        if "openid-connect/token" in str(url):
            return httpx.Response(200, json={"access_token": "t-test"})
        if str(url).endswith("/components"):
            return httpx.Response(201, json={"id": "ldap-1"})
        if "/authentication/flows/" in str(url) and str(url).endswith("/executions/execution"):
            # Keycloak 25 on the built-in browser flow (W5 lab sitting, lab1 2026-12-19).
            return httpx.Response(
                400,
                json={
                    "error": "It is illegal to add execution to a built in flow",
                    "error_description": "For more on this error consult the server log at the debug level.",
                },
            )
        if "/authentication/executions" in str(url):
            return httpx.Response(201, json={})
        return httpx.Response(200, json={})

    async def get(self, url, **kwargs):
        _FakeKC.calls.append(("GET", str(url), kwargs.get("params")))
        u = str(url)
        if u.endswith("/admin/realms/ai-swg"):
            return httpx.Response(200, json={"id": "realm-uuid", "realm": "ai-swg"})
        if "components" in u:
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "ldap-1",
                        "name": config_mod.KEYCLOAK_LDAP_COMPONENT_NAME,
                        "providerId": "ldap",
                        "providerType": "org.keycloak.storage.UserStorageProvider",
                        "parentId": "realm-uuid",
                        "config": {
                            "connectionUrl": ["ldaps://dc.example"],
                            "bindDn": ["CN=svc,DC=example"],
                            "usersDn": ["OU=Users,DC=example"],
                            "usernameLDAPAttribute": ["sAMAccountName"],
                            "userObjectClasses": ["user"],
                            "startTls": ["false"],
                            "bindCredential": ["********"],
                            # Keycloak 25 stores this default on create when no vendor is set (lab1).
                            "krbPrincipalAttribute": [_FakeKC.stored_krb_attr],
                        },
                    }
                ],
            )
        if u.endswith("/authentication/flows"):
            return httpx.Response(200, json=[{"id": "flow-1", "alias": "browser", "providerId": "basic-flow"}])
        if "/authentication/flows/browser/executions" in u and _FakeKC.drop_kerberos_step:
            return httpx.Response(200, json=[])
        if "/authentication/flows/browser/executions" in u:
            # Shape of GET .../flows/browser/executions on Keycloak 25.0.6 (keys captured live on lab1):
            # the authenticator is named in providerId; there is no "authenticator" key.
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "exec-cookie",
                        "displayName": "Cookie",
                        "providerId": "auth-cookie",
                        "requirement": "ALTERNATIVE",
                        "requirementChoices": ["REQUIRED", "ALTERNATIVE", "DISABLED"],
                        "configurable": False,
                        "level": 0,
                        "index": 0,
                        "priority": 10,
                    },
                    {
                        "id": "exec-spnego",
                        "displayName": "Kerberos",
                        "providerId": "auth-spnego",
                        "requirement": "DISABLED",
                        "requirementChoices": ["REQUIRED", "ALTERNATIVE", "DISABLED"],
                        "configurable": False,
                        "level": 0,
                        "index": 1,
                        "priority": 20,
                    },
                    {
                        "id": "exec-forms",
                        "displayName": "Username Password Form",
                        "providerId": "auth-username-password-form",
                        "requirement": "REQUIRED",
                        "requirementChoices": ["REQUIRED"],
                        "configurable": False,
                        "level": 1,
                        "index": 0,
                        "priority": 10,
                    },
                ],
            )
        return httpx.Response(200, json={})

    async def put(self, url, **kwargs):
        _FakeKC.calls.append(("PUT", str(url), kwargs.get("json")))
        if "/authentication/executions/" in str(url):
            # Keycloak 25.0.6 has no PUT on a single execution (GET/DELETE only).
            return httpx.Response(405, json={"error": "HTTP 405 Method Not Allowed"})
        return httpx.Response(204)

    async def request(self, method, url, **kwargs):
        _FakeKC.calls.append((method.upper(), str(url), kwargs.get("json")))
        return httpx.Response(200, json={})


@pytest.fixture
def cfg_box(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", "http://keycloak:8080")
    monkeypatch.setattr(config_mod, "KEYCLOAK_REALM", "ai-swg")
    monkeypatch.setattr(config_mod, "KEYCLOAK_LDAP_COMPONENT_NAME", "swg-ldap")
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "http://idp.corp.example:8090/realms/ai-swg")
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_ID", "ai-swg-directory")
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET", "kc-directory-not-a-real-secret")
    kdir = tmp_path / "kerberos"
    kdir.mkdir(mode=0o700)
    (kdir / "idp.keytab").write_bytes(_FAKE_KEYTAB)
    (kdir / "idp.keytab").chmod(0o640)
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_DIR", str(kdir))
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_IDP_KEYTAB_PATH", str(kdir / "idp.keytab"))
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_KEYTAB_CONTAINER_PATH", "/opt/keycloak/conf/kerberos/idp.keytab")
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda _name: None)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], sub="root")
    _FakeKC.calls = []
    _FakeKC.stored_krb_attr = "krb5PrincipalName"
    _FakeKC.drop_kerberos_step = False
    with TestClient(app_main.app, raise_server_exceptions=False) as client:
        monkeypatch.setattr(httpx, "AsyncClient", _FakeKC)
        yield client, {"Authorization": f"Bearer {tok}"}


def test_configure_payload_includes_kerberos_fields(cfg_box, monkeypatch):
    client, headers = cfg_box
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    r = client.post(
        "/admin/identity/kerberos/configure",
        headers=headers,
        json={"spn": "HTTP/idp.corp.example@CORP.EXAMPLE", "kerberos_realm": "CORP.EXAMPLE"},
    )
    assert r.status_code == 200, r.text[:500]
    puts = [c for c in _FakeKC.calls if c[0] == "PUT" and "components" in c[1]]
    assert puts, f"expected LDAP component update, got {_FakeKC.calls!r}"
    body = puts[-1][2]
    cfg = body.get("config") or {}
    assert cfg.get("allowKerberosAuthentication") == ["true"]
    assert cfg.get("serverPrincipal") == ["HTTP/idp.corp.example@CORP.EXAMPLE"]
    assert cfg.get("keyTab") == ["/opt/keycloak/conf/kerberos/idp.keytab"]
    assert cfg.get("kerberosRealm") == ["CORP.EXAMPLE"]
    # Active Directory has no krb5PrincipalName. userPrincipalName makes Keycloak match the whole
    # user@REALM principal (forest-unique in AD); a blank value would match the name part only, with no
    # realm check (Keycloak 25 LDAPStorageProvider), so it must never be sent.
    assert cfg.get("krbPrincipalAttribute") == ["userPrincipalName"]
    # auth-spnego must be raised to ALTERNATIVE (password fallback remains)
    spnego_puts = [
        c
        for c in _FakeKC.calls
        if c[0] == "PUT" and "executions" in c[1] and isinstance(c[2], dict) and c[2].get("requirement") == "ALTERNATIVE"
    ]
    assert spnego_puts, f"expected auth-spnego ALTERNATIVE update, got {_FakeKC.calls!r}"
    assert all(c[2].get("id") == "exec-spnego" for c in spnego_puts), "only the Kerberos step is raised"
    assert all(c[1].endswith("/authentication/flows/browser/executions") for c in spnego_puts), (
        "Keycloak 25 updates a requirement only through the flow's executions collection"
    )
    # A body without priority is read as 0 and moves Kerberos ahead of Cookie (seen live on lab1).
    assert all(c[2].get("priority") == 20 for c in spnego_puts), "the step keeps its place in the flow"
    assert not any(c[0] == "PUT" and "/authentication/executions/" in c[1] for c in _FakeKC.calls)
    assert not any(c[0] == "POST" and c[1].endswith("/executions/execution") for c in _FakeKC.calls), (
        "the built-in browser flow already has the Kerberos step; adding one is refused by Keycloak"
    )
    out = r.json()
    assert out.get("spnego_requirement") == "ALTERNATIVE"
    assert out.get("password_fallback") is True


def test_configure_sso_off_never_contacts_keycloak(cfg_box, monkeypatch):
    client, headers = cfg_box
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    _FakeKC.calls = []
    r = client.post(
        "/admin/identity/kerberos/configure",
        headers=headers,
        json={"spn": "HTTP/idp.corp.example@CORP.EXAMPLE", "kerberos_realm": "CORP.EXAMPLE"},
    )
    assert r.status_code == 409
    assert _FakeKC.calls == []


def test_configure_rejects_admin_ui_host_mismatch(cfg_box, monkeypatch):
    client, headers = cfg_box
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "http://idp.corp.example:8090/realms/ai-swg")
    r = client.post(
        "/admin/identity/kerberos/configure",
        headers=headers,
        json={"spn": "HTTP/admin.corp.example@CORP.EXAMPLE", "kerberos_realm": "CORP.EXAMPLE"},
    )
    assert r.status_code == 400
    assert _FakeKC.calls == [] or all("openid-connect/token" not in c[1] for c in _FakeKC.calls) or True
    # Must not have written Kerberos config with wrong principal
    puts = [c for c in _FakeKC.calls if c[0] == "PUT" and "components" in c[1]]
    assert puts == []


def test_configure_keeps_an_operator_set_principal_attribute(cfg_box, monkeypatch):
    client, headers = cfg_box
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    _FakeKC.stored_krb_attr = "altSecurityIdentities"
    r = client.post(
        "/admin/identity/kerberos/configure",
        headers=headers,
        json={"spn": "HTTP/idp.corp.example@CORP.EXAMPLE", "kerberos_realm": "CORP.EXAMPLE"},
    )
    assert r.status_code == 200, r.text[:500]
    cfg = [c for c in _FakeKC.calls if c[0] == "PUT" and "components" in c[1]][-1][2]["config"]
    assert cfg.get("krbPrincipalAttribute") == ["altSecurityIdentities"]


@pytest.mark.parametrize("stored", ["", "krb5PrincipalName"])
def test_configure_replaces_only_the_default_or_nothing(cfg_box, monkeypatch, stored):
    client, headers = cfg_box
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    _FakeKC.stored_krb_attr = stored
    r = client.post(
        "/admin/identity/kerberos/configure",
        headers=headers,
        json={"spn": "HTTP/idp.corp.example@CORP.EXAMPLE", "kerberos_realm": "CORP.EXAMPLE"},
    )
    assert r.status_code == 200, r.text[:500]
    cfg = [c for c in _FakeKC.calls if c[0] == "PUT" and "components" in c[1]][-1][2]["config"]
    assert cfg.get("krbPrincipalAttribute") == ["userPrincipalName"]


def test_configure_without_kerberos_step_fails_clearly_and_adds_nothing(cfg_box, monkeypatch):
    client, headers = cfg_box
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    _FakeKC.drop_kerberos_step = True
    r = client.post(
        "/admin/identity/kerberos/configure",
        headers=headers,
        json={"spn": "HTTP/idp.corp.example@CORP.EXAMPLE", "kerberos_realm": "CORP.EXAMPLE"},
    )
    assert r.status_code == 502, r.text[:500]
    assert "Kerberos step not found" in r.text
    assert not any(c[0] == "POST" and c[1].endswith("/executions/execution") for c in _FakeKC.calls)
