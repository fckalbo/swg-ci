"""W2-PF6: Directory / identity routes with single sign-on off, and with Keycloak unreachable.

Proof attempt 3: ``GET /admin/identity/ldap`` answered 500 (name resolution of ``keycloak``) on a
box with ``SWG_SSO_ENABLED=0``, where no Keycloak container exists by design. Rules pinned here:

* SSO off (the one switch, ``config.SWG_SSO_ENABLED`` from ``parse_sso_enabled``): no route
  contacts Keycloak. Reads the Directory page needs answer 200 with the SSO-off state; actions
  that need Keycloak answer 409 with a plain message.
* SSO on and Keycloak unreachable: 503 with a plain message, never a 500.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_directory_users as dir_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.directory_sync import store as dir_store
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

LDAP_BODY = {
    "connection_url": "ldaps://dc.corp.example:636",
    "bind_dn": "CN=svc,OU=Users,DC=corp,DC=example",
    "bind_password": "not-a-real-secret-1",
    "users_dn": "OU=Users,DC=corp,DC=example",
}

# (method, path, json) for every route that reaches Keycloak.
# Kerberos IdP keytab routes are superadmin-only (W5-SSO); covered in test_w5_sso_kerberos_*.
KEYCLOAK_ROUTES = [
    ("GET", "/admin/identity/ldap", None),
    ("POST", "/admin/identity/ldap", LDAP_BODY),
    ("POST", "/admin/identity/ldap/login-smoke", {"username": "jdoe", "password": "x-not-real-9"}),
    ("GET", "/admin/directory/users", None),
    ("GET", "/admin/directory/sync-status", None),
    ("POST", "/admin/directory/ldap-sync", None),
    ("GET", "/admin/directory/ous", None),
    ("POST", "/admin/directory/sync", {"selected_ou_dns": ["OU=Users,DC=corp,DC=example"]}),
    ("GET", "/admin/directory/computers", None),
    ("POST", "/admin/directory/computers/sync", None),
]
# SSO off: reads the Directory page renders answer 200 with the state; the rest 409.
SSO_OFF_OK = {
    "/admin/identity/ldap": "GET",
    "/admin/identity/ldap/login-smoke": "POST",
    "/admin/directory/sync-status": "GET",
}


class _UnreachableKeycloak:
    """Stands in for httpx.AsyncClient: every request is recorded and fails like a missing host."""

    calls: list[str] = []

    def __init__(self, *_a, **_k) -> None:
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_a):
        return None

    async def aclose(self) -> None:
        return None

    async def _fail(self, url) -> None:
        _UnreachableKeycloak.calls.append(str(url))
        raise httpx.ConnectError("[Errno -3] Temporary failure in name resolution")

    async def get(self, url, **_k):
        await self._fail(url)

    async def post(self, url, **_k):
        await self._fail(url)

    async def put(self, url, **_k):
        await self._fail(url)

    async def request(self, _method, url, **_k):
        await self._fail(url)


@pytest.fixture
def box(monkeypatch: pytest.MonkeyPatch, tmp_path):
    """A box whose compose sets the Keycloak admin URL and password (as the appliance does)."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", "http://keycloak:8080")
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_PASSWORD", "kc-not-a-real-secret")
    monkeypatch.setattr(config_mod, "KEYCLOAK_REALM", "ai-swg")
    # F-168: directory federation uses the scoped client, not the master admin password.
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_ID", "ai-swg-directory")
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET", "kc-directory-not-a-real-secret")
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda _name: None)
    dir_store.reset_memory_store()
    dir_mod.kc_list_breaker.reset_for_tests()
    _UnreachableKeycloak.calls = []
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="admin")
    with TestClient(app_main.app, raise_server_exceptions=False) as client:
        # After start-up (the lifespan builds its own real client): every Keycloak call fails.
        monkeypatch.setattr(httpx, "AsyncClient", _UnreachableKeycloak)
        yield client, {"Authorization": f"Bearer {tok}"}
    dir_store.reset_memory_store()
    dir_mod.kc_list_breaker.reset_for_tests()


def _call(client: TestClient, headers: dict, method: str, path: str, body):
    return client.request(method, path, headers=headers, json=body) if body is not None else client.request(
        method, path, headers=headers
    )


# --- SSO off ---


@pytest.mark.parametrize("method,path,body", KEYCLOAK_ROUTES, ids=[f"{m} {p}" for m, p, _ in KEYCLOAK_ROUTES])
def test_sso_off_never_contacts_keycloak_and_never_500s(box, monkeypatch, method, path, body) -> None:
    client, headers = box
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    r = _call(client, headers, method, path, body)
    assert _UnreachableKeycloak.calls == [], f"{method} {path} contacted Keycloak with SSO off"
    if SSO_OFF_OK.get(path) == method:
        assert r.status_code == 200, (method, path, r.status_code, r.text[:300])
    else:
        assert r.status_code == 409, (method, path, r.status_code, r.text[:300])
        assert "single sign-on is off" in r.json()["detail"].lower()


def test_sso_off_directory_page_state(box, monkeypatch) -> None:
    client, headers = box
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    body = client.get("/admin/identity/ldap", headers=headers).json()
    assert body["sso_enabled"] is False
    assert body["configured"] is False
    assert "single sign-on is off" in body["detail"].lower()
    # Off by design is not a fault: the console badge must not turn "degraded" for it.
    assert body["keycloakAdminOk"] is None
    assert body["claims"]["replaces_sso"] is False and body["honesty"]


def test_sso_off_login_smoke_says_so(box, monkeypatch) -> None:
    client, headers = box
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    body = client.post(
        "/admin/identity/ldap/login-smoke", headers=headers, json={"username": "jdoe", "password": "x-not-real-9"}
    ).json()
    assert body["ok"] is False and body["status"] == "sso_off"


def test_sso_off_sync_status_state(box, monkeypatch) -> None:
    client, headers = box
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    body = client.get("/admin/directory/sync-status", headers=headers).json()
    assert body["sso_enabled"] is False and body["in_progress"] is False and body["last_sync"] is None


def test_sso_off_keycloak_groups_not_fetched(monkeypatch) -> None:
    from sidecar.app.access import keycloak_groups

    monkeypatch.setattr(config_mod, "FF_ACCESS_KEYCLOAK_GROUPS", True)
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", "http://keycloak:8080")
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_PASSWORD", "kc-not-a-real-secret")
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    _UnreachableKeycloak.calls = []
    monkeypatch.setattr(httpx, "AsyncClient", _UnreachableKeycloak)
    assert keycloak_groups.keycloak_groups_enabled() is False
    assert asyncio.run(keycloak_groups.list_keycloak_groups()) == []
    assert _UnreachableKeycloak.calls == []


# --- SSO on, Keycloak unreachable ---


@pytest.mark.parametrize("method,path,body", KEYCLOAK_ROUTES, ids=[f"{m} {p}" for m, p, _ in KEYCLOAK_ROUTES])
def test_sso_on_keycloak_unreachable_is_a_plain_503(box, monkeypatch, method, path, body) -> None:
    client, headers = box
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    r = _call(client, headers, method, path, body)
    assert r.status_code == 503, (method, path, r.status_code, r.text[:300])
    detail = r.json()["detail"]
    assert "keycloak" in detail.lower() and "Traceback" not in r.text and "Errno" not in r.text
    assert _UnreachableKeycloak.calls, f"{method} {path} did not try Keycloak with SSO on"
