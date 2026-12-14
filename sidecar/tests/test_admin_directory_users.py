"""Directory users Keycloak proxy: RBAC, search, rate limit, masking, breaker, sync cooldown."""

from __future__ import annotations

from unittest.mock import MagicMock

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_directory_users as dir_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def _kc_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", "http://keycloak:8080")
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_PASSWORD", "secret")
    monkeypatch.setattr(config_mod, "KEYCLOAK_REALM", "ai-swg")
    # F-168: directory routes authenticate with the scoped client (not the master password).
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_ID", "ai-swg-directory")
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET", "fixture-directory-client-secret")


class _Resp:
    def __init__(self, status_code: int = 200, payload: list | dict | None = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload if payload is not None else []
        self.text = text
        self.request = MagicMock()

    def json(self):
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("err", request=self.request, response=self)


class _FakeHttpxClient:
    def __init__(self, handler) -> None:
        self._handler = handler

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def get(self, url: str, **kwargs):
        return await self._handler("get", url, kwargs)

    async def post(self, url: str, **kwargs):
        return await self._handler("post", url, kwargs)


@pytest.fixture(autouse=True)
def _reset_breaker():
    dir_mod.kc_list_breaker.reset_for_tests()
    yield
    dir_mod.kc_list_breaker.reset_for_tests()


def test_directory_users_search_too_short(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify directory users search too short."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    _kc_env(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"])
    with TestClient(app_main.app) as client:
        r = client.get(
            "/admin/directory/users",
            params={"search": "ab"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 400


def test_directory_users_rbac_forbidden(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify directory users rbac forbidden."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    _kc_env(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=[])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/directory/users", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403


def test_directory_users_ok_and_pagination_has_more(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify directory users ok and pagination has more."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    _kc_env(monkeypatch)

    users_payload = [
        {
            "username": "u1",
            "firstName": "A",
            "lastName": "B",
            "email": "alice@corp.com",
            "enabled": True,
            "federatedIdentities": [{"identityProvider": "ldap"}],
        },
        {
            "username": "u2",
            "email": "bob@corp.com",
            "enabled": False,
        },
        {"username": "extra"},
    ]

    async def handler(method, url, kwargs):
        if method == "get" and "/users" in url and "components" not in url:
            return _Resp(200, users_payload)
        if method == "get" and "components" in url:
            return _Resp(200, [{"id": "c1", "providerId": "ldap", "config": {"lastSync": ["1715000000000"]}}])
        if "openid-connect/token" in url and method == "post":
            return _Resp(200, {"access_token": "t"})
        return _Resp(404, [])

    monkeypatch.setattr(dir_mod, "_kc_http_client", lambda **kwargs: _FakeHttpxClient(handler))

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], sub="editor1")
    with TestClient(app_main.app) as client:
        r = client.get(
            "/admin/directory/users",
            params={"max": 2, "first": 0},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200
    body = r.json()
    assert body["has_more"] is True
    assert len(body["items"]) == 2
    assert body["items"][0]["email"] == "alice@corp.com"
    assert body["items"][0]["source"] == "LDAP"
    assert body["items"][1]["source"] == "Local"
    assert body.get("last_sync")


def test_directory_users_email_masking_auditor(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify directory users email masking auditor."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    _kc_env(monkeypatch)
    monkeypatch.setattr(config_mod, "DIRECTORY_EMAIL_MASKING", True)

    users_payload = [
        {"username": "x", "email": "jane@company.com", "firstName": "", "lastName": ""},
    ]

    async def handler(method, url, kwargs):
        if method == "get" and "/users" in url and "components" not in url:
            return _Resp(200, users_payload)
        if method == "get" and "components" in url:
            return _Resp(200, [])
        if "openid-connect/token" in url and method == "post":
            return _Resp(200, {"access_token": "t"})
        return _Resp(404, [])

    monkeypatch.setattr(dir_mod, "_kc_http_client", lambda **kwargs: _FakeHttpxClient(handler))

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"], sub="aud1")
    with TestClient(app_main.app) as client:
        r = client.get("/admin/directory/users", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    assert r.json()["items"][0]["email"] == "j***@company.com"


def test_directory_users_no_mask_when_disabled(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify directory users no mask when disabled."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    _kc_env(monkeypatch)
    monkeypatch.setattr(config_mod, "DIRECTORY_EMAIL_MASKING", False)

    users_payload = [{"username": "x", "email": "jane@company.com"}]

    async def handler(method, url, kwargs):
        if method == "get" and "/users" in url and "components" not in url:
            return _Resp(200, users_payload)
        if method == "get" and "components" in url:
            return _Resp(200, [])
        if "openid-connect/token" in url and method == "post":
            return _Resp(200, {"access_token": "t"})
        return _Resp(404, [])

    monkeypatch.setattr(dir_mod, "_kc_http_client", lambda **kwargs: _FakeHttpxClient(handler))

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/directory/users", headers={"Authorization": f"Bearer {tok}"})
    assert r.json()["items"][0]["email"] == "jane@company.com"


def test_directory_users_rate_limit(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify directory users rate limit."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    _kc_env(monkeypatch)

    async def handler(method, url, kwargs):
        if method == "get" and "/users" in url and "components" not in url:
            return _Resp(200, [])
        if method == "get" and "components" in url:
            return _Resp(200, [])
        if "openid-connect/token" in url and method == "post":
            return _Resp(200, {"access_token": "t"})
        return _Resp(404, [])

    monkeypatch.setattr(dir_mod, "_kc_http_client", lambda **kwargs: _FakeHttpxClient(handler))

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="same-sub")
    headers = {"Authorization": f"Bearer {tok}"}
    with TestClient(app_main.app) as client:
        for _ in range(10):
            assert client.get("/admin/directory/users", headers=headers).status_code == 200
        blocked = client.get("/admin/directory/users", headers=headers)
    assert blocked.status_code == 429


def test_directory_users_circuit_breaker(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify directory users circuit breaker."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    _kc_env(monkeypatch)

    async def handler(method, url, kwargs):
        if method == "get" and "/users" in url and "components" not in url:
            return _Resp(500, [], text="boom")
        if "openid-connect/token" in url and method == "post":
            return _Resp(200, {"access_token": "t"})
        return _Resp(404, [])

    monkeypatch.setattr(dir_mod, "_kc_http_client", lambda **kwargs: _FakeHttpxClient(handler))

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        for _ in range(3):
            r = client.get("/admin/directory/users", headers={"Authorization": f"Bearer {tok}"})
            assert r.status_code == 502  # Keycloak answered with an error
        r4 = client.get("/admin/directory/users", headers={"Authorization": f"Bearer {tok}"})
    assert r4.status_code == 503  # W2-PF6: circuit open = temporarily unavailable
    assert "circuit open" in (r4.json().get("detail") or "").lower()


def test_sync_status_admin_only(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify sync status admin only."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    _kc_env(monkeypatch)

    ldap_comp = {
        "id": "cid",
        "providerId": "ldap",
        "config": {"lastSync": ["1715000000000"]},
    }

    async def handler(method, url, kwargs):
        if "components" in url and method == "get":
            return _Resp(200, [ldap_comp])
        if "openid-connect/token" in url and method == "post":
            return _Resp(200, {"access_token": "t"})
        return _Resp(404, [])

    monkeypatch.setattr(dir_mod, "_kc_http_client", lambda **kwargs: _FakeHttpxClient(handler))

    tok_aud = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        denied = client.get("/admin/directory/sync-status", headers={"Authorization": f"Bearer {tok_aud}"})
    assert denied.status_code == 403

    tok_adm = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        ok = client.get("/admin/directory/sync-status", headers={"Authorization": f"Bearer {tok_adm}"})
    assert ok.status_code == 200
    body = ok.json()
    assert body["in_progress"] is False
    assert body["last_sync"] is not None
    assert body["last_sync"].endswith("Z")


def test_ldap_sync_cooldown(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify ldap sync cooldown."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    _kc_env(monkeypatch)
    monkeypatch.setattr(config_mod, "DIRECTORY_SYNC_COOLDOWN_SECONDS", 900)

    ldap_comp = {"id": "ldap-id-1", "providerId": "ldap", "name": "swg-ldap"}

    async def handler(method, url, kwargs):
        if method == "get" and "components" in url:
            return _Resp(200, [ldap_comp])
        if "openid-connect/token" in url and method == "post":
            return _Resp(200, {"access_token": "t"})
        if method == "post" and "/sync" in url:
            return _Resp(204, {})
        return _Resp(404, [])

    monkeypatch.setattr(dir_mod, "_kc_http_client", lambda **kwargs: _FakeHttpxClient(handler))

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], tenant_id="t-acme")
    headers = {"Authorization": f"Bearer {tok}"}
    with TestClient(app_main.app) as client:
        r1 = client.post("/admin/directory/ldap-sync", headers=headers)
        r2 = client.post("/admin/directory/ldap-sync", headers=headers)
    assert r1.status_code == 200
    assert r2.status_code == 429


def test_ldap_sync_policy_editor_forbidden(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify ldap sync policy editor forbidden."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    _kc_env(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"])
    with TestClient(app_main.app) as client:
        r = client.post("/admin/directory/ldap-sync", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403
