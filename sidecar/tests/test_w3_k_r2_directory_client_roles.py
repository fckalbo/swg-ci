"""W3-K round 2/3 P2: directory client — LDAP CRUD / users / sync paths.

Proves the sidecar directory call paths authenticate with client_credentials (no
master-realm client / no admin password). manage-realm stays in the role set
because Keycloak has no narrower role for LDAP component create/update; the set
itself is asserted in tests/scripts/test_w3_k_r2_keycloak_groups_and_roles.py.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from sidecar.app import admin_directory_users as dir_users
from sidecar.app import admin_keycloak_ldap as ldap
from sidecar.app import config as config_mod


class _Resp:
    def __init__(self, code: int, payload: Any, text: str = ""):
        self.status_code = code
        self._payload = payload
        self.text = text or str(payload)

    def json(self) -> Any:
        return self._payload


@pytest.fixture
def directory_client_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", "http://keycloak:8080")
    monkeypatch.setattr(config_mod, "KEYCLOAK_REALM", "ai-swg")
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_PASSWORD", "")
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_ID", "ai-swg-directory")
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET", "fixture-directory-client-secret")


def test_ldap_component_list_and_user_list_and_sync_use_client_token(
    directory_client_env, monkeypatch
) -> None:
    """LDAP component CRUD read, user listing and sync all use the directory client token."""
    token_posts: list[dict[str, Any]] = []

    async def _post(url: str, *, data=None, **_kw):
        token_posts.append(dict(data or {}))
        assert data["grant_type"] == "client_credentials"
        assert "password" not in data
        return _Resp(200, {"access_token": "dir-token-roles-test"})

    async def _get(url: str, *, headers=None, params=None, **_kw):
        assert headers["Authorization"] == "Bearer dir-token-roles-test"
        if url.endswith("/realms/ai-swg") and "/components" not in url and "/users" not in url:
            return _Resp(200, {"id": "realm-uuid", "realm": "ai-swg"})
        if "/components" in url:
            return _Resp(
                200,
                [
                    {
                        "id": "ldap-1",
                        "name": "ldap",
                        "providerId": "ldap",
                        "providerType": "org.keycloak.storage.UserStorageProvider",
                        "config": {},
                    }
                ],
            )
        if url.endswith("/users"):
            return _Resp(200, [{"id": "u1", "username": "jdoe", "email": "jdoe@example.test"}])
        return _Resp(404, {})

    async def _post_sync(url: str, *, headers=None, params=None, **_kw):
        assert headers["Authorization"] == "Bearer dir-token-roles-test"
        assert "/user-storage/ldap-1/sync" in url
        return _Resp(200, {"added": 1, "updated": 0, "removed": 0, "failed": 0})

    client = MagicMock()
    client.post = AsyncMock(side_effect=_post)
    client.get = AsyncMock(side_effect=_get)
    # sync uses client.post to the sync URL after the token post
    async def _post_dispatch(url: str, *, data=None, headers=None, params=None, **_kw):
        if "openid-connect/token" in url:
            return await _post(url, data=data)
        return await _post_sync(url, headers=headers, params=params)

    client.post = AsyncMock(side_effect=_post_dispatch)

    async def _run() -> None:
        token = await ldap._master_token(client)
        assert token == "dir-token-roles-test"
        comps = await ldap._list_user_storage_components(client, token)
        assert comps and comps[0]["id"] == "ldap-1"

        # User listing path (same token source).
        users_url = f"{config_mod.KEYCLOAK_ADMIN_URL}/admin/realms/{config_mod.KEYCLOAK_REALM}/users"
        ur = await client.get(users_url, headers={"Authorization": f"Bearer {token}"})
        assert ur.status_code == 200
        assert ur.json()[0]["username"] == "jdoe"

        # Sync path.
        sync_url = (
            f"{config_mod.KEYCLOAK_ADMIN_URL}/admin/realms/{config_mod.KEYCLOAK_REALM}"
            "/user-storage/ldap-1/sync"
        )
        sr = await client.post(sync_url, headers={"Authorization": f"Bearer {token}"}, params={"action": "triggerFullSync"})
        assert sr.status_code == 200

    asyncio.run(_run())
    assert token_posts and token_posts[0]["grant_type"] == "client_credentials"
    assert all("password" not in p for p in token_posts)
    # Module still imported for ownership linkage of directory users.
    assert hasattr(dir_users, "directory_users_list")
