"""W3-K round 2: Access Keycloak groups use the directory client_credentials token."""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from sidecar.app import config as config_mod
from sidecar.app.access import keycloak_groups


class _FakeResponse:
    def __init__(self, status_code: int, payload: Any):
        self.status_code = status_code
        self._payload = payload
        self.text = str(payload)

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("err", request=MagicMock(), response=MagicMock())

    def json(self) -> Any:
        return self._payload


@pytest.fixture
def groups_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    monkeypatch.setattr(config_mod, "FF_ACCESS_KEYCLOAK_GROUPS", True)
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", "http://keycloak:8080")
    monkeypatch.setattr(config_mod, "KEYCLOAK_REALM", "ai-swg")
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_PASSWORD", "")  # gone from sidecar env
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_ID", "ai-swg-directory")
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET", "fixture-directory-client-secret")


def test_keycloak_groups_enabled_without_admin_password(groups_env) -> None:
    assert keycloak_groups.keycloak_groups_enabled() is True


def test_list_and_resolve_members_use_client_credentials(groups_env, monkeypatch) -> None:
    posts: list[dict[str, Any]] = []
    gets: list[str] = []

    async def _post(url: str, *, data=None, **_kw):
        posts.append({"url": url, "data": dict(data or {})})
        assert data["grant_type"] == "client_credentials"
        assert data["client_id"] == "ai-swg-directory"
        assert data["client_secret"] == "fixture-directory-client-secret"
        assert "password" not in data
        return _FakeResponse(200, {"access_token": "dir-token-not-real"})

    async def _get(url: str, *, headers=None, params=None, **_kw):
        gets.append(url)
        assert headers and headers.get("Authorization") == "Bearer dir-token-not-real"
        if url.endswith("/groups") and "/members" not in url:
            return _FakeResponse(
                200,
                [{"id": "g1", "name": "ops", "path": "/ops", "subGroups": []}],
            )
        if url.endswith("/groups/g1"):
            return _FakeResponse(200, {"id": "g1", "path": "/ops"})
        if url.endswith("/groups/g1/members"):
            return _FakeResponse(
                200,
                [{"username": "alice", "email": "alice@example.test"}],
            )
        return _FakeResponse(404, {})

    client = MagicMock()
    client.post = AsyncMock(side_effect=_post)
    client.get = AsyncMock(side_effect=_get)
    client.__aenter__ = AsyncMock(return_value=client)
    client.__aexit__ = AsyncMock(return_value=False)
    monkeypatch.setattr(httpx, "AsyncClient", MagicMock(return_value=client))

    listed = asyncio.run(keycloak_groups.list_keycloak_groups())
    assert listed == [{"id": "g1", "name": "ops", "path": "/ops", "source": "keycloak"}]
    assert posts and posts[0]["data"]["grant_type"] == "client_credentials"

    subjects, predicates = asyncio.run(keycloak_groups.resolve_keycloak_group_members("g1"))
    assert "alice" in subjects
    assert any("ops" in p or "g1" in p for p in predicates)
    assert any("/groups/g1/members" in u for u in gets)


def test_ff_off_still_disables_groups(monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    monkeypatch.setattr(config_mod, "FF_ACCESS_KEYCLOAK_GROUPS", False)
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", "http://keycloak:8080")
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET", "fixture-directory-client-secret")
    assert keycloak_groups.keycloak_groups_enabled() is False
    assert asyncio.run(keycloak_groups.list_keycloak_groups()) == []
