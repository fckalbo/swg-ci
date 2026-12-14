"""F-061: GET /api/auth/session-check — nginx auth_request gate for /grafana/.

204 for a valid Admin UI session with role admin or superadmin (CTO ruling, W1-C fix round 2:
Grafana Viewer sees every log stream and tenant, more than auditor / policy_editor may see in the
Admin UI). A valid session with a lower role is 403; no or a bad session is 401. No body, no cookie.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_session as session_mod
from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.jwt_tokens import issue_access_token
from sidecar.tests.conftest import FakeRedis, RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH
from sidecar.tests.test_logs_api import _patch_lifespan_deps

PATH = "/api/auth/session-check"


@pytest.fixture
def fake_redis(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeRedis:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    redis = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "ADMIN_SESSION_COOKIE", True)
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "pub.pem"))
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(tmp_path / "priv.pem"))
    (tmp_path / "pub.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    (tmp_path / "priv.pem").write_text(RSA_PRIVATE_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    from sidecar.app import jwt_tokens as jt

    jt._load_jwt_private_key.cache_clear()
    # W2-E: each request re-reads the account; alice holds every role a test session claims.
    users = MagicMock()
    users.find_one = AsyncMock(
        return_value={"username": "alice", "roles": ["admin", "superadmin", "auditor", "policy_editor", "viewer"]}
    )
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    monkeypatch.setattr(session_mod, "_session_user_cache", {})
    return redis


def _session(redis: FakeRedis, roles: list[str], *, expires_seconds: int | None = None) -> str:
    token = issue_access_token(sub="alice", tenant_id="global", roles=roles, expires_seconds=expires_seconds)
    session_id = f"sess-{'-'.join(roles) or 'none'}-{expires_seconds}"
    redis.kv[f"{session_mod.SESSION_KEY_PREFIX}{session_id}"] = json.dumps(
        {
            "jwt_token": token,
            "user_id": "alice",
            "username": "alice",
            "tenant_id": "global",
            "roles": roles,
            "created_at": time.time(),
            "auth_epoch": 0,
            "method": "local",
        }
    )
    return session_id


def _check(session_id: str | None) -> "object":
    with TestClient(app_main.app) as client:
        if session_id is not None:
            client.cookies.set(config_mod.ADMIN_SESSION_COOKIE_NAME, session_id, path="/")
        return client.get(PATH)


def _assert_bare(r) -> None:
    assert r.content == b""
    assert "set-cookie" not in {k.lower() for k in r.headers.keys()}


def test_no_cookie_is_401(fake_redis: FakeRedis) -> None:
    r = _check(None)
    assert r.status_code == 401
    _assert_bare(r)


def test_unknown_or_expired_lease_is_401(fake_redis: FakeRedis) -> None:
    r = _check("no-such-session")
    assert r.status_code == 401
    _assert_bare(r)


def test_expired_jwt_in_lease_is_401(fake_redis: FakeRedis) -> None:
    r = _check(_session(fake_redis, ["admin"], expires_seconds=-120))
    assert r.status_code == 401
    _assert_bare(r)


def test_bearer_without_session_is_401(fake_redis: FakeRedis) -> None:
    # The gate is the Admin UI session cookie only; a bearer header does not open Grafana.
    token = issue_access_token(sub="alice", tenant_id="global", roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.get(PATH, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401


@pytest.mark.parametrize("roles", [["viewer"], [], ["auditor"], ["policy_editor"], ["auditor", "policy_editor"]])
def test_signed_in_without_grafana_role_is_403(fake_redis: FakeRedis, roles: list[str]) -> None:
    # A real session, but not admin: refuse without sending the browser back to sign-in (no loop).
    r = _check(_session(fake_redis, roles))
    assert r.status_code == 403
    _assert_bare(r)


@pytest.mark.parametrize("role", ["admin", "superadmin"])
def test_valid_session_is_204(fake_redis: FakeRedis, role: str) -> None:
    r = _check(_session(fake_redis, [role]))
    assert r.status_code == 204
    _assert_bare(r)


def test_session_cookie_disabled_is_401(fake_redis: FakeRedis, monkeypatch: pytest.MonkeyPatch) -> None:
    sid = _session(fake_redis, ["admin"])
    monkeypatch.setattr(config_mod, "ADMIN_SESSION_COOKIE", False)
    assert _check(sid).status_code == 401


@pytest.mark.parametrize("header", ["X-SWG-Tenant-Id", "X-Tenant-Id"])
def test_tenant_header_mismatch_is_401(fake_redis: FakeRedis, header: str) -> None:
    sid = _session(fake_redis, ["admin"])  # tenant "global"
    with TestClient(app_main.app) as client:
        client.cookies.set(config_mod.ADMIN_SESSION_COOKIE_NAME, sid, path="/")
        r = client.get(PATH, headers={header: "other-tenant"})
        ok = client.get(PATH, headers={header: "global"})
    assert r.status_code == 401
    _assert_bare(r)
    assert ok.status_code == 204


def test_redis_down_is_401(fake_redis: FakeRedis, monkeypatch: pytest.MonkeyPatch) -> None:
    sid = _session(fake_redis, ["admin"])

    real_get = fake_redis.get

    async def _boom(key: str):
        # Startup reads Redis too; fail only the session lookup.
        if key.startswith(session_mod.SESSION_KEY_PREFIX):
            raise ConnectionError("redis down")
        return await real_get(key)

    monkeypatch.setattr(fake_redis, "get", _boom)
    r = _check(sid)
    assert r.status_code == 401
    _assert_bare(r)


def test_redis_client_missing_is_401(fake_redis: FakeRedis, monkeypatch: pytest.MonkeyPatch) -> None:
    sid = _session(fake_redis, ["admin"])
    monkeypatch.setattr(database_mod, "redis_client", None)
    assert _check(sid).status_code == 401


def test_deleted_account_is_401(fake_redis: FakeRedis) -> None:
    """W2-E F-086: a session of a deleted account no longer opens Grafana."""
    sid = _session(fake_redis, ["admin"])
    database_mod.admin_users_collection.find_one = AsyncMock(return_value=None)
    r = _check(sid)
    assert r.status_code == 401
    _assert_bare(r)


def test_account_store_down_is_401(fake_redis: FakeRedis) -> None:
    """Fail closed when the account re-check cannot run."""
    sid = _session(fake_redis, ["admin"])
    database_mod.admin_users_collection.find_one = AsyncMock(side_effect=RuntimeError("mongo down"))
    r = _check(sid)
    assert r.status_code == 401
    _assert_bare(r)
