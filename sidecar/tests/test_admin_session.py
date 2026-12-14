"""R12 BFF session cookie security: login, Redis lease, auth-check, failure paths."""

from __future__ import annotations

import json
import time
from http.cookies import SimpleCookie
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import bcrypt
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_session as session_mod
from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.policy.deps import set_classifier_facade
from sidecar.tests.conftest import FakeRedis, RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH
from sidecar.tests.test_logs_api import _patch_lifespan_deps


@pytest.fixture(autouse=True)
def _wire_classifier_facade() -> None:
    set_classifier_facade(classifier)


def _setup_login_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeRedis:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    fake_redis = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", fake_redis)
    monkeypatch.setattr(config_mod, "ADMIN_SESSION_COOKIE", True)
    monkeypatch.setattr(config_mod, "ADMIN_SESSION_COOKIE_SECURE", True)
    monkeypatch.setattr(config_mod, "ADMIN_SESSION_COOKIE_PATH", "/")
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "pub.pem"))
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(tmp_path / "priv.pem"))
    (tmp_path / "pub.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    (tmp_path / "priv.pem").write_text(RSA_PRIVATE_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    from sidecar.app import jwt_tokens as jt

    jt._load_jwt_private_key.cache_clear()

    ph = bcrypt.hashpw(b"pw123456", bcrypt.gensalt()).decode()
    users = MagicMock()
    users.find_one = AsyncMock(
        return_value={"username": "alice", "password_hash": ph, "roles": ["auditor", "admin"]}
    )
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    monkeypatch.setattr(
        database_mod,
        "mongo_collection",
        MagicMock(database={"admin_auth_log": MagicMock(insert_one=AsyncMock())}),
    )
    return fake_redis


def _parse_set_cookie(header: str) -> SimpleCookie:
    jar = SimpleCookie()
    jar.load(header)
    return jar


def test_bff_login_sets_secure_session_cookie(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Successful login emits HttpOnly session cookie without JWT in JSON body."""
    _setup_login_env(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        r = client.post("/api/auth/login", json={"username": "alice", "password": "pw123456"})
    assert r.status_code == 200
    body = r.json()
    assert body.get("session") is True
    assert "access_token" not in body
    assert body["user"]["username"] == "alice"

    raw_cookie = r.headers.get("set-cookie") or ""
    assert config_mod.ADMIN_SESSION_COOKIE_NAME in raw_cookie
    jar = _parse_set_cookie(raw_cookie)
    morsel = jar[config_mod.ADMIN_SESSION_COOKIE_NAME]
    assert morsel["path"] == "/"
    assert "httponly" in raw_cookie.lower()
    assert "secure" in raw_cookie.lower()
    assert "samesite=strict" in raw_cookie.lower()

    assert session_mod.swg_admin_session_created_total._value.get() >= 1.0


def test_bff_session_auth_check_with_valid_cookie(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Valid Redis-backed session cookie hydrates /admin/auth-check without Bearer."""
    fake_redis = _setup_login_env(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        login = client.post("/api/auth/login", json={"username": "alice", "password": "pw123456"})
        assert login.status_code == 200
        cookie_header = login.headers.get("set-cookie") or ""
        client.cookies.clear()
        jar = _parse_set_cookie(cookie_header)
        client.cookies.set(
            config_mod.ADMIN_SESSION_COOKIE_NAME,
            jar[config_mod.ADMIN_SESSION_COOKIE_NAME].value,
            path="/",
        )
        check = client.get("/admin/auth-check")
    assert check.status_code == 200
    data = check.json()
    assert data["authenticated"] is True
    assert "auditor" in data["roles"]
    assert data["username"] == "alice"
    assert any(k.startswith(session_mod.SESSION_KEY_PREFIX) for k in fake_redis.kv)


def test_bff_session_rejects_missing_cookie(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Protected admin route returns 401 when session cookie is absent."""
    _setup_login_env(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        r = client.get("/admin/auth-check")
    assert r.status_code == 401


def test_bff_session_rejects_expired_cookie(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Missing Redis lease yields 401 and auth-failure metric."""
    fake_redis = _setup_login_env(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        login = client.post("/api/auth/login", json={"username": "alice", "password": "pw123456"})
        cookie_header = login.headers.get("set-cookie") or ""
        jar = _parse_set_cookie(cookie_header)
        session_id = jar[config_mod.ADMIN_SESSION_COOKIE_NAME].value
        fake_redis.kv.pop(f"{session_mod.SESSION_KEY_PREFIX}{session_id}", None)
        client.cookies.set(config_mod.ADMIN_SESSION_COOKIE_NAME, session_id, path="/")
        r = client.get("/admin/auth-check")
    assert r.status_code == 401
    failures = session_mod.swg_admin_session_auth_failures_total.labels(reason="expired_or_missing")._value.get()
    assert failures >= 1.0


def test_bff_session_rejects_session_written_before_w2e(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A lease without user, sign-in time and method (pre-W2-E) is refused: sign in again once."""
    fake_redis = _setup_login_env(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        login = client.post("/api/auth/login", json={"username": "alice", "password": "pw123456"})
        jar = _parse_set_cookie(login.headers.get("set-cookie") or "")
        session_id = jar[config_mod.ADMIN_SESSION_COOKIE_NAME].value
        key = f"{session_mod.SESSION_KEY_PREFIX}{session_id}"
        legacy = json.loads(fake_redis.kv[key])
        for field in ("user_id", "created_at", "method", "auth_epoch"):
            legacy.pop(field)
        fake_redis.kv[key] = json.dumps(legacy)
        client.cookies.set(config_mod.ADMIN_SESSION_COOKIE_NAME, session_id, path="/")
        r = client.get("/admin/auth-check")
    assert r.status_code == 401
    assert key not in fake_redis.kv


def test_bff_session_rejects_tampered_cookie(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Altered Redis payload is rejected and counted as malformed."""
    fake_redis = _setup_login_env(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        login = client.post("/api/auth/login", json={"username": "alice", "password": "pw123456"})
        cookie_header = login.headers.get("set-cookie") or ""
        jar = _parse_set_cookie(cookie_header)
        session_id = jar[config_mod.ADMIN_SESSION_COOKIE_NAME].value
        redis_key = f"{session_mod.SESSION_KEY_PREFIX}{session_id}"
        fake_redis.kv[redis_key] = json.dumps({"jwt_token": "", "username": "alice"})
        client.cookies.set(config_mod.ADMIN_SESSION_COOKIE_NAME, session_id, path="/")
        r = client.get("/admin/auth-check")
    assert r.status_code == 401
    failures = session_mod.swg_admin_session_auth_failures_total.labels(reason="malformed")._value.get()
    assert failures >= 1.0


def test_bff_session_rejects_invalid_jwt_in_store(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Tampered JWT inside a valid Redis lease is rejected."""
    fake_redis = _setup_login_env(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        login = client.post("/api/auth/login", json={"username": "alice", "password": "pw123456"})
        cookie_header = login.headers.get("set-cookie") or ""
        jar = _parse_set_cookie(cookie_header)
        session_id = jar[config_mod.ADMIN_SESSION_COOKIE_NAME].value
        redis_key = f"{session_mod.SESSION_KEY_PREFIX}{session_id}"
        fake_redis.kv[redis_key] = json.dumps(
            {
                "jwt_token": "not-a-valid-jwt",
                "user_id": "alice",
                "username": "alice",
                "tenant_id": "global",
                "roles": ["auditor"],
                "created_at": time.time(),
                "auth_epoch": 0,
                "method": "local",
            }
        )
        client.cookies.set(config_mod.ADMIN_SESSION_COOKIE_NAME, session_id, path="/")
        r = client.get("/admin/auth-check")
    assert r.status_code == 401
    failures = session_mod.swg_admin_session_auth_failures_total.labels(reason="invalid_jwt")._value.get()
    assert failures >= 1.0
