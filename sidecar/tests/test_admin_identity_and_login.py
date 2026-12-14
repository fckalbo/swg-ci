"""admin_identity resolution and /api/auth/login flows (mocked Mongo / JWT)."""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import bcrypt
import jwt
import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import admin_identity as aid
from sidecar.tests.test_logs_api import _FakeRedis, _patch_lifespan_deps
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH


def _scope(*, auth: bytes | None = None, path: str = "/api/x") -> dict:
    headers: list[tuple[bytes, bytes]] = []
    if auth is not None:
        headers.append((b"authorization", auth))
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "method": "GET",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "scheme": "http",
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 1),
        "server": ("test", 80),
    }


@pytest.mark.asyncio
async def test_log_admin_auth_attempt_swallows(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify log admin auth attempt swallows."""
    bad = MagicMock()
    bad.insert_one = AsyncMock(side_effect=RuntimeError("db"))
    monkeypatch.setattr(
        database_mod,
        "mongo_collection",
        MagicMock(database={"admin_auth_log": bad}),
    )
    await aid.log_admin_auth_attempt("u", True, "src")


def test_parse_basic_invalid() -> None:
    """Verify parse basic invalid."""
    assert aid._parse_basic_credentials(Request(_scope(auth=None))) is None
    assert aid._parse_basic_credentials(Request(_scope(auth=b"Bearer x"))) is None
    raw = base64.b64encode(b"nocolon").decode()
    assert aid._parse_basic_credentials(Request(_scope(auth=f"Basic {raw}".encode()))) is None


@pytest.mark.asyncio
async def test_get_admin_identity_bearer_ok(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify get admin identity bearer ok."""
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "pub.pem"))
    (tmp_path / "pub.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    now = datetime.now(UTC)
    tok = jwt.encode(
        {
            "sub": "bob",
            "tenant_id": "t1",
            "roles": ["auditor"],
            "iat": int(now.timestamp()),
            "exp": int(now.timestamp()) + 3600,
            "aud": config_mod.JWT_AUDIENCE_ADMIN,
            "iss": config_mod.JWT_ISSUER,
        },
        RSA_PRIVATE_KEY_PATH.read_text(),
        algorithm="RS256",
    )
    if isinstance(tok, bytes):
        tok = tok.decode()
    req = Request(_scope(auth=f"Bearer {tok}".encode()))
    ident = await aid.get_admin_identity(req)
    assert ident.user_id == "bob" and "auditor" in ident.roles


@pytest.mark.asyncio
async def test_get_admin_identity_bearer_invalid(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify get admin identity bearer invalid."""
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "pub.pem"))
    (tmp_path / "pub.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    monkeypatch.setattr(config_mod, "ADMIN_ALLOW_BASIC_AUTH", False)
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as ei:
        await aid.get_admin_identity(Request(_scope(auth=b"Bearer not-a-jwt")))
    assert ei.value.status_code == 401


@pytest.mark.asyncio
async def test_get_admin_identity_basic_ok_and_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify get admin identity basic ok and fail."""
    pw = b"secretpw"
    h = bcrypt.hashpw(pw, bcrypt.gensalt()).decode()
    monkeypatch.setattr(config_mod, "ADMIN_ALLOW_BASIC_AUTH", True)
    monkeypatch.setattr(config_mod, "ADMIN_USERNAME", "root")
    monkeypatch.setattr(config_mod, "ADMIN_PASSWORD_HASH", h)
    good = base64.b64encode(b"root:secretpw").decode()
    ident = await aid.get_admin_identity(Request(_scope(auth=f"Basic {good}".encode())))
    assert ident.roles == ["admin"]

    from fastapi import HTTPException

    bad = base64.b64encode(b"root:wrong").decode()
    with pytest.raises(HTTPException):
        await aid.get_admin_identity(Request(_scope(auth=f"Basic {bad}".encode())))


@pytest.mark.asyncio
async def test_get_admin_identity_requires_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify get admin identity requires auth."""
    monkeypatch.setattr(config_mod, "ADMIN_ALLOW_BASIC_AUTH", False)
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as ei:
        await aid.get_admin_identity(Request(_scope()))
    assert ei.value.status_code == 401


def test_auth_login_password_and_jwt_refresh(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify auth login password and jwt refresh."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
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
        return_value={"username": "alice", "password_hash": ph, "roles": ["superadmin"]}
    )
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    log = MagicMock()
    log.insert_one = AsyncMock()
    monkeypatch.setattr(
        database_mod,
        "mongo_collection",
        MagicMock(database={"admin_auth_log": log}),
    )

    # Token-refresh flow is the legacy JSON mode (R12 default is an HttpOnly session cookie).
    monkeypatch.setattr(config_mod, "ADMIN_SESSION_COOKIE", False)
    with TestClient(app_main.app) as client:
        r = client.post("/api/auth/login", json={"username": "alice", "password": "pw123456"})
    assert r.status_code == 200
    body = r.json()
    assert body.get("access_token")

    old = body["access_token"]
    users.find_one = AsyncMock(return_value={"username": "alice", "roles": ["superadmin"]})
    with TestClient(app_main.app) as client:
        r2 = client.post("/api/auth/login", json={"existing_jwt": old})
    assert r2.status_code == 200


def test_auth_login_unknown_user_and_bad_jwt(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify auth login unknown user and bad jwt."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "pub.pem"))
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(tmp_path / "priv.pem"))
    (tmp_path / "pub.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    (tmp_path / "priv.pem").write_text(RSA_PRIVATE_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    from sidecar.app import jwt_tokens as jt

    jt._load_jwt_private_key.cache_clear()

    users = MagicMock()
    users.find_one = AsyncMock(return_value=None)
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    monkeypatch.setattr(
        database_mod,
        "mongo_collection",
        MagicMock(database={"admin_auth_log": MagicMock(insert_one=AsyncMock())}),
    )

    with TestClient(app_main.app) as client:
        r = client.post("/api/auth/login", json={"username": "nope", "password": "pw123456"})
    assert r.status_code == 401

    with TestClient(app_main.app) as client:
        r2 = client.post("/api/auth/login", json={"existing_jwt": "not-a-jwt"})
    assert r2.status_code == 401


def test_auth_login_validation_422(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify auth login validation 422."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.post("/api/auth/login", json={})
    assert r.status_code == 422


def test_auth_login_rate_limit(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Failed password logins are limited per client address: 30 failures, then 429 (W2-E F-035)."""
    from sidecar.app import login_throttle
    from sidecar.tests.conftest import FakeRedis

    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    users = MagicMock()
    users.find_one = AsyncMock(return_value=None)
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    monkeypatch.setattr(
        database_mod,
        "mongo_collection",
        MagicMock(database={"admin_auth_log": MagicMock(insert_one=AsyncMock())}),
    )
    waits: list[float] = []

    async def _no_sleep(seconds: float) -> None:
        waits.append(seconds)

    monkeypatch.setattr(login_throttle, "_sleep", _no_sleep)
    # Unknown users are checked against a dummy hash (timing, review P4-5): a cheap one here.
    from sidecar.app.routers import auth as auth_router

    monkeypatch.setattr(auth_router, "_dummy_password_hash", bcrypt.hashpw(b"dummy", bcrypt.gensalt(rounds=4)).decode())

    with TestClient(app_main.app) as client:
        for _ in range(30):
            r = client.post("/api/auth/login", json={"username": "alice", "password": "wrong"})
            assert r.status_code == 401
        blocked = client.post("/api/auth/login", json={"username": "alice", "password": "wrong"})
    assert blocked.status_code == 429
    assert "Too many failed sign-ins" in blocked.json()["detail"]
    # The account itself is slowed down (from the 11th attempt), never locked.
    assert waits[:3] == [1, 2, 4]
