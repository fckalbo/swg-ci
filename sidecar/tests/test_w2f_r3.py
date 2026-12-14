"""W2-F fix round 3 — console JWT binding must fail closed when the account store is unavailable."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import jwt
import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import admin_identity as aid
from sidecar.app import main as app_main
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH
from sidecar.tests.fake_admin_users import FakeUsers, account


def _scope(*, auth: bytes | None = None, path: str = "/admin/auth-check") -> dict:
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


def _mint(sub: str, roles: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "pub.pem"))
    (tmp_path / "pub.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    now = datetime.now(UTC)
    payload = {
        "sub": sub,
        "tenant_id": "global",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=1)).timestamp()),
        "roles": roles,
        "aud": config_mod.JWT_AUDIENCE_ADMIN,
        "iss": config_mod.JWT_ISSUER,
    }
    tok = jwt.encode(payload, RSA_PRIVATE_KEY_PATH.read_text(), algorithm="RS256")
    return tok.decode() if isinstance(tok, bytes) else tok


@pytest.mark.asyncio
async def test_r3_store_none_is_503(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(database_mod, "admin_users_collection", None)
    tok = _mint("alice", ["auditor"], tmp_path, monkeypatch)
    req = Request(_scope(auth=f"Bearer {tok}".encode()))
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as ei:
        await aid.get_admin_identity(req)
    assert ei.value.status_code == 503
    assert "account store" in str(ei.value.detail).lower()


@pytest.mark.asyncio
async def test_r3_find_one_raises_is_503(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    coll = MagicMock()
    coll.find_one = AsyncMock(side_effect=RuntimeError("mongo down"))
    monkeypatch.setattr(database_mod, "admin_users_collection", coll)
    tok = _mint("alice", ["auditor"], tmp_path, monkeypatch)
    req = Request(_scope(auth=f"Bearer {tok}".encode()))
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as ei:
        await aid.get_admin_identity(req)
    assert ei.value.status_code == 503
    assert "account store" in str(ei.value.detail).lower()


@pytest.mark.asyncio
async def test_r3_sync_magicmock_stub_is_503(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A sync MagicMock find_one is not an account store — must not skip the check."""
    coll = MagicMock()  # find_one() returns a non-awaitable MagicMock
    monkeypatch.setattr(database_mod, "admin_users_collection", coll)
    tok = _mint("alice", ["auditor"], tmp_path, monkeypatch)
    req = Request(_scope(auth=f"Bearer {tok}".encode()))
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as ei:
        await aid.get_admin_identity(req)
    assert ei.value.status_code == 503


def test_r3_health_and_ready_do_not_need_console_jwt(monkeypatch: pytest.MonkeyPatch) -> None:
    """Start-up probes must not depend on a console bearer JWT (store may be absent)."""
    from sidecar.tests.test_logs_api import _FakeRedis, _patch_lifespan_deps

    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(database_mod, "admin_users_collection", None)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(config_mod, "DEV_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", True)
    with TestClient(app_main.app) as client:
        # No Authorization header — health/ready are process probes, not console auth.
        assert client.get("/health").status_code == 200
        assert client.get("/ready").status_code in (200, 503)


@pytest.mark.asyncio
async def test_r3_seeded_store_accepts_valid_console_jwt(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    users = FakeUsers([account("alice", ["auditor"], auth_changed_at=0)])
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    tok = _mint("alice", ["auditor"], tmp_path, monkeypatch)
    req = Request(_scope(auth=f"Bearer {tok}".encode()))
    ident = await aid.get_admin_identity(req)
    assert ident.user_id == "alice"
