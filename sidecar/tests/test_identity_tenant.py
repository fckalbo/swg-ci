"""Tests for identity tenant."""

import time
from types import SimpleNamespace

import jwt
import pytest
from fastapi import HTTPException

from sidecar.app import auth, classifier, config
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH


class _MockRequest:
    def __init__(self, body: dict, headers: dict | None = None):
        self._body = body
        self.headers = headers or {}

    async def json(self):
        return self._body


@pytest.mark.asyncio
async def test_get_current_identity_from_jwt(monkeypatch, tmp_path):
    """Verify get current identity from jwt."""
    monkeypatch.setattr(config, "DEV_MODE", False)
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())

    now = int(time.time())
    token = jwt.encode(
        {
            "sub": "alice",
            "tenant_id": "tenant-a",
            "iat": now,
            "exp": now + 3600,
            "aud": config.JWT_AUDIENCE_CLASSIFY,
            "iss": config.JWT_ISSUER,
        },
        RSA_PRIVATE_KEY_PATH.read_text(),
        algorithm="RS256",
    )
    identity = await auth.get_current_identity(_MockRequest({"jwt_token": token}))

    assert identity.user_id == "alice"
    assert identity.tenant_id == "tenant-a"
    assert auth.get_tenant_id() == "tenant-a"


@pytest.mark.asyncio
async def test_get_current_identity_from_authorization_bearer_header(monkeypatch, tmp_path):
    """Verify get current identity from authorization bearer header."""
    monkeypatch.setattr(config, "DEV_MODE", False)
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())

    now = int(time.time())
    token = jwt.encode(
        {
            "sub": "bob",
            "tenant_id": "tenant-b",
            "iat": now,
            "exp": now + 3600,
            "aud": config.JWT_AUDIENCE_CLASSIFY,
            "iss": config.JWT_ISSUER,
        },
        RSA_PRIVATE_KEY_PATH.read_text(),
        algorithm="RS256",
    )
    identity = await auth.get_current_identity(
        _MockRequest({}, headers={"Authorization": f"Bearer {token}"})
    )

    assert identity.user_id == "bob"
    assert identity.tenant_id == "tenant-b"
    assert auth.get_tenant_id() == "tenant-b"


@pytest.mark.asyncio
async def test_get_current_identity_json_body_takes_precedence_over_header(monkeypatch, tmp_path):
    """Verify get current identity json body takes precedence over header."""
    monkeypatch.setattr(config, "DEV_MODE", False)
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())

    now = int(time.time())
    tok_a = jwt.encode(
        {
            "sub": "a",
            "tenant_id": "from-body",
            "iat": now,
            "exp": now + 3600,
            "aud": config.JWT_AUDIENCE_CLASSIFY,
            "iss": config.JWT_ISSUER,
        },
        RSA_PRIVATE_KEY_PATH.read_text(),
        algorithm="RS256",
    )
    tok_b = jwt.encode(
        {
            "sub": "b",
            "tenant_id": "from-header",
            "iat": now,
            "exp": now + 3600,
            "aud": config.JWT_AUDIENCE_CLASSIFY,
            "iss": config.JWT_ISSUER,
        },
        RSA_PRIVATE_KEY_PATH.read_text(),
        algorithm="RS256",
    )
    identity = await auth.get_current_identity(
        _MockRequest({"jwt_token": tok_a}, headers={"Authorization": f"Bearer {tok_b}"})
    )
    assert identity.tenant_id == "from-body"
    assert identity.user_id == "a"


@pytest.mark.asyncio
async def test_get_current_identity_dev_mode_fallback(monkeypatch):
    """Verify get current identity dev mode fallback."""
    monkeypatch.setattr(config, "DEV_MODE", True)
    identity = await auth.get_current_identity(_MockRequest({}))
    assert identity.user_id == "anonymous"
    assert identity.tenant_id == "dev"


@pytest.mark.asyncio
async def test_get_current_identity_missing_token_unauthorized(monkeypatch):
    """Verify get current identity missing token unauthorized."""
    monkeypatch.setattr(config, "DEV_MODE", False)
    with pytest.raises(HTTPException) as exc:
        await auth.get_current_identity(_MockRequest({}))
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_get_current_identity_invalid_token_dev_mode(monkeypatch, tmp_path):
    """Verify get current identity invalid token dev mode."""
    monkeypatch.setattr(config, "DEV_MODE", True)
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())

    now = int(time.time())
    token = jwt.encode(
        {
            "sub": "alice",
            "tenant_id": "tenant-a",
            "iat": now,
            "exp": now + 3600,
            "aud": config.JWT_AUDIENCE_CLASSIFY,
            "iss": config.JWT_ISSUER,
        },
        RSA_PRIVATE_KEY_PATH.read_text(),
        algorithm="RS256",
    )
    invalid_token = token[:-5] + "abcde"

    identity = await auth.get_current_identity(_MockRequest({"jwt_token": invalid_token}))
    assert identity.user_id == "anonymous"
    assert identity.tenant_id == "dev"


@pytest.mark.asyncio
async def test_get_current_identity_expired_token_unauthorized(monkeypatch, tmp_path):
    """Verify get current identity expired token unauthorized."""
    monkeypatch.setattr(config, "DEV_MODE", False)
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())

    token = jwt.encode(
        {
            "sub": "alice",
            "tenant_id": "tenant-a",
            "exp": 0,
            "aud": config.JWT_AUDIENCE_CLASSIFY,
            "iss": config.JWT_ISSUER,
        },
        RSA_PRIVATE_KEY_PATH.read_text(),
        algorithm="RS256",
    )

    with pytest.raises(HTTPException) as exc:
        await auth.get_current_identity(_MockRequest({"jwt_token": token}))
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_get_current_identity_corrupted_token_unauthorized(monkeypatch, tmp_path):
    """Verify get current identity corrupted token unauthorized."""
    monkeypatch.setattr(config, "DEV_MODE", False)
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    auth._read_jwt_public_pem.cache_clear()

    now = int(time.time())
    token = jwt.encode(
        {
            "sub": "alice",
            "tenant_id": "tenant-a",
            "iat": now,
            "exp": now + 3600,
            "aud": config.JWT_AUDIENCE_CLASSIFY,
            "iss": config.JWT_ISSUER,
        },
        RSA_PRIVATE_KEY_PATH.read_text(),
        algorithm="RS256",
    )
    corrupted = token[:-10] + "not-a-sig"

    with pytest.raises(HTTPException) as exc:
        await auth.get_current_identity(_MockRequest({"jwt_token": corrupted}))
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_whitelist_lookup_uses_tenant_prefix(monkeypatch):
    """Verify whitelist lookup uses tenant prefix."""
    auth.set_identity_context("tenant-z", "bob")
    captured = {}
    monkeypatch.setattr(classifier.config, "WHITELIST_LOCAL_ENABLED", False)

    async def fake_redis_call(redis_func, key, value):
        captured["key"] = key
        return False

    monkeypatch.setattr(classifier, "_redis_call", fake_redis_call)
    monkeypatch.setattr(classifier.database, "redis_client", SimpleNamespace(sismember=object()))

    result = await classifier.is_whitelisted("http://example.com")
    assert result is False
    assert captured["key"] == "tenant:tenant-z:swg:whitelist"
