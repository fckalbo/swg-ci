"""RS256 + expiry verification and DEV_MODE vs production identity behavior."""

from __future__ import annotations

import time

import jwt
import pytest
from fastapi import HTTPException

from sidecar.app import auth, config
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH
from sidecar.tests.test_identity_tenant import _MockRequest


def _mint_rs256(*, sub: str = "u1", tenant: str = "acme", exp_offset: int = 3600) -> str:
    now = int(time.time())
    payload = {
        "sub": sub,
        "tenant_id": tenant,
        "iat": now,
        "exp": now + exp_offset,
        "aud": config.JWT_AUDIENCE_CLASSIFY,
        "iss": config.JWT_ISSUER,
    }
    tok = jwt.encode(payload, RSA_PRIVATE_KEY_PATH.read_text(), algorithm="RS256")
    return tok.decode() if isinstance(tok, bytes) else tok


@pytest.fixture(autouse=True)
def _clear_pem_cache() -> None:
    auth._read_jwt_public_pem.cache_clear()
    yield
    auth._read_jwt_public_pem.cache_clear()


@pytest.mark.asyncio
async def test_production_accepts_valid_rs256(monkeypatch, tmp_path) -> None:
    """Verify production accepts valid rs256."""
    monkeypatch.setattr(config, "DEV_MODE", False)
    monkeypatch.setattr(config, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(config, "OIDC_JWKS_URL", "")
    pub = tmp_path / "pub.pem"
    pub.write_text(RSA_PUBLIC_KEY_PATH.read_text())
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", str(pub))

    token = _mint_rs256()
    identity = await auth.get_current_identity(_MockRequest({"jwt_token": token}))
    assert identity.tenant_id == "acme"
    assert identity.user_id == "u1"


@pytest.mark.asyncio
async def test_production_rejects_expired_rs256(monkeypatch, tmp_path) -> None:
    """Verify production rejects expired rs256."""
    monkeypatch.setattr(config, "DEV_MODE", False)
    monkeypatch.setattr(config, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(config, "OIDC_JWKS_URL", "")
    pub = tmp_path / "pub.pem"
    pub.write_text(RSA_PUBLIC_KEY_PATH.read_text())
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", str(pub))

    token = _mint_rs256(exp_offset=-60)
    with pytest.raises(HTTPException) as exc:
        await auth.get_current_identity(_MockRequest({"jwt_token": token}))
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_dev_mode_expired_token_falls_back(monkeypatch, tmp_path) -> None:
    """Verify dev mode expired token falls back."""
    monkeypatch.setattr(config, "DEV_MODE", True)
    monkeypatch.setattr(config, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(config, "OIDC_JWKS_URL", "")
    pub = tmp_path / "pub.pem"
    pub.write_text(RSA_PUBLIC_KEY_PATH.read_text())
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", str(pub))

    token = _mint_rs256(exp_offset=-60)
    identity = await auth.get_current_identity(_MockRequest({"jwt_token": token}))
    assert identity.tenant_id == "dev"
    assert identity.user_id == "anonymous"


@pytest.mark.asyncio
async def test_verify_token_local_rejects_wrong_algorithm(monkeypatch, tmp_path) -> None:
    """Verify verify token local rejects wrong algorithm."""
    monkeypatch.setattr(config, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(config, "OIDC_JWKS_URL", "")
    pub = tmp_path / "pub.pem"
    pub.write_text(RSA_PUBLIC_KEY_PATH.read_text())
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", str(pub))

    tok = jwt.encode({"sub": "x", "tenant_id": "t"}, "not-used-for-hs", algorithm="HS256")
    token = tok.decode() if isinstance(tok, bytes) else tok
    with pytest.raises(Exception):
        auth.verify_token_with_fallback(token)
