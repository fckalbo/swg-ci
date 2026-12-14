"""jwt_tokens.issue_access_token and key load errors."""

from __future__ import annotations

import jwt
import pytest

from sidecar.app import config as config_mod
from sidecar.app import jwt_tokens
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH


def test_issue_access_token_roundtrip(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify issue access token roundtrip."""
    pub = tmp_path / "pub.pem"
    priv = tmp_path / "priv.pem"
    pub.write_text(RSA_PUBLIC_KEY_PATH.read_text())
    priv.write_text(RSA_PRIVATE_KEY_PATH.read_text())
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(priv))
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(pub))
    monkeypatch.setattr(config_mod, "JWT_ALGORITHM", "RS256")
    monkeypatch.setattr(config_mod, "LOGIN_ACCESS_TOKEN_TTL_SECONDS", 120)
    jwt_tokens._load_jwt_private_key.cache_clear()
    tok = jwt_tokens.issue_access_token(sub="alice", tenant_id="t1", roles=["auditor"], expires_seconds=60)
    claims = jwt.decode(
        tok,
        pub.read_text(),
        algorithms=["RS256"],
        audience=config_mod.JWT_AUDIENCE_ADMIN,
        issuer=config_mod.JWT_ISSUER,
    )
    assert claims["sub"] == "alice"
    assert claims["tenant_id"] == "t1"
    assert claims["roles"] == ["auditor"]
    assert claims["aud"] == config_mod.JWT_AUDIENCE_ADMIN
    assert claims["iss"] == config_mod.JWT_ISSUER


def test_issue_access_token_default_ttl(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify issue access token default ttl."""
    priv = tmp_path / "priv.pem"
    priv.write_text(RSA_PRIVATE_KEY_PATH.read_text())
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(priv))
    monkeypatch.setattr(config_mod, "LOGIN_ACCESS_TOKEN_TTL_SECONDS", 3600)
    jwt_tokens._load_jwt_private_key.cache_clear()
    tok = jwt_tokens.issue_access_token(sub="b", tenant_id="t", roles=[])
    assert isinstance(tok, str) and tok.count(".") == 2


def test_load_jwt_private_key_missing(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify load jwt private key missing."""
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(tmp_path / "nope.pem"))
    jwt_tokens._load_jwt_private_key.cache_clear()
    with pytest.raises(RuntimeError, match="not found"):
        jwt_tokens._load_jwt_private_key()
    jwt_tokens._load_jwt_private_key.cache_clear()
