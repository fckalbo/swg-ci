"""auth.py helpers: roles, tenant keys, JWT verification paths (no live OIDC)."""

from __future__ import annotations

import json
import time
from unittest.mock import patch

import jwt
import pytest
from jwt.algorithms import RSAAlgorithm

from sidecar.app import auth
from sidecar.app import config as config_mod
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH


@pytest.mark.parametrize(
    "raw,expected",
    [
        (None, []),
        ("", []),
        ("  admin  ", ["admin"]),
        (["a", "", " b "], ["a", "b"]),
        (123, []),
    ],
)
def test_normalize_roles_from_claims(raw, expected: list[str]) -> None:
    """Verify normalize roles from claims."""
    assert auth.normalize_roles_from_claims(raw) == expected


def test_set_identity_context_strips_and_defaults() -> None:
    """Verify set identity context strips and defaults."""
    auth.set_identity_context("  ", "  ")
    assert auth.get_tenant_id() == "global"
    assert auth.get_user_id() == "anonymous"
    auth.set_identity_context("t1", "u1")
    assert auth.get_tenant_id() == "t1"
    assert auth.get_user_id() == "u1"


@pytest.mark.parametrize(
    "parts,tenant_override,expected_sub",
    [
        (("swg", "whitelist"), None, "tenant:global:swg:whitelist"),
        (("swg:x",), "acme", "tenant:acme:swg:x"),
        ((), "t2", "tenant:t2"),
    ],
)
def test_get_tenant_key(parts: tuple[str, ...], tenant_override: str | None, expected_sub: str) -> None:
    """Verify get tenant key."""
    auth.set_identity_context("global", "anon")
    if tenant_override:
        key = auth.get_tenant_key(*parts, tenant_id=tenant_override)
    else:
        key = auth.get_tenant_key(*parts)
    assert key == expected_sub


def test_extract_identity_realm_roles(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify extract identity realm roles."""
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", "")
    claims = {
        "sub": "svc",
        "tenant_id": "corp",
        "realm_access": {"roles": ["policy_editor", "offline_access"]},
    }
    ident = auth._extract_identity_from_claims(claims)
    assert ident.user_id == "svc"
    assert ident.tenant_id == "corp"
    assert "policy_editor" in ident.roles


def test_verify_token_local_jwt_only(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify verify token local jwt only."""
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", "")
    pub = tmp_path / "pub.pem"
    pub.write_text(RSA_PUBLIC_KEY_PATH.read_text())
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(pub))
    auth._read_jwt_public_pem.cache_clear()
    now = time.time()
    tok = jwt.encode(
        {
            "sub": "u",
            "tenant_id": "t9",
            "roles": ["auditor"],
            "iat": int(now),
            "exp": int(now) + 3600,
            "aud": config_mod.JWT_AUDIENCE_ADMIN,
            "iss": config_mod.JWT_ISSUER,
        },
        RSA_PRIVATE_KEY_PATH.read_text(),
        algorithm="RS256",
    )
    token = tok.decode() if isinstance(tok, bytes) else tok
    ident = auth.verify_token_with_fallback(token, expected_audience=config_mod.JWT_AUDIENCE_ADMIN)
    assert ident.tenant_id == "t9"
    assert ident.roles == ["auditor"]


def test_decode_with_jwks_rs256(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify decode with jwks rs256."""
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import serialization

    monkeypatch.setattr(config_mod, "OIDC_CLIENT_ID", "test-client")
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "https://issuer.example")
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    priv = RSA_PRIVATE_KEY_PATH.read_text()
    pub_pem = RSA_PUBLIC_KEY_PATH.read_bytes()
    pub_key = serialization.load_pem_public_key(pub_pem, backend=default_backend())
    jwk_dict = json.loads(RSAAlgorithm.to_jwk(pub_key))
    jwk_dict["kid"] = "k1"
    jwk_dict["use"] = "sig"
    jwks = {"keys": [jwk_dict]}
    now = int(time.time())
    token = jwt.encode(
        {
            "sub": "jwks-user",
            "iss": "https://issuer.example",
            "aud": "test-client",
            "iat": now,
            "exp": now + 3600,
        },
        priv,
        algorithm="RS256",
        headers={"kid": "k1"},
    )
    t = token.decode() if isinstance(token, bytes) else token
    claims = auth._decode_with_jwks(t, jwks)
    assert claims["sub"] == "jwks-user"


def test_decode_with_jwks_unsupported_alg() -> None:
    """Verify decode with jwks unsupported alg."""
    tok = jwt.encode({"sub": "x"}, "secret", algorithm="HS256")
    t = tok.decode() if isinstance(tok, bytes) else tok
    jwks = {"keys": [{"kty": "RSA", "kid": "k1"}]}
    with pytest.raises(ValueError, match="Unsupported"):
        auth._decode_with_jwks(t, jwks)


def test_verify_token_oidc_rejects_wrong_classify_audience(monkeypatch: pytest.MonkeyPatch) -> None:
    """OIDC tokens must carry swg-classify aud when used on /classify."""
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "https://issuer.example")
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", "https://issuer.example/jwks")
    monkeypatch.setattr(
        auth,
        "verify_oidc_token",
        lambda _token: {"sub": "u1", "aud": "test-client", "tenant_id": "global"},
    )
    with pytest.raises(ValueError, match="Invalid token audience alignment"):
        auth.verify_token_with_fallback(
            "oidc-token",
            expected_audience=config_mod.JWT_AUDIENCE_CLASSIFY,
        )


def test_decode_local_rejects_admin_audience_on_classify_path(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Classify verification enforces swg-classify aud even when JWT_REQUIRE_AUDIENCE=false."""
    from sidecar.tests.conftest import RSA_PUBLIC_KEY_PATH, mint_rs256_token

    monkeypatch.setattr(config_mod, "JWT_REQUIRE_AUDIENCE", False)
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", "")
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    auth._read_jwt_public_pem.cache_clear()

    admin_tok = mint_rs256_token(roles=[], tenant_id="global", sub="u1")
    with pytest.raises(Exception, match="(?i)audience"):
        auth.verify_token_with_fallback(
            admin_tok,
            expected_audience=config_mod.JWT_AUDIENCE_CLASSIFY,
        )


def test_verify_token_oidc_accepts_classify_audience(monkeypatch: pytest.MonkeyPatch) -> None:
    """OIDC tokens with swg-classify aud authenticate classify requests."""
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "https://issuer.example")
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", "https://issuer.example/jwks")
    monkeypatch.setattr(
        auth,
        "verify_oidc_token",
        lambda _token: {
            "sub": "u1",
            "aud": config_mod.JWT_AUDIENCE_CLASSIFY,
            "tenant_id": "global",
        },
    )
    ident = auth.verify_token_with_fallback(
        "oidc-token",
        expected_audience=config_mod.JWT_AUDIENCE_CLASSIFY,
    )
    assert ident.user_id == "u1"


def test_verify_oidc_token_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify verify oidc token disabled."""
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", "")
    with pytest.raises(RuntimeError, match="OIDC not configured"):
        auth.verify_oidc_token("x")


def test_fetch_oidc_jwks_uses_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify fetch oidc jwks uses cache."""
    import time

    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", "https://example/jwks")
    try:
        auth._oidc_jwks_cache["keys"] = {"keys": []}
        auth._oidc_jwks_cache["fetched_at"] = time.time()
        with patch.object(auth.urlrequest, "urlopen") as p:
            out = auth._fetch_oidc_jwks()
        assert out == {"keys": []}
        p.assert_not_called()
    finally:
        auth._oidc_jwks_cache["keys"] = None
        auth._oidc_jwks_cache["fetched_at"] = 0.0
