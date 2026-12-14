"""W2-E F-042: a bad token cannot make the sidecar hammer the identity provider.

The IdP keys are fetched again only for a token whose ``kid`` is not in the cached set (key
rotation), and at most once per 60 s. A failed signature with a known ``kid`` never refetches;
an unknown ``kid`` inside the 60 s window is refused without a fetch. The IdP is a counting stub.
"""

from __future__ import annotations

import io
import json
import time
from types import SimpleNamespace
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH

ISSUER = "https://idp.test/realms/ai-swg"
JWKS_URL = f"{ISSUER}/protocol/openid-connect/certs"


def _pem(key) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def _jwk(public_key, kid: str) -> dict[str, Any]:
    jwk = json.loads(RSAAlgorithm.to_jwk(public_key))
    jwk.update(kid=kid, use="sig", alg="RS256")
    return jwk


class _IdP:
    """Counting JWKS endpoint; ``keys`` can be swapped to simulate a rotation."""

    def __init__(self, keys: list[dict[str, Any]]) -> None:
        self.keys = keys
        self.fetches = 0
        self.down = False

    def urlopen(self, req, timeout=None):
        self.fetches += 1
        if self.down:
            from urllib.error import URLError

            raise URLError("idp down (stub)")
        body = json.dumps({"keys": self.keys}).encode()

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        return _Resp(body)


@pytest.fixture
def idp(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", ISSUER)
    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", JWKS_URL)
    monkeypatch.setattr(config_mod, "OIDC_CLIENT_ID", "admin-ui")
    pub = serialization.load_pem_public_key(RSA_PUBLIC_KEY_PATH.read_bytes())
    stub = _IdP([_jwk(pub, "k1")])
    monkeypatch.setattr(auth_mod, "urlrequest", SimpleNamespace(Request=auth_mod.urlrequest.Request, urlopen=stub.urlopen))
    monkeypatch.setattr(auth_mod, "_oidc_jwks_cache", {"keys": None, "fetched_at": 0.0})
    clock = [time.time()]
    monkeypatch.setattr(auth_mod, "time", SimpleNamespace(time=lambda: clock[0]))
    stub.clock = clock
    return stub


def _token(kid: str, key_pem: str | None = None) -> str:
    # Real time: PyJWT checks iat/exp with the real clock; only auth's JWKS cache sees the fake one.
    t = int(time.time())
    tok = jwt.encode(
        {"sub": "u1", "iss": ISSUER, "aud": "admin-ui", "iat": t, "exp": t + 3600},
        key_pem or RSA_PRIVATE_KEY_PATH.read_text(),
        algorithm="RS256",
        headers={"kid": kid},
    )
    return tok.decode() if isinstance(tok, bytes) else tok


def test_good_token_loads_keys_once(idp) -> None:
    for _ in range(5):
        assert auth_mod.verify_oidc_token(_token("k1"))["sub"] == "u1"
    assert idp.fetches == 1


def test_100_bad_tokens_with_known_kid_cause_zero_fetches(idp) -> None:
    auth_mod.verify_oidc_token(_token("k1"))  # warm the cache
    idp.fetches = 0
    forger = _pem(rsa.generate_private_key(public_exponent=65537, key_size=2048))
    for _ in range(100):
        with pytest.raises(Exception):
            auth_mod.verify_oidc_token(_token("k1", forger))
    assert idp.fetches == 0


def test_unknown_kid_causes_one_fetch_per_60_seconds(idp) -> None:
    auth_mod.verify_oidc_token(_token("k1"))  # warm the cache
    idp.fetches = 0
    for _ in range(50):
        with pytest.raises(Exception):
            auth_mod.verify_oidc_token(_token("kid-nobody-has"))
    assert idp.fetches == 1, "one refresh for the unknown kid, then refused without a fetch"
    idp.clock[0] += 30
    with pytest.raises(Exception):
        auth_mod.verify_oidc_token(_token("kid-nobody-has"))
    assert idp.fetches == 1
    idp.clock[0] += 31
    with pytest.raises(Exception):
        auth_mod.verify_oidc_token(_token("kid-nobody-has"))
    assert idp.fetches == 2


def test_garbage_tokens_cause_zero_fetches(idp) -> None:
    for bad in ("", "x", "not.a.jwt", "a.b.c.d"):
        with pytest.raises(Exception):
            auth_mod.verify_oidc_token(bad)
    assert idp.fetches == 0


def test_key_rotation_still_verifies_after_one_fetch(idp) -> None:
    auth_mod.verify_oidc_token(_token("k1"))
    idp.clock[0] += 61
    rotated = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    idp.keys = [_jwk(rotated.public_key(), "k2")]
    idp.fetches = 0
    claims = auth_mod.verify_oidc_token(_token("k2", _pem(rotated)))
    assert claims["sub"] == "u1"
    assert idp.fetches == 1


def test_idp_down_is_tried_at_most_once_per_60_seconds(idp) -> None:
    idp.down = True
    for _ in range(20):
        with pytest.raises(Exception):
            auth_mod.verify_oidc_token(_token("k1"))
    assert idp.fetches == 1
    idp.clock[0] += 61
    with pytest.raises(Exception):
        auth_mod.verify_oidc_token(_token("k1"))
    assert idp.fetches == 2


def test_bad_bearer_tokens_on_admin_api_cause_zero_fetches(idp) -> None:
    """Through the admin bearer path: local check fails, OIDC check refuses without a fetch."""
    import asyncio

    auth_mod.verify_oidc_token(_token("k1"))
    idp.fetches = 0
    forger = _pem(rsa.generate_private_key(public_exponent=65537, key_size=2048))

    async def _many() -> None:
        for _ in range(100):
            with pytest.raises(Exception):
                await auth_mod.verify_admin_token_async(_token("k1", forger))

    asyncio.run(_many())
    assert idp.fetches == 0
