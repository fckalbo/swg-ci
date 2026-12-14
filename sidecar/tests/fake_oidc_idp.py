"""Fake OIDC issuer (Keycloak-shaped) for the W2-E SSO tests: JWKS and token endpoint, no network.

It signs with its own RSA key, never the sidecar's local service key, so a mix-up between the two
verifiers would show (review P4-6). ``mode`` drives the token endpoint: ``ok`` refreshes,
``refuse`` answers 400 ``invalid_grant`` (user disabled, session ended), ``down`` is unreachable.
"""

from __future__ import annotations

import io
import json
import time
import uuid
from types import SimpleNamespace
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod

ISSUER = "https://idp.test/realms/ai-swg"
JWKS_URL = "http://keycloak.test:8080/realms/ai-swg/protocol/openid-connect/certs"
TOKEN_URL = "http://keycloak.test:8080/realms/ai-swg/protocol/openid-connect/token"
CLIENT_ID = "admin-ui"
KID = "kc-test-1"
SUB = "5d1c2f6e-0000-4000-8000-00000000c0de"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
IDP_KEY_PEM = _KEY.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
).decode()


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False


def access_token(
    *,
    roles: list[str] | None = None,
    aud: Any = (CLIENT_ID, "account"),
    iss: str = ISSUER,
    exp_in: int = 300,
    kid: str = KID,
    typ: str | None = "Bearer",
    azp: str | None = CLIENT_ID,
    key_pem: str | None = None,
    sub: str | None = SUB,
    jti: str | None = "",
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": iss,
        "aud": list(aud) if isinstance(aud, tuple) else aud,
        "iat": now - 5,
        "exp": now + exp_in,
        "preferred_username": "kc-super",
        "realm_access": {"roles": list(roles if roles is not None else ["superadmin", "offline_access"])},
    }
    if sub is not None:
        claims["sub"] = sub
    if azp is not None:
        claims["azp"] = azp
    if typ is not None:
        claims["typ"] = typ
    if jti is not None:
        claims["jti"] = jti or uuid.uuid4().hex
    tok = jwt.encode(claims, key_pem or IDP_KEY_PEM, algorithm="RS256", headers={"kid": kid})
    return tok.decode() if isinstance(tok, bytes) else tok


class FakeIdP:
    def __init__(self) -> None:
        pub = _KEY.public_key()
        jwk = json.loads(RSAAlgorithm.to_jwk(pub))
        jwk.update(kid=KID, use="sig", alg="RS256")
        self.jwks = {"keys": [jwk]}
        self.mode = "ok"
        self.roles = ["superadmin", "offline_access"]
        self.sub = SUB
        self.refresh_calls: list[str] = []  # refresh tokens received, in order
        self.jwks_calls = 0
        self._n = 0

    def urlopen(self, req, timeout=None):
        url = req.full_url
        if url == JWKS_URL:
            self.jwks_calls += 1
            return _Resp(json.dumps(self.jwks).encode())
        if url == TOKEN_URL:
            form = parse_qs((req.data or b"").decode())
            assert form.get("grant_type") == ["refresh_token"]
            assert form.get("client_id") == [CLIENT_ID]
            self.refresh_calls.append(form["refresh_token"][0])
            if self.mode == "down":
                raise URLError("idp unreachable (stub)")
            if self.mode == "refuse":
                body = json.dumps({"error": "invalid_grant", "error_description": "Token is not active"}).encode()
                raise HTTPError(url, 400, "Bad Request", {}, io.BytesIO(body))
            self._n += 1
            out = {
                "access_token": access_token(roles=self.roles, sub=self.sub),
                "refresh_token": f"rt-rotated-{self._n}",
                "expires_in": 300,
                "token_type": "Bearer",
            }
            return _Resp(json.dumps(out).encode())
        raise URLError(f"unexpected URL in test: {url}")


@pytest.fixture
def fake_idp(monkeypatch: pytest.MonkeyPatch) -> FakeIdP:
    idp = FakeIdP()
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", ISSUER)
    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", JWKS_URL)
    monkeypatch.setattr(config_mod, "OIDC_TOKEN_URL", TOKEN_URL, raising=False)
    monkeypatch.setattr(config_mod, "OIDC_CLIENT_ID", CLIENT_ID)
    monkeypatch.setattr(
        auth_mod,
        "urlrequest",
        SimpleNamespace(Request=auth_mod.urlrequest.Request, urlopen=idp.urlopen),
    )
    return idp
