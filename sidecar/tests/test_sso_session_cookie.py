"""W2-E F-081: an SSO operator gets the same HttpOnly session cookie as a local one.

``POST /api/auth/sso-session`` takes the OIDC access token, verifies it with the IdP keys
(issuer, audience, expiry), maps the console roles and sets the session cookie with
``method=sso``. The W1-C Grafana gate (``/api/auth/session-check``) then works for SSO admins.
The IdP is ``fake_oidc_idp``: its own signing key (not the sidecar's local service key, review
P4-6), a stub JWKS; nothing leaves the process.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from sidecar.app import admin_session as session_mod
from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH
from sidecar.tests.fake_admin_users import as_user, session_env
from sidecar.tests.fake_oidc_idp import access_token as _token
from sidecar.tests.fake_oidc_idp import fake_idp  # noqa: F401  (fixture)


@pytest.fixture
def idp(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fake_idp):
    env = session_env(monkeypatch, tmp_path, [])
    return SimpleNamespace(env=env, idp=fake_idp)


def _exchange(client: TestClient, token: str):
    client.cookies.clear()
    r = client.post("/api/auth/sso-session", json={"access_token": token})
    sid = r.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)
    client.cookies.clear()
    return r, sid


def test_valid_oidc_token_gives_session_cookie(idp) -> None:
    redis = idp.env[0]
    with TestClient(app_main.app) as client:
        r, sid = _exchange(client, _token())
        assert r.status_code == 200
        raw = (r.headers.get("set-cookie") or "").lower()
        assert config_mod.ADMIN_SESSION_COOKIE_NAME in raw and "httponly" in raw and "samesite=strict" in raw
        body = r.json()
        assert body.get("session") is True
        assert "access_token" not in body
        assert body["user"]["roles"] == ["superadmin"]
        assert sid
        rec = json.loads(redis.kv[f"{session_mod.SESSION_KEY_PREFIX}{sid}"])
        assert rec["method"] == "sso"
        # The cookie works like a local one: console API and the Grafana gate (W1-C).
        check = as_user(client, sid, "GET", "/admin/auth-check")
        assert check.status_code == 200
        assert "superadmin" in check.json()["roles"]
        assert as_user(client, sid, "GET", "/api/auth/session-check").status_code == 204


def test_sso_admin_passes_grafana_gate_and_auditor_does_not(idp) -> None:
    with TestClient(app_main.app) as client:
        _r, admin_sid = _exchange(client, _token(roles=["admin"]))
        _r2, auditor_sid = _exchange(client, _token(roles=["auditor"], sub="aud-1"))
        assert as_user(client, admin_sid, "GET", "/api/auth/session-check").status_code == 204
        assert as_user(client, auditor_sid, "GET", "/api/auth/session-check").status_code == 403


@pytest.mark.parametrize(
    "kwargs",
    [
        pytest.param({"aud": "some-other-client"}, id="wrong_audience"),
        pytest.param({"exp_in": -120}, id="expired"),
        pytest.param({"kid": "kid-nobody-has"}, id="unknown_kid"),
        pytest.param({"iss": "https://evil.test/realms/ai-swg"}, id="wrong_issuer"),
        pytest.param({"typ": "ID"}, id="id_token_not_access_token"),
    ],
)
def test_bad_oidc_tokens_get_401(idp, kwargs) -> None:
    with TestClient(app_main.app) as client:
        r, sid = _exchange(client, _token(**kwargs))
    assert r.status_code == 401
    assert not sid


def test_wrong_signing_key_gets_401(idp) -> None:
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = other.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    with TestClient(app_main.app) as client:
        r, sid = _exchange(client, _token(key_pem=pem))
    assert r.status_code == 401
    assert not sid


def test_garbage_token_gets_401(idp) -> None:
    with TestClient(app_main.app) as client:
        r, sid = _exchange(client, "not.a.jwt")
    assert r.status_code == 401
    assert not sid


def test_sso_account_without_console_role_gets_403(idp) -> None:
    with TestClient(app_main.app) as client:
        r, sid = _exchange(client, _token(roles=["offline_access", "uma_authorization"]))
    assert r.status_code == 403
    assert not sid


def test_token_signed_with_the_local_service_key_gets_401(idp) -> None:
    """The sidecar's own JWT key is not an IdP key: the two verifiers must not mix (review P4-6)."""
    with TestClient(app_main.app) as client:
        r, sid = _exchange(client, _token(key_pem=RSA_PRIVATE_KEY_PATH.read_text()))
    assert r.status_code == 401
    assert not sid


def test_token_issued_to_another_client_gets_401(idp) -> None:
    with TestClient(app_main.app) as client:
        r, sid = _exchange(client, _token(azp="another-client"))
    assert r.status_code == 401
    assert not sid


def test_token_without_subject_gets_401(idp) -> None:
    """Review P3-4: no ``sub`` would map every such operator to one ``anonymous`` identity."""
    with TestClient(app_main.app) as client:
        r, sid = _exchange(client, _token(sub=None))
    assert r.status_code == 401
    assert not sid


def test_same_token_cannot_be_exchanged_twice(idp) -> None:
    """Review P3-4: one exchange per access token (``jti``)."""
    tok = _token()
    with TestClient(app_main.app) as client:
        first, sid1 = _exchange(client, tok)
        second, sid2 = _exchange(client, tok)
    assert first.status_code == 200 and sid1
    assert second.status_code == 401 and not sid2
