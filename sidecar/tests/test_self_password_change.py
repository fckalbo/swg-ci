"""W2-E fix round 1, review P2-2: changing your own password ends your other sessions.

``PUT /api/user/change-password`` bumps ``auth_epoch`` and ``auth_changed_at``, ends every
session of the account, and keeps the caller signed in with a fresh session (new cookie, same
sign-in time). The current-password check is throttled like a sign-in.
"""

from __future__ import annotations

import time
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH
from sidecar.tests.fake_admin_users import PASSWORD, WRONG, account, cookie_header, login, session_env

CHECK = "/admin/auth-check"
CHANGE = "/api/user/change-password"
NEW = "brand-new-pass-4567"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    return session_env(monkeypatch, tmp_path, [account("nadia", ["policy_editor"])])


def _sid(client: TestClient) -> str:
    st, sid = login(client, "nadia")
    assert st == 200 and sid
    return sid


def test_own_password_change_ends_other_sessions_and_keeps_the_caller(env) -> None:
    users = env[1]
    with TestClient(app_main.app) as client:
        mine, thief = _sid(client), _sid(client)
        client.cookies.clear()
        r = client.put(CHANGE, json={"current_password": PASSWORD, "new_password": NEW}, headers=cookie_header(mine))
        assert r.status_code == 200
        fresh = r.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)
        client.cookies.clear()
        assert fresh and fresh != mine, "the caller gets a fresh session cookie"
        assert client.get(CHECK, headers=cookie_header(thief)).status_code == 401
        assert client.get(CHECK, headers=cookie_header(fresh)).status_code == 200
        assert client.get(CHECK, headers=cookie_header(mine)).status_code == 401
        assert login(client, "nadia", NEW)[0] == 200
    assert int(users.docs["nadia"]["auth_epoch"]) >= 1
    assert float(users.docs["nadia"]["auth_changed_at"]) > 0


def test_fresh_session_keeps_the_original_sign_in_time(env) -> None:
    import json

    from sidecar.app import admin_session as session_mod

    redis = env[0]
    with TestClient(app_main.app) as client:
        mine = _sid(client)
        before = json.loads(redis.kv[f"{session_mod.SESSION_KEY_PREFIX}{mine}"])
        r = client.put(CHANGE, json={"current_password": PASSWORD, "new_password": NEW}, headers=cookie_header(mine))
        fresh = r.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)
        client.cookies.clear()
    after = json.loads(redis.kv[f"{session_mod.SESSION_KEY_PREFIX}{fresh}"])
    assert after["created_at"] == before["created_at"], "a password change does not extend the 12 h lifetime"
    assert after["auth_epoch"] == before["auth_epoch"] + 1


def test_bearer_caller_ends_every_session(env) -> None:
    from sidecar.app.jwt_tokens import issue_access_token

    with TestClient(app_main.app) as client:
        browser = _sid(client)
        token = issue_access_token(sub="nadia", tenant_id="global", roles=["policy_editor"])
        r = client.put(
            CHANGE,
            json={"current_password": PASSWORD, "new_password": NEW},
            headers={"Authorization": f"Bearer {token}"},
        )
        client.cookies.clear()
        assert r.status_code == 200
        assert client.get(CHECK, headers=cookie_header(browser)).status_code == 401


def test_token_minted_before_the_change_cannot_be_refreshed(env) -> None:
    now = int(time.time())
    old = jwt.encode(
        {
            "sub": "nadia",
            "tenant_id": "global",
            "roles": ["policy_editor"],
            "iat": now - 60,
            "exp": now + 3600,
            "aud": config_mod.JWT_AUDIENCE_ADMIN,
            "iss": config_mod.JWT_ISSUER,
        },
        RSA_PRIVATE_KEY_PATH.read_text(),
        algorithm="RS256",
    )
    with TestClient(app_main.app) as client:
        mine = _sid(client)
        assert client.put(CHANGE, json={"current_password": PASSWORD, "new_password": NEW}, headers=cookie_header(mine)).status_code == 200
        client.cookies.clear()
        r = client.post("/api/auth/login", json={"existing_jwt": old})
        client.cookies.clear()
    assert r.status_code == 401


def test_wrong_current_password_is_throttled_like_a_sign_in(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """A stolen session is not an unthrottled oracle for the victim's password."""
    from sidecar.app import login_throttle

    waits: list[float] = []

    async def _no_sleep(seconds: float) -> None:
        waits.append(seconds)

    monkeypatch.setattr(login_throttle, "_sleep", _no_sleep)
    with TestClient(app_main.app) as client:
        mine = _sid(client)
        codes = [
            client.put(CHANGE, json={"current_password": WRONG, "new_password": NEW}, headers=cookie_header(mine)).status_code
            for _ in range(11)
        ]
        client.cookies.clear()
    assert codes == [401] * 11
    assert waits == [1], "the 11th wrong current password waits like an 11th failed sign-in"
