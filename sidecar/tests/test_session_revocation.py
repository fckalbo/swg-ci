"""W2-E F-034 / F-086: a console session ends when its account changes, and after an absolute lifetime.

Delete, demote, lock and password reset each end a signed-in colleague's session on the very next
request (the write drops the 30 s user cache and the user's session index). A change made outside
the API (another sidecar whose Redis call failed, a Mongo edit) ends it once the 30 s cache expires.
No session outlives ``ADMIN_SESSION_MAX_AGE_SECONDS`` (12 h), and a token refresh cannot extend one.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_session as session_mod
from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH
from sidecar.tests.fake_admin_users import account, as_user, login, session_env

CHECK = "/admin/auth-check"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    return session_env(
        monkeypatch,
        tmp_path,
        [
            account("root", ["superadmin"]),
            account("karim", ["admin"]),
            account("nadia", ["policy_editor"]),
        ],
    )


def _signed_in(client: TestClient, username: str) -> str:
    st, sid = login(client, username)
    assert st == 200 and sid, f"login as {username} got {st}"
    assert as_user(client, sid, "GET", CHECK).status_code == 200
    return sid


def test_password_reset_ends_existing_session(env) -> None:
    """R10 / 9a: the cookie issued before a reset is refused right after it."""
    with TestClient(app_main.app) as client:
        root = _signed_in(client, "root")
        victim = _signed_in(client, "nadia")
        r = as_user(client, root, "PUT", "/admin/users/nadia/password", json={"new_password": "brand-new-pass-77"})
        assert r.status_code == 200
        assert as_user(client, victim, "GET", CHECK).status_code == 401


def test_delete_ends_existing_session(env) -> None:
    """Persona Karim (F-086): a deleted colleague's next page load goes to sign-in."""
    with TestClient(app_main.app) as client:
        root = _signed_in(client, "root")
        victim = _signed_in(client, "karim")
        assert as_user(client, root, "DELETE", "/admin/users/karim").status_code == 200
        assert as_user(client, victim, "GET", CHECK).status_code == 401
        assert as_user(client, victim, "GET", "/admin/users").status_code == 401


def test_demote_ends_existing_session(env) -> None:
    with TestClient(app_main.app) as client:
        root = _signed_in(client, "root")
        victim = _signed_in(client, "karim")
        r = as_user(client, root, "PUT", "/admin/users/karim/roles", json={"roles": ["auditor"]})
        assert r.status_code == 200
        assert as_user(client, victim, "GET", CHECK).status_code == 401
        users = env[1]
        assert users.docs["karim"]["roles"] == ["auditor"]


def test_lock_ends_existing_session_and_refuses_sign_in(env) -> None:
    with TestClient(app_main.app) as client:
        root = _signed_in(client, "root")
        victim = _signed_in(client, "nadia")
        r = as_user(client, root, "PUT", "/admin/users/nadia/disabled", json={"disabled": True})
        assert r.status_code == 200
        assert as_user(client, victim, "GET", CHECK).status_code == 401
        st, sid = login(client, "nadia")
        assert st in (401, 403) and not sid
        # Unlock: the right password signs in again.
        r = as_user(client, root, "PUT", "/admin/users/nadia/disabled", json={"disabled": False})
        assert r.status_code == 200
        assert login(client, "nadia")[0] == 200


def test_reset_ends_every_session_of_the_user(env) -> None:
    """The per-user index ends all of a user's sessions at once, not only the newest."""
    with TestClient(app_main.app) as client:
        root = _signed_in(client, "root")
        first = _signed_in(client, "nadia")
        second = _signed_in(client, "nadia")
        assert as_user(client, root, "PUT", "/admin/users/nadia/password", json={"new_password": "brand-new-pass-77"}).status_code == 200
        assert as_user(client, first, "GET", CHECK).status_code == 401
        assert as_user(client, second, "GET", CHECK).status_code == 401
        assert as_user(client, root, "GET", CHECK).status_code == 200


def test_session_records_user_epoch_and_method(env) -> None:
    redis = env[0]
    with TestClient(app_main.app) as client:
        sid = _signed_in(client, "nadia")
    rec = json.loads(redis.kv[f"{session_mod.SESSION_KEY_PREFIX}{sid}"])
    assert rec["user_id"] == "nadia"
    assert rec["method"] == "local"
    assert rec["auth_epoch"] == 0
    assert abs(rec["created_at"] - time.time()) < 60
    assert sid in redis.sets.get("swg:admin_sessions_by_user:nadia", set())


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(lambda d: d.update(auth_epoch=int(d.get("auth_epoch") or 0) + 1), id="epoch"),
        pytest.param(lambda d: d.update(roles=["auditor"]), id="role_reduced"),
        pytest.param(lambda d: d.update(disabled=True), id="disabled"),
    ],
)
def test_change_outside_the_api_ends_session_after_cache(env, monkeypatch: pytest.MonkeyPatch, change) -> None:
    """Re-check of the account on each request; the in-process user cache holds 30 s at most."""
    users = env[1]
    clock = [1000.0]
    monkeypatch.setattr(session_mod, "_monotonic", lambda: clock[0], raising=False)
    with TestClient(app_main.app) as client:
        sid = _signed_in(client, "nadia")
        change(users.docs["nadia"])
        clock[0] += 31
        assert as_user(client, sid, "GET", CHECK).status_code == 401


def test_user_removed_outside_the_api_ends_session_after_cache(env, monkeypatch: pytest.MonkeyPatch) -> None:
    users = env[1]
    clock = [1000.0]
    monkeypatch.setattr(session_mod, "_monotonic", lambda: clock[0], raising=False)
    with TestClient(app_main.app) as client:
        sid = _signed_in(client, "nadia")
        users.docs.pop("nadia")
        clock[0] += 31
        assert as_user(client, sid, "GET", CHECK).status_code == 401


def test_user_reads_are_cached_30_seconds(env, monkeypatch: pytest.MonkeyPatch) -> None:
    users = env[1]
    clock = [1000.0]
    monkeypatch.setattr(session_mod, "_monotonic", lambda: clock[0], raising=False)
    with TestClient(app_main.app) as client:
        sid = _signed_in(client, "nadia")
        before = users.reads
        for _ in range(5):
            assert as_user(client, sid, "GET", CHECK).status_code == 200
        assert users.reads == before
        clock[0] += 31
        assert as_user(client, sid, "GET", CHECK).status_code == 200
        assert users.reads == before + 1


def test_max_age_default_is_12_hours() -> None:
    assert getattr(config_mod, "ADMIN_SESSION_MAX_AGE_SECONDS", None) == 12 * 3600


def test_absolute_lifetime_with_fake_clock(env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "ADMIN_SESSION_MAX_AGE_SECONDS", 12 * 3600, raising=False)
    wall = [time.time()]
    monkeypatch.setattr(session_mod, "_now", lambda: wall[0], raising=False)
    with TestClient(app_main.app) as client:
        sid = _signed_in(client, "nadia")
        wall[0] += 12 * 3600 - 60
        assert as_user(client, sid, "GET", CHECK).status_code == 200
        wall[0] += 61
        assert as_user(client, sid, "GET", CHECK).status_code == 401


def _admin_jwt(sub: str, *, iat: int, exp: int, roles: list[str]) -> str:
    tok = jwt.encode(
        {
            "sub": sub,
            "tenant_id": "global",
            "roles": roles,
            "iat": iat,
            "exp": exp,
            "aud": config_mod.JWT_AUDIENCE_ADMIN,
            "iss": config_mod.JWT_ISSUER,
        },
        RSA_PRIVATE_KEY_PATH.read_text(),
        algorithm="RS256",
    )
    return tok.decode() if isinstance(tok, bytes) else tok


def test_refresh_fails_beyond_absolute_lifetime(env) -> None:
    """A still-valid token whose sign-in is older than 12 h cannot be refreshed into a session."""
    now = int(time.time())
    old = _admin_jwt("nadia", iat=now - 13 * 3600, exp=now + 3600, roles=["policy_editor"])
    with TestClient(app_main.app) as client:
        client.cookies.clear()
        r = client.post("/api/auth/login", json={"existing_jwt": old})
        client.cookies.clear()
    assert r.status_code == 401


def test_refreshed_session_keeps_the_original_sign_in_time(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Refresh does not restart the clock: the session dies 12 h after the token's sign-in."""
    wall = [time.time()]
    monkeypatch.setattr(session_mod, "_now", lambda: wall[0], raising=False)
    now = int(wall[0])
    tok = _admin_jwt("nadia", iat=now - 11 * 3600, exp=now + 3600, roles=["policy_editor"])
    with TestClient(app_main.app) as client:
        client.cookies.clear()
        r = client.post("/api/auth/login", json={"existing_jwt": tok})
        sid = r.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)
        client.cookies.clear()
        assert r.status_code == 200 and sid
        assert as_user(client, sid, "GET", CHECK).status_code == 200
        wall[0] += 3600 + 1
        assert as_user(client, sid, "GET", CHECK).status_code == 401


def test_refresh_refused_after_password_reset(env) -> None:
    """A token minted before a reset cannot be turned into a new session after it."""
    users = env[1]
    now = int(time.time())
    tok = _admin_jwt("nadia", iat=now - 120, exp=now + 3600, roles=["policy_editor"])
    with TestClient(app_main.app) as client:
        root = _signed_in(client, "root")
        assert as_user(client, root, "PUT", "/admin/users/nadia/password", json={"new_password": "brand-new-pass-77"}).status_code == 200
        client.cookies.clear()
        r = client.post("/api/auth/login", json={"existing_jwt": tok})
        client.cookies.clear()
    assert r.status_code == 401
    assert users.docs["nadia"]["auth_epoch"] >= 1


def test_epoch_bumps_on_reset_role_change_and_lock(env) -> None:
    users = env[1]
    with TestClient(app_main.app) as client:
        root = _signed_in(client, "root")
        e0 = int(users.docs["nadia"].get("auth_epoch") or 0)
        as_user(client, root, "PUT", "/admin/users/nadia/password", json={"new_password": "brand-new-pass-77"})
        e1 = int(users.docs["nadia"].get("auth_epoch") or 0)
        as_user(client, root, "PUT", "/admin/users/nadia/roles", json={"roles": ["auditor"]})
        e2 = int(users.docs["nadia"].get("auth_epoch") or 0)
        as_user(client, root, "PUT", "/admin/users/nadia/disabled", json={"disabled": True})
        e3 = int(users.docs["nadia"].get("auth_epoch") or 0)
    assert e0 < e1 < e2 < e3


def test_recreated_username_does_not_revive_old_session(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Delete then re-create the same name: a leftover session of the old account stays dead."""
    redis, users = env[0], env[1]
    with TestClient(app_main.app) as client:
        root = _signed_in(client, "root")
        victim = _signed_in(client, "nadia")
        leftover = json.loads(redis.kv[f"{session_mod.SESSION_KEY_PREFIX}{victim}"])
        assert as_user(client, root, "DELETE", "/admin/users/nadia").status_code == 200
        r = as_user(
            client,
            root,
            "POST",
            "/admin/users",
            json={"username": "nadia", "password": "another-pass-1234", "roles": ["policy_editor"]},
        )
        assert r.status_code == 200
        # Simulate a session that escaped the index (race with the delete): put it back.
        redis.kv[f"{session_mod.SESSION_KEY_PREFIX}{victim}"] = json.dumps(leftover)
        session_mod._session_user_cache.clear()
        assert as_user(client, victim, "GET", CHECK).status_code == 401
    assert int(users.docs["nadia"].get("auth_epoch") or 0) != int(leftover.get("auth_epoch") or 0)


# --- Fix round 1: review P3-1 and P3-2 ---------------------------------------------------------


def test_jwt_of_a_deleted_account_does_not_sign_in_to_a_recreated_one(env) -> None:
    """Review P3-1: create sets auth_changed_at, so an older token of the same name is refused."""
    now = int(time.time())
    old = _admin_jwt("nadia", iat=now - 60, exp=now + 3600, roles=["policy_editor"])
    with TestClient(app_main.app) as client:
        root = _signed_in(client, "root")
        assert as_user(client, root, "DELETE", "/admin/users/nadia").status_code == 200
        r = as_user(
            client,
            root,
            "POST",
            "/admin/users",
            json={"username": "nadia", "password": "another-pass-1234", "roles": ["policy_editor"]},
        )
        assert r.status_code == 200
        client.cookies.clear()
        refresh = client.post("/api/auth/login", json={"existing_jwt": old})
        client.cookies.clear()
    assert refresh.status_code == 401


def test_revocation_keeps_a_session_indexed_meanwhile(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review P3-2: a sign-in indexed while a revocation runs stays in the index (SREM, not DEL)."""
    redis = env[0]
    index = "swg:admin_sessions_by_user:nadia"
    real = redis.smembers

    async def _read_then_new_sign_in(key: str):
        out = await real(key)
        if key == index:
            redis.sets.setdefault(index, set()).add("signed-in-meanwhile")
        return out

    with TestClient(app_main.app) as client:
        root = _signed_in(client, "root")
        _signed_in(client, "nadia")
        monkeypatch.setattr(redis, "smembers", _read_then_new_sign_in)
        r = as_user(client, root, "PUT", "/admin/users/nadia/password", json={"new_password": "brand-new-pass-77"})
        assert r.status_code == 200
    assert "signed-in-meanwhile" in redis.sets.get(index, set())


def test_sign_in_racing_a_reset_gets_no_session(env) -> None:
    """Review P3-2: the account changed between the sign-in's read and its session write."""
    users = env[1]

    def _reset_after_read(name):
        if name == "nadia":
            users.docs["nadia"]["auth_epoch"] = int(users.docs["nadia"].get("auth_epoch") or 0) + 1
            users.after_find = None

    with TestClient(app_main.app) as client:
        users.after_find = _reset_after_read
        st, sid = login(client, "nadia")
    assert st == 401
    assert not sid
