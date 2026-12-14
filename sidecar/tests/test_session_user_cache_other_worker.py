"""W2-PF14 (proof attempt 4, R24): a new session must not be refused because another worker cached the old account.

The user cache (``admin_session._session_user_cache``, 30 s) lives in each sidecar process; Lite runs two gunicorn
workers, HA four sidecars. An account write drops the cache only in the process that served it. The proof run:
R10 reset the policy editor's password (its record, now with the bumped ``auth_epoch``, cached in a worker when R10
checked the old session), R24 found the temporary password, deleted and re-created the account (new
``auth_epoch``, admin.py create) and signed in. The browser's ``/admin/auth-check`` reached the other worker, whose
cache still held the deleted account: 401, "the console sent the session to the sign-in page".

A stale cache may let a session live up to 30 s longer (the stated bound); it must never refuse a session the
account store accepts. These tests put the other worker's stale record into this process's cache.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_session as session_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_admin_users import account, as_user, login, session_env

CHECK = "/admin/auth-check"
NEW_PW = "another-pass-1234"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    return session_env(monkeypatch, tmp_path, [account("root", ["superadmin"]), account("nadia", ["policy_editor"])])


def _signed_in(client: TestClient, username: str, password: str | None = None) -> str:
    st, sid = login(client, username, password) if password else login(client, username)
    assert st == 200 and sid, f"login as {username} got {st}"
    return sid


def _recreate(client: TestClient, root: str) -> None:
    assert as_user(client, root, "DELETE", "/admin/users/nadia").status_code == 200
    r = as_user(client, root, "POST", "/admin/users",
                json={"username": "nadia", "password": NEW_PW, "roles": ["policy_editor"]})
    assert r.status_code == 200


def _other_worker_cached(view: dict | None) -> None:
    """What another process still holds: a fresh cache entry with the old record (or None: account missing)."""
    session_mod._session_user_cache["nadia"] = (session_mod._monotonic(), view)


@pytest.mark.parametrize(
    "stale",
    [
        pytest.param("old_account", id="deleted-account-record"),
        pytest.param("missing", id="read-while-deleted"),
    ],
)
def test_recreated_account_session_not_refused_by_a_stale_cache(env, stale: str) -> None:
    users = env[1]
    with TestClient(app_main.app) as client:
        root = _signed_in(client, "root")
        old_view = session_mod._account_view(users.docs["nadia"])
        _recreate(client, root)
        sid = _signed_in(client, "nadia", NEW_PW)
        _other_worker_cached(old_view if stale == "old_account" else None)
        r = as_user(client, sid, "GET", CHECK)
        assert r.status_code == 200, f"the new account's session was refused by a stale cache entry: {r.status_code}"
        # The re-read replaced the stale entry: the next request is served from the cache again.
        before = users.reads
        assert as_user(client, sid, "GET", CHECK).status_code == 200
        assert users.reads == before


def test_password_reset_then_recreate_as_the_proof_run_did(env) -> None:
    """R10 then R24 of the proof run: reset (epoch bumped), the other worker caches the new record, delete, re-create."""
    users = env[1]
    with TestClient(app_main.app) as client:
        root = _signed_in(client, "root")
        assert as_user(client, root, "PUT", "/admin/users/nadia/password",
                       json={"new_password": "temporary-pass-5678"}).status_code == 200
        after_reset = session_mod._account_view(users.docs["nadia"])
        _recreate(client, root)
        sid = _signed_in(client, "nadia", NEW_PW)
        _other_worker_cached(after_reset)
        assert as_user(client, sid, "GET", CHECK).status_code == 200


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(lambda d: d.update(auth_epoch=int(d.get("auth_epoch") or 0) + 1), id="epoch"),
        pytest.param(lambda d: d.update(roles=["auditor"]), id="role_reduced"),
        pytest.param(lambda d: d.update(disabled=True), id="disabled"),
    ],
)
def test_a_refusal_the_store_confirms_still_ends_the_session(env, change) -> None:
    """The re-read only lifts refusals the account store does not confirm."""
    users = env[1]
    with TestClient(app_main.app) as client:
        sid = _signed_in(client, "nadia")
        change(users.docs["nadia"])
        session_mod._session_user_cache.pop("nadia", None)
        _other_worker_cached(session_mod._account_view(users.docs["nadia"]))
        assert as_user(client, sid, "GET", CHECK).status_code == 401


def test_deleted_account_session_still_refused(env) -> None:
    users = env[1]
    with TestClient(app_main.app) as client:
        sid = _signed_in(client, "nadia")
        users.docs.pop("nadia")
        _other_worker_cached(None)
        assert as_user(client, sid, "GET", CHECK).status_code == 401
