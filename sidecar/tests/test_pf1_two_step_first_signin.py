"""W2 proof finding: two-step sign-in was off on a new install (founder decision Q2: on).

Setup writes ``ADMIN_TWO_STEP_SIGNIN=1`` to the stack .env of a new install (the Go tests in
``appliance-cli`` prove the writers). These tests take it from there, on the sidecar:

* the line Setup writes turns the setting on at the very first start, an appliance without
  the line stays off, and a line added later never switches an existing appliance;
* with the setting on from the first start, the superadmin Setup created is led to enrol at
  the first sign-in and gets a session only after enrolling; no step before that can lock
  the account out (no enrolment deadline on that account, however long the box waited).

Accounts, console settings and Redis are in memory; the bootstrap account is created by the
real ``ensure_bootstrap_admin_user`` and the setting is seeded by the real
``ensure_console_security_doc``.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.database import ensure_bootstrap_admin_user as real_bootstrap_admin_user
from sidecar.app.routers import auth as auth_router_mod
from sidecar.app.totp_auth import totp_at
from sidecar.tests.fake_admin_users import PASSWORD, account, cookie_header, hash_pw, login, session_env

REPO = Path(__file__).resolve().parents[2]
SETUP_ADMIN = "installer"


class ConsoleSecurityStore:
    """``console_security`` collection: empty on a box that never stored the setting."""

    def __init__(self) -> None:
        self.doc: dict | None = None
        self.inserts = 0

    async def find_one(self, *_a, **_k):
        return dict(self.doc) if self.doc else None

    async def insert_one(self, doc):
        self.inserts += 1
        self.doc = dict(doc)

    async def update_one(self, _filt, update, upsert=False, **_k):
        self.doc = {**(self.doc or {"_id": "console"}), **(update.get("$set") or {})}


def _config_value_from_stack_env(line: str | None) -> str:
    """``config.ADMIN_TWO_STEP_SIGNIN`` as a sidecar reads it from its environment at start."""
    env = {k: v for k, v in os.environ.items() if k != "ADMIN_TWO_STEP_SIGNIN"}
    env.update({"PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1"})
    if line is not None:
        env["ADMIN_TWO_STEP_SIGNIN"] = line
    out = subprocess.run(
        [sys.executable, "-c", "from sidecar.app import config; print(config.ADMIN_TWO_STEP_SIGNIN)"],
        capture_output=True, text=True, cwd=REPO, env=env, timeout=120,
    )
    assert out.returncode == 0, out.stderr[-400:]
    return out.stdout.strip().splitlines()[-1]


def test_the_value_setup_writes_is_read_as_on_and_no_line_as_off() -> None:
    # Setup writes ADMIN_TWO_STEP_SIGNIN='1'; compose hands the sidecar the value 1.
    assert _config_value_from_stack_env("1") == "True"
    assert _config_value_from_stack_env(None) == "False"
    assert _config_value_from_stack_env("") == "False"
    assert _config_value_from_stack_env("0") == "False"


def _box(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, env_on: bool, docs: list | None = None):
    """A sidecar at its first start: env as the stack .env gives it, nothing stored yet."""
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", env_on)
    redis, users, audit, inbox = session_env(monkeypatch, tmp_path, docs or [])
    store = ConsoleSecurityStore()
    monkeypatch.setattr(
        database_mod, "authenticated_collection", lambda name: store if name == "console_security" else None
    )
    return users, store


async def _bootstrap(monkeypatch: pytest.MonkeyPatch) -> None:
    """The account Setup's ADMIN_USERNAME / ADMIN_PASSWORD_HASH create on an empty database."""
    monkeypatch.setattr(config_mod, "ADMIN_USERNAME", SETUP_ADMIN)
    monkeypatch.setattr(config_mod, "ADMIN_PASSWORD_HASH", hash_pw())
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", "set-by-setup")
    await real_bootstrap_admin_user()


async def test_new_install_first_superadmin_enrols_at_first_sign_in(monkeypatch, tmp_path: Path) -> None:
    users, store = _box(monkeypatch, tmp_path, env_on=True)
    await _bootstrap(monkeypatch)
    assert users.docs[SETUP_ADMIN]["roles"] == ["superadmin"]
    assert "totp_enroll_by" not in users.docs[SETUP_ADMIN], "the first superadmin must have no enrolment deadline"

    with TestClient(app_main.app) as client:
        # The password alone opens no session: the answer leads to enrolment.
        first = client.post("/api/auth/login", json={"username": SETUP_ADMIN, "password": PASSWORD})
        assert first.status_code == 401
        assert first.json().get("detail") == "totp_enrollment_required"
        assert not first.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)
        assert store.doc == {"_id": "console", "two_step_signin_enabled": True}, "the setting was not stored on"
        assert client.get("/admin/auth-check").status_code == 401
        token = first.json()["enrollment_token"]

        enroll = client.post("/api/auth/totp/enroll", json={"enrollment_token": token})
        assert enroll.status_code == 200, enroll.text
        secret = enroll.json()["secret"]
        confirm = client.post(
            "/api/auth/totp/confirm-enrollment",
            json={"enrollment_token": token, "totp_code": totp_at(secret)},
        )
        assert confirm.status_code == 200, confirm.text
        assert len(confirm.json()["recovery_codes"]) == 10
        done = client.post(
            "/api/auth/totp/complete-enrollment", json={"completion_token": confirm.json()["completion_token"]}
        )
        assert done.status_code == 200, done.text
        sid = done.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)
        assert sid
        client.cookies.clear()

        # The session is a full superadmin session, and the console says two-step is on.
        assert client.get("/admin/auth-check", headers=cookie_header(sid)).status_code == 200
        sec = client.get("/admin/console-security", headers=cookie_header(sid))
        assert sec.status_code == 200 and sec.json() == {"two_step_signin_enabled": True}

        # From now on: the password alone is not enough, password and code are.
        st, no_sid = login(client, SETUP_ADMIN)
        assert st == 401 and not no_sid
        # The next code (accepted one step ahead): this step's was used to enrol.
        st, sid2 = login(client, SETUP_ADMIN, totp_code=totp_at(secret, time.time() + 30))
        assert st == 200 and sid2


async def test_new_install_first_sign_in_works_however_long_the_box_waited(monkeypatch, tmp_path: Path) -> None:
    """The enrolment deadline applies to accounts a superadmin created or reset, who can be reset
    again. The first superadmin has nobody to ask: a box first opened after months still enrols."""
    users, _store = _box(monkeypatch, tmp_path, env_on=True)
    await _bootstrap(monkeypatch)
    later = time.time() + 400 * 86400
    monkeypatch.setattr(
        auth_router_mod, "time", SimpleNamespace(time=lambda: later, monotonic=time.monotonic, sleep=time.sleep)
    )
    with TestClient(app_main.app) as client:
        first = client.post("/api/auth/login", json={"username": SETUP_ADMIN, "password": PASSWORD})
        assert first.status_code == 401, first.text
        assert first.json().get("detail") == "totp_enrollment_required"
        assert client.post(
            "/api/auth/totp/enroll", json={"enrollment_token": first.json()["enrollment_token"]}
        ).status_code == 200


async def test_new_install_a_wrong_password_never_reaches_enrolment(monkeypatch, tmp_path: Path) -> None:
    """Enrolment is offered only after the password: nobody else can take the first second step."""
    _box(monkeypatch, tmp_path, env_on=True)
    await _bootstrap(monkeypatch)
    with TestClient(app_main.app) as client:
        r = client.post("/api/auth/login", json={"username": SETUP_ADMIN, "password": "not-the-password-9"})
        assert r.status_code == 401
        assert r.json().get("detail") == "Invalid username or password"
        offered = "enrollment_token" in r.json()
        assert not offered, "a wrong password was offered an enrolment token"


def test_upgrade_without_the_line_stays_off(monkeypatch, tmp_path: Path) -> None:
    """An appliance from before this release: no line in its .env, accounts without a second
    step. The password still signs in, and the setting is stored off."""
    _users, store = _box(
        monkeypatch, tmp_path, env_on=False, docs=[account("root", ["superadmin"]), account("mgr", ["admin"])]
    )
    with TestClient(app_main.app) as client:
        st, sid = login(client, "root")
        assert st == 200 and sid
        sec = client.get("/admin/console-security", headers=cookie_header(sid))
        assert sec.status_code == 200 and sec.json() == {"two_step_signin_enabled": False}
        st, sid_mgr = login(client, "mgr")
        assert st == 200 and sid_mgr
    assert store.doc == {"_id": "console", "two_step_signin_enabled": False}


def test_upgrade_a_line_added_later_does_not_switch_it_on(monkeypatch, tmp_path: Path) -> None:
    """Once the appliance has stored the setting, the .env line is not read again: an upgrade
    (or a restore of a newer .env) cannot turn two-step on behind the admins' back."""
    _users, store = _box(monkeypatch, tmp_path, env_on=False, docs=[account("root", ["superadmin"])])
    with TestClient(app_main.app) as client:
        st, sid = login(client, "root")
        assert st == 200 and sid
        assert store.inserts == 1
        monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", True)
        st, sid = login(client, "root")
        assert st == 200 and sid, "a later ADMIN_TWO_STEP_SIGNIN=1 switched two-step on for an existing appliance"
        assert client.get("/admin/console-security", headers=cookie_header(sid)).json() == {
            "two_step_signin_enabled": False
        }
    assert store.inserts == 1
