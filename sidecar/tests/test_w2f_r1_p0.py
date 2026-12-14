"""W2-F fix round 1 — P0 findings: forced-change, enrolment, pre-2FA sessions.

Each test reproduces the independent reviewer's request sequence and must fail
on ``fix/w2-f-admin-accounts`` before the fix lands.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.jwt_tokens import issue_access_token
from sidecar.app.totp_auth import totp_at
from sidecar.tests.fake_admin_users import PASSWORD, account, cookie_header, login, session_env

TMP = "winter-tide-console-42"
NEW = "spring-tide-console-99"
SECRET = "JBSWY3DPEHPK3PXP"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", True)
    return session_env(
        monkeypatch,
        tmp_path,
        [
            account("karim", ["superadmin"], totp_secret=SECRET),
            account("admin2", ["admin"], totp_secret=SECRET),
            account("noenroll", ["admin"]),
        ],
    )


def _enable_two_step(client: TestClient, sid: str) -> None:
    """Best-effort enable via API (may already be on via config seed)."""
    r = client.put(
        "/admin/console-security",
        json={"two_step_signin_enabled": True},
        headers=cookie_header(sid),
    )
    # Pre-fix may return 200 without enrolment; that is the P0-3 surface.
    assert r.status_code in (200, 400, 403, 422)


# --- P0-1: forced password change issues a session with password alone ---


def test_p0_1_forced_password_change_must_not_issue_session_without_totp(env) -> None:
    """After reset, forced-change with password alone must not set a session cookie."""
    with TestClient(app_main.app) as client:
        code = totp_at(SECRET)
        st, sid = login(client, "karim", totp_code=code)
        assert st == 200 and sid
        r = client.put(
            "/admin/users/admin2/password",
            json={"new_password": TMP},
            headers=cookie_header(sid),
        )
        assert r.status_code == 200
        client.cookies.clear()
        blocked = client.post("/api/auth/login", json={"username": "admin2", "password": TMP, "totp_code": totp_at(SECRET)})
        assert blocked.status_code == 403
        assert blocked.json().get("detail") == "password_change_required"
        forced = client.post(
            "/api/auth/forced-password-change",
            json={"username": "admin2", "current_password": TMP, "new_password": NEW},
        )
        sid_out = forced.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)
        client.cookies.clear()
        # Must not authenticate with password alone when the account still needs a second step.
        assert forced.status_code != 200 or not sid_out, (
            "P0-1: forced-password-change issued a session without totp_code"
        )
        if sid_out:
            assert client.get("/admin/auth-check", headers=cookie_header(sid_out)).status_code != 200


# --- P0-2: enrolment journey ---


def test_p0_2_enrolment_start_must_not_crash(env) -> None:
    """Password-only login of an unenrolled admin yields an enrolment token that works."""
    with TestClient(app_main.app) as client:
        r = client.post("/api/auth/login", json={"username": "noenroll", "password": PASSWORD})
        assert r.status_code == 401
        body = r.json()
        assert body.get("detail") == "totp_enrollment_required"
        token = body.get("enrollment_token")
        assert token
        enroll = client.post("/api/auth/totp/enroll", json={"enrollment_token": token})
        assert enroll.status_code == 200, f"P0-2: enroll crashed or failed: {enroll.status_code} {enroll.text}"
        data = enroll.json()
        assert data.get("secret")
        assert str(data.get("otpauth_uri") or "").startswith("otpauth://")


def test_p0_2_full_enrolment_journey_issues_session_only_after_confirm(env) -> None:
    """Enrolment token → secret once → confirm (codes + completion token, no cookie) → complete → session."""
    redis, users, audit, inbox = env
    with TestClient(app_main.app) as client:
        r = client.post("/api/auth/login", json={"username": "noenroll", "password": PASSWORD})
        token = r.json()["enrollment_token"]
        enroll = client.post("/api/auth/totp/enroll", json={"enrollment_token": token})
        assert enroll.status_code == 200
        secret = enroll.json()["secret"]
        # Enrolment token alone must not grant a console session.
        assert client.get("/admin/auth-check").status_code == 401
        confirm = client.post(
            "/api/auth/totp/confirm-enrollment",
            json={"enrollment_token": token, "totp_code": totp_at(secret)},
        )
        assert confirm.status_code == 200
        payload = confirm.json()
        assert payload.get("recovery_codes") and len(payload["recovery_codes"]) == 10
        assert payload.get("completion_token")
        # UI fix round: no session until the admin acknowledges the codes.
        assert not confirm.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)
        assert client.get("/admin/auth-check").status_code == 401
        done = client.post(
            "/api/auth/totp/complete-enrollment",
            json={"completion_token": payload["completion_token"]},
        )
        assert done.status_code == 200
        sid = done.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)
        assert sid
        assert client.get("/admin/auth-check", headers=cookie_header(sid)).status_code == 200
        # Enrolment token is single-use: second confirm fails.
        again = client.post(
            "/api/auth/totp/confirm-enrollment",
            json={"enrollment_token": token, "totp_code": totp_at(secret)},
        )
        assert again.status_code == 401
        # Enrolment is audited / notified (attacker-with-password case is visible).
        actions = [e.get("action") for e in audit.rows]
        assert "admin_user_totp_enrolled" in actions or any("totp_enroll" in str(a) for a in actions)


# --- P0-3: enabling two-step ends old sessions; existing_jwt cannot skip TOTP ---


def test_p0_3_enabling_two_step_ends_sessions_and_blocks_existing_jwt(monkeypatch, tmp_path: Path) -> None:
    """Pre-2FA session and existing_jwt must not stay privileged after two-step is turned on."""
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", False)
    env = session_env(
        monkeypatch,
        tmp_path,
        [account("karim", ["superadmin"], totp_secret=SECRET), account("admin2", ["admin"])],
    )
    # Seed console_security off explicitly.
    from sidecar.app import console_security as cs

    class _Sec:
        doc = {"_id": "console", "two_step_signin_enabled": False}

        async def find_one(self, *_a, **_k):
            return dict(self.doc)

        async def update_one(self, filt, update, upsert=False, **_k):
            self.doc.update(update.get("$set") or {})
            return None

        async def insert_one(self, doc):
            self.doc = dict(doc)
            return None

    store = _Sec()
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda name: store if name == "console_security" else None)

    with TestClient(app_main.app) as client:
        st, sid = login(client, "karim")
        assert st == 200 and sid
        assert client.get("/admin/auth-check", headers=cookie_header(sid)).status_code == 200
        old_jwt = issue_access_token(sub="karim", tenant_id="global", roles=["superadmin"])
        # Turn two-step on (pre-fix accepts this without enrolment — that is also wrong per P2-6).
        enable = client.put(
            "/admin/console-security",
            json={"two_step_signin_enabled": True},
            headers=cookie_header(sid),
        )
        # After a correct fix, enable may require enrolment; if it succeeds, old session must die.
        if enable.status_code == 200:
            assert client.get("/admin/auth-check", headers=cookie_header(sid)).status_code == 401, (
                "P0-3: pre-2FA session still valid after enabling two-step"
            )
            refresh = client.post("/api/auth/login", json={"existing_jwt": old_jwt})
            assert refresh.status_code == 401, "P0-3: existing_jwt exchanged for a session without TOTP"
        else:
            # Enabling refused without enrolment is acceptable for P2-6; still reject existing_jwt
            # once two-step is forced on via seed for the account.
            monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", True)
            store.doc["two_step_signin_enabled"] = True
            refresh = client.post("/api/auth/login", json={"existing_jwt": old_jwt})
            assert refresh.status_code == 401, "P0-3: existing_jwt must not skip TOTP when two-step is on"
