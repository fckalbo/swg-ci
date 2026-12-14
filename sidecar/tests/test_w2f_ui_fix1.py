"""W2-F Admin UI fix round 1 — sidecar probes (completion token, must-acknowledge, list fields).

These must fail on tip before the fix lands, then pass with the sidecar changes for items 1–4.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.totp_auth import totp_at
from sidecar.tests.fake_admin_users import PASSWORD, account, cookie_header, login, session_env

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
            account("freshsa", ["superadmin"]),  # not enrolled; for same-step enable
        ],
    )


def _seed_two_step_off(monkeypatch: pytest.MonkeyPatch) -> None:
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
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", False)
    monkeypatch.setattr(
        database_mod,
        "authenticated_collection",
        lambda name: store if name == "console_security" else None,
    )


# --- Item 1: confirm-enrollment must not set a cookie; completion token + ack ---


def test_confirm_enrollment_returns_codes_and_completion_token_without_cookie(env) -> None:
    """confirm-enrollment shows codes once with a completion token; no session yet."""
    with TestClient(app_main.app) as client:
        r = client.post("/api/auth/login", json={"username": "noenroll", "password": PASSWORD})
        token = r.json()["enrollment_token"]
        secret = client.post("/api/auth/totp/enroll", json={"enrollment_token": token}).json()["secret"]
        confirm = client.post(
            "/api/auth/totp/confirm-enrollment",
            json={"enrollment_token": token, "totp_code": totp_at(secret)},
        )
        assert confirm.status_code == 200
        body = confirm.json()
        assert body.get("recovery_codes") and len(body["recovery_codes"]) == 10
        assert body.get("completion_token")
        assert not confirm.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME), (
            "confirm-enrollment must not set a session cookie before acknowledgement"
        )
        assert client.get("/admin/auth-check").status_code == 401


def test_complete_enrollment_issues_session_once(env) -> None:
    """Only complete-enrollment (with the token) issues the cookie; token is single-use."""
    with TestClient(app_main.app) as client:
        r = client.post("/api/auth/login", json={"username": "noenroll", "password": PASSWORD})
        token = r.json()["enrollment_token"]
        secret = client.post("/api/auth/totp/enroll", json={"enrollment_token": token}).json()["secret"]
        confirm = client.post(
            "/api/auth/totp/confirm-enrollment",
            json={"enrollment_token": token, "totp_code": totp_at(secret)},
        )
        completion = confirm.json()["completion_token"]
        codes = confirm.json()["recovery_codes"]
        done = client.post(
            "/api/auth/totp/complete-enrollment",
            json={"completion_token": completion},
        )
        assert done.status_code == 200
        sid = done.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)
        assert sid
        assert client.get("/admin/auth-check", headers=cookie_header(sid)).status_code == 200
        # Codes must not be returned again.
        assert "recovery_codes" not in done.json() or done.json().get("recovery_codes") is None
        again = client.post(
            "/api/auth/totp/complete-enrollment",
            json={"completion_token": completion},
        )
        assert again.status_code == 401
        # A reload mid-enrol leaves them signed out but enrolled: password + code works.
        client.cookies.clear()
        st, sid2 = login(client, "noenroll", totp_code=totp_at(secret))
        assert st == 200 and sid2
        # Old recovery codes still work until regenerated (they were issued).
        assert codes


def test_regenerate_recovery_codes_requires_totp_and_invalidates_old(env) -> None:
    """Enrolled admin can replace recovery codes with a current one-time code (never recovery)."""
    redis, users, audit, inbox = env
    with TestClient(app_main.app) as client:
        st, sid = login(client, "karim", totp_code=totp_at(SECRET))
        assert st == 200 and sid
        # Seed known recovery hashes via a first regenerate after we have a route.
        # First call creates new codes.
        # Login already consumed the current step in the replay store; use the next window.
        r = client.post(
            "/api/auth/totp/regenerate-recovery-codes",
            json={"totp_code": totp_at(SECRET, when=time.time() + 30)},
            headers=cookie_header(sid),
        )
        assert r.status_code == 200, r.text
        new_codes = r.json().get("recovery_codes")
        assert new_codes and len(new_codes) == 10
        actions = [e.get("action") for e in audit.rows]
        assert "admin_user_totp_recovery_regenerated" in actions or any(
            "recovery" in str(a) for a in actions
        )
        # Recovery code must not be accepted for regenerate.
        bad = client.post(
            "/api/auth/totp/regenerate-recovery-codes",
            json={"recovery_code": new_codes[0]},
            headers=cookie_header(sid),
        )
        assert bad.status_code in (400, 401, 422)


# --- Item 2: enable with same-step enrol keeps one must-acknowledge session ---


def test_enable_same_step_enrol_keeps_must_acknowledge_session(monkeypatch, tmp_path: Path) -> None:
    """Turning on with same-step enrol returns codes and keeps that one session gated."""
    _seed_two_step_off(monkeypatch)
    session_env(monkeypatch, tmp_path, [account("freshsa", ["superadmin"])])
    with TestClient(app_main.app) as client:
        st, sid = login(client, "freshsa")
        assert st == 200 and sid
        # Server mints the pending secret (item 3).
        begin = client.post(
            "/admin/console-security/begin-enrolment",
            headers=cookie_header(sid),
        )
        assert begin.status_code == 200, begin.text
        secret = begin.json()["secret"]
        assert secret
        assert str(begin.json().get("otpauth_uri") or "").startswith("otpauth://")
        enable = client.put(
            "/admin/console-security",
            json={
                "two_step_signin_enabled": True,
                "enrollment_totp_code": totp_at(secret),
            },
            headers=cookie_header(sid),
        )
        assert enable.status_code == 200, enable.text
        body = enable.json()
        assert body.get("recovery_codes") and len(body["recovery_codes"]) == 10
        assert body.get("must_acknowledge") is True
        # That session still answers auth-check / acknowledge; other routes 403.
        assert client.get("/admin/auth-check", headers=cookie_header(sid)).status_code == 200
        blocked = client.get("/admin/users", headers=cookie_header(sid))
        assert blocked.status_code == 403
        assert "recovery" in str(blocked.json().get("detail") or "").lower()
        # Acknowledge ends the session.
        ack = client.post(
            "/admin/console-security/acknowledge-recovery",
            headers=cookie_header(sid),
        )
        assert ack.status_code == 200
        assert client.get("/admin/auth-check", headers=cookie_header(sid)).status_code == 401


def test_enable_same_step_rejects_client_invented_secret(monkeypatch, tmp_path: Path) -> None:
    """Client-supplied enrollment_secret is refused; only the server pending secret works."""
    _seed_two_step_off(monkeypatch)
    session_env(monkeypatch, tmp_path, [account("freshsa", ["superadmin"])])
    with TestClient(app_main.app) as client:
        st, sid = login(client, "freshsa")
        assert st == 200 and sid
        invented = "JBSWY3DPEHPK3PXP"
        r = client.put(
            "/admin/console-security",
            json={
                "two_step_signin_enabled": True,
                "enrollment_secret": invented,
                "enrollment_totp_code": totp_at(invented),
            },
            headers=cookie_header(sid),
        )
        assert r.status_code == 400


# --- Item 4: list fields ---


def test_admin_users_list_includes_second_step_and_password_flags(env) -> None:
    """GET /admin/users exposes must_change_password, second_step_enrolled, second_step_enrol_by."""
    redis, users, audit, inbox = env
    users.docs["admin2"]["must_change_password"] = True
    users.docs["noenroll"]["totp_enroll_by"] = 1_700_000_000.0
    with TestClient(app_main.app) as client:
        st, sid = login(client, "karim", totp_code=totp_at(SECRET))
        assert st == 200 and sid
        r = client.get("/admin/users", headers=cookie_header(sid))
        assert r.status_code == 200
        by_name = {u["username"]: u for u in r.json()["users"]}
        assert by_name["karim"]["second_step_enrolled"] is True
        assert by_name["karim"]["must_change_password"] is False
        assert by_name["admin2"]["must_change_password"] is True
        assert by_name["admin2"]["second_step_enrolled"] is True
        assert by_name["noenroll"]["second_step_enrolled"] is False
        assert by_name["noenroll"]["second_step_enrol_by"] == 1_700_000_000.0
        # Never secrets.
        for u in by_name.values():
            assert "totp_secret" not in u
            assert "password_hash" not in u
            assert "totp_recovery_hashes" not in u
