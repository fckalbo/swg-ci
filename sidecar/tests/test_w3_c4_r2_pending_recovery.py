"""W3-C4 round 2 — F-152 pending recovery store, F-154 auth-check, gate reissue.

Failing checks first: same-session encrypted codes, allow-list, second_step_enrolled,
acknowledge refused when codes are gone, reissue under must-ack with TOTP.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.admin_session import must_acknowledge_path_allowed
from sidecar.app.totp_auth import totp_at
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env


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


def _enable_same_step(client: TestClient, sid: str) -> tuple[list[str], str]:
    begin = client.post(
        "/admin/console-security/begin-enrolment",
        headers=cookie_header(sid),
    )
    assert begin.status_code == 200, begin.text
    secret = begin.json()["secret"]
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
    codes = body.get("recovery_codes") or []
    assert codes and body.get("must_acknowledge") is True
    return codes, secret


def test_must_acknowledge_allow_list_includes_pending_and_reissue() -> None:
    """Reload + reissue must not 403 under must-ack (F-152 / gate escape)."""
    assert must_acknowledge_path_allowed("/admin/console-security/pending-recovery")
    assert must_acknowledge_path_allowed("/admin/console-security/reissue-recovery")
    assert not must_acknowledge_path_allowed("/admin/users")


def test_pending_recovery_same_session_encrypted_and_ack_deletes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """F-152: codes encrypted at rest, same session only, deleted on acknowledge."""
    _seed_two_step_off(monkeypatch)
    redis, _users, _audit, _inbox = session_env(
        monkeypatch, tmp_path, [account("freshsa", ["superadmin"])]
    )
    with TestClient(app_main.app) as client:
        st, sid = login(client, "freshsa")
        assert st == 200 and sid
        codes, _secret = _enable_same_step(client, sid)

        # Encrypted blob in Redis — never plaintext recovery codes.
        pending_keys = [k for k in redis.kv if "pending_recovery" in str(k)]
        assert pending_keys, "pending recovery must be stored for the session"
        raw = redis.kv[pending_keys[0]]
        blob = raw.decode() if isinstance(raw, (bytes, bytearray)) else str(raw)
        joined = "\n".join(codes)
        assert joined not in blob
        for c in codes:
            assert c not in blob
        assert blob.startswith("enc:v1:") or "enc:v1:" in blob

        # Same session can re-fetch.
        got = client.get(
            "/admin/console-security/pending-recovery",
            headers=cookie_header(sid),
        )
        assert got.status_code == 200, got.text
        assert got.json().get("recovery_codes") == codes

        ack = client.post(
            "/admin/console-security/acknowledge-recovery",
            headers=cookie_header(sid),
        )
        assert ack.status_code == 200, ack.text
        # Store gone after acknowledge.
        pending_keys_after = [k for k in redis.kv if "pending_recovery" in str(k)]
        assert not pending_keys_after


def test_pending_recovery_other_session_forbidden(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Pending codes are bound to the must-ack session id only."""
    _seed_two_step_off(monkeypatch)
    session_env(
        monkeypatch,
        tmp_path,
        [
            account("freshsa", ["superadmin"]),
            account("other", ["superadmin"]),
        ],
    )
    with TestClient(app_main.app) as client:
        # Log the other admin in before enabling two-step (enable ends other sessions).
        st_o, sid_o = login(client, "other")
        assert st_o == 200 and sid_o
        st, sid = login(client, "freshsa")
        assert st == 200 and sid
        codes, secret = _enable_same_step(client, sid)
        assert codes

        ended = client.get(
            "/admin/console-security/pending-recovery",
            headers=cookie_header(sid_o),
        )
        # The other admin's session was ended by the enable: no session at all.
        assert ended.status_code == 401, ended.text

        # A second live superadmin session of the same account (signed in with the new second
        # step, so it passes auth) is still refused: the codes belong to the must-ack session.
        st2, sid2 = login(client, "freshsa", totp_code=totp_at(secret, time.time() + 30))
        assert st2 == 200 and sid2 and sid2 != sid
        assert client.get("/admin/auth-check", headers=cookie_header(sid2)).status_code == 200
        denied = client.get(
            "/admin/console-security/pending-recovery",
            headers=cookie_header(sid2),
        )
        assert denied.status_code == 404, denied.text
        assert denied.json().get("detail") == "No pending recovery codes"
        assert not any(c in denied.text for c in codes)

        # The must-ack session still reads its own codes: the refusal above is the session binding.
        own = client.get(
            "/admin/console-security/pending-recovery",
            headers=cookie_header(sid),
        )
        assert own.status_code == 200, own.text
        assert own.json().get("recovery_codes") == codes


def test_acknowledge_refused_when_pending_codes_gone(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Gate escape: cannot acknowledge after codes expire/lost — must reissue."""
    _seed_two_step_off(monkeypatch)
    redis, _users, _audit, _inbox = session_env(
        monkeypatch, tmp_path, [account("freshsa", ["superadmin"])]
    )
    with TestClient(app_main.app) as client:
        st, sid = login(client, "freshsa")
        assert st == 200 and sid
        codes, secret = _enable_same_step(client, sid)
        assert codes

        # Drop the pending store while the must-ack session remains.
        for k in list(redis.kv):
            if "pending_recovery" in str(k):
                del redis.kv[k]

        ack = client.post(
            "/admin/console-security/acknowledge-recovery",
            headers=cookie_header(sid),
        )
        assert ack.status_code == 400
        detail = str(ack.json().get("detail") or "").lower()
        assert "reissue" in detail or "new" in detail or "expired" in detail or "gone" in detail

        # Reissue with current TOTP creates fresh codes under must-ack.
        reissue = client.post(
            "/admin/console-security/reissue-recovery",
            json={"totp_code": totp_at(secret)},
            headers=cookie_header(sid),
        )
        assert reissue.status_code == 200, reissue.text
        new_codes = reissue.json().get("recovery_codes") or []
        assert len(new_codes) == 10
        assert new_codes != codes

        got = client.get(
            "/admin/console-security/pending-recovery",
            headers=cookie_header(sid),
        )
        assert got.status_code == 200
        assert got.json().get("recovery_codes") == new_codes

        ack2 = client.post(
            "/admin/console-security/acknowledge-recovery",
            headers=cookie_header(sid),
        )
        assert ack2.status_code == 200


def test_auth_check_returns_second_step_enrolled(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """F-154: auth-check includes second_step_enrolled boolean."""
    SECRET = "JBSWY3DPEHPK3PXP"
    # Two-step appliance toggle off so bare login still gets a session; enrolment is per-account.
    _seed_two_step_off(monkeypatch)
    session_env(
        monkeypatch,
        tmp_path,
        [
            account("enrolled", ["admin"], totp_secret=SECRET),
            account("bare", ["admin"]),
        ],
    )
    with TestClient(app_main.app) as client:
        st, sid = login(client, "enrolled")
        assert st == 200 and sid
        r = client.get("/admin/auth-check", headers=cookie_header(sid))
        assert r.status_code == 200
        assert r.json().get("second_step_enrolled") is True

        st2, sid2 = login(client, "bare")
        assert st2 == 200 and sid2
        r2 = client.get("/admin/auth-check", headers=cookie_header(sid2))
        assert r2.status_code == 200
        assert r2.json().get("second_step_enrolled") is False
