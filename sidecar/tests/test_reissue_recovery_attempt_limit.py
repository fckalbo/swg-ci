"""W-3.1 C4 P4: attempt limit on POST /admin/console-security/reissue-recovery TOTP.

W3-X r2: REISSUE_RECOVERY_MAX_ATTEMPTS clamped to [1, 10] and
REISSUE_RECOVERY_WINDOW_SECONDS to [60, 3600]; 0 / negative / non-numeric / huge
fall back to the safe default or clamp edge.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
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


def test_reissue_recovery_too_many_bad_totp_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Too many bad TOTP codes on reissue-recovery are refused; a good code still works after reset."""
    monkeypatch.setenv("REISSUE_RECOVERY_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("REISSUE_RECOVERY_WINDOW_SECONDS", "900")
    _seed_two_step_off(monkeypatch)
    session_env(monkeypatch, tmp_path, [account("freshsa", ["superadmin"])])
    with TestClient(app_main.app) as client:
        st, sid = login(client, "freshsa")
        assert st == 200 and sid
        codes, secret = _enable_same_step(client, sid)
        assert codes

        # Drop pending so the admin must reissue.
        redis = database_mod.redis_client
        for k in list(getattr(redis, "kv", {})):
            if "pending_recovery" in str(k):
                del redis.kv[k]

        headers = cookie_header(sid)
        for _ in range(3):
            bad = client.post(
                "/admin/console-security/reissue-recovery",
                json={"totp_code": "000000"},
                headers=headers,
            )
            assert bad.status_code in (400, 429), bad.text

        locked = client.post(
            "/admin/console-security/reissue-recovery",
            json={"totp_code": "000000"},
            headers=headers,
        )
        assert locked.status_code == 429, locked.text
        detail = str(locked.json().get("detail") or "").lower()
        assert "attempt" in detail or "try again" in detail or "too many" in detail

        # Success path still works when the window is cleared (simulate new window).
        for k in list(getattr(redis, "kv", {})):
            if "reissue_recovery" in str(k) or "reissue-recovery" in str(k):
                del redis.kv[k]

        ok = client.post(
            "/admin/console-security/reissue-recovery",
            json={"totp_code": totp_at(secret)},
            headers=headers,
        )
        assert ok.status_code == 200, ok.text
        new_codes = ok.json().get("recovery_codes") or []
        assert len(new_codes) == 10
        assert new_codes != codes


@pytest.mark.parametrize(
    "raw,expected",
    [
        (None, 5),
        ("", 5),
        ("5", 5),
        ("1", 1),
        ("10", 10),
        ("0", 5),
        ("-3", 5),
        ("abc", 5),
        ("11", 10),
        (str(10**12), 10),
    ],
)
def test_reissue_max_attempts_clamp(monkeypatch: pytest.MonkeyPatch, raw, expected) -> None:
    """REISSUE_RECOVERY_MAX_ATTEMPTS → [1, 10]; 0/neg/non-numeric → default 5; huge → 10."""
    from sidecar.app import admin

    if raw is None:
        monkeypatch.delenv("REISSUE_RECOVERY_MAX_ATTEMPTS", raising=False)
    else:
        monkeypatch.setenv("REISSUE_RECOVERY_MAX_ATTEMPTS", raw)
    fn = getattr(admin, "reissue_recovery_max_attempts", None)
    assert callable(fn), "admin.reissue_recovery_max_attempts required for clamp bounds"
    assert fn() == expected


@pytest.mark.parametrize(
    "raw,expected",
    [
        (None, 900),
        ("", 900),
        ("900", 900),
        ("60", 60),
        ("3600", 3600),
        ("0", 900),
        ("-1", 900),
        ("nope", 900),
        ("59", 60),
        ("3601", 3600),
        (str(10**12), 3600),
    ],
)
def test_reissue_window_seconds_clamp(monkeypatch: pytest.MonkeyPatch, raw, expected) -> None:
    """REISSUE_RECOVERY_WINDOW_SECONDS → [60, 3600]; 0/neg/non-numeric → 900; huge → 3600."""
    from sidecar.app import admin

    if raw is None:
        monkeypatch.delenv("REISSUE_RECOVERY_WINDOW_SECONDS", raising=False)
    else:
        monkeypatch.setenv("REISSUE_RECOVERY_WINDOW_SECONDS", raw)
    fn = getattr(admin, "reissue_recovery_window_seconds", None)
    assert callable(fn), "admin.reissue_recovery_window_seconds required for clamp bounds"
    assert fn() == expected
