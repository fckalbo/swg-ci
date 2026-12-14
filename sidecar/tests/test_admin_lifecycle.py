"""Admin lifecycle: password reset forces change, disable, roles, TOTP reset."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import main as app_main
from sidecar.tests.fake_admin_users import PASSWORD, account, cookie_header, login, session_env

STRONG = "winter-tide-console-42"
NEW_STRONG = "spring-tide-console-99"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    return session_env(
        monkeypatch,
        tmp_path,
        [
            account("root", ["superadmin"]),
            account("tariq", ["admin"]),
        ],
    )


def test_admin_password_reset_requires_change_at_sign_in(env) -> None:
    _redis, users, audit, _inbox = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert sid
        r = client.put(
            "/admin/users/tariq/password",
            json={"new_password": NEW_STRONG},
            headers=cookie_header(sid),
        )
        assert r.status_code == 200
        client.cookies.clear()
        forced = client.post(
            "/api/auth/forced-password-change",
            json={"username": "tariq", "current_password": NEW_STRONG, "new_password": STRONG},
        )
        assert forced.status_code == 200
        assert login(client, "tariq", STRONG)[0] == 200
    assert any(e.get("action") == "admin_user_password_set" for e in audit.rows)


def test_disable_and_totp_reset(env) -> None:
    _redis, users, audit, _inbox = env
    users.docs["tariq"]["totp_secret"] = "JBSWY3DPEHPK3PXP"
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.put("/admin/users/tariq/disabled", json={"disabled": True}, headers=cookie_header(sid))
        assert r.status_code == 200
        assert users.docs["tariq"]["disabled"] is True
        r2 = client.post("/admin/users/tariq/totp-reset", headers=cookie_header(sid))
        assert r2.status_code == 200
        assert "totp_secret" not in users.docs["tariq"]