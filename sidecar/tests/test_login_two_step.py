"""Two-step console sign-in when ADMIN_TWO_STEP_SIGNIN is on."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app.totp_auth import totp_at
from sidecar.tests.fake_admin_users import PASSWORD, WRONG, account, cookie_header, login, session_env


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", True)
    return session_env(
        monkeypatch,
        tmp_path,
        [account("karim", ["superadmin"], totp_secret="JBSWY3DPEHPK3PXP"), account("leila", ["auditor"])],
    )


def test_superadmin_needs_totp_code(env) -> None:
    with TestClient(app_main.app) as client:
        client.cookies.clear()
        r = client.post("/api/auth/login", json={"username": "karim", "password": PASSWORD})
        assert r.status_code == 401
        assert r.json().get("detail") == "totp_required"
        code = totp_at("JBSWY3DPEHPK3PXP")
        st, sid = login(client, "karim", totp_code=code)
        assert st == 200 and sid
        assert client.get("/admin/auth-check", headers=cookie_header(sid)).status_code == 200


def test_wrong_totp_refused(env) -> None:
    with TestClient(app_main.app) as client:
        st, _ = login(client, "karim", totp_code="000000")
        assert st == 401


def test_auditor_signs_in_with_password_only(env) -> None:
    with TestClient(app_main.app) as client:
        st, sid = login(client, "leila")
        assert st == 200 and sid


def test_replay_same_totp_refused(env) -> None:
    with TestClient(app_main.app) as client:
        code = totp_at("JBSWY3DPEHPK3PXP")
        assert login(client, "karim", totp_code=code)[0] == 200
        assert login(client, "karim", totp_code=code)[0] == 401