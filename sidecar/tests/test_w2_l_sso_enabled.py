"""W2-L: SWG_SSO_ENABLED gates OIDC and the public sign-in-options answer."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_admin_users import session_env


# No module reload here: reloading sidecar.app.auth replaces the functions the application's
# routes already depend on, and every later test that overrides one of them (for example
# auth.get_current_identity) then gets 401 (it broke test_wasm_shadow_compare in whole-suite runs).
# The parsing is a pure function; the gate is tested by setting the two settings it reads.

SSO_CASES = [
    ("", False, False),
    ("0", False, False),
    ("1", True, False),
    (" 1 ", True, False),
    ("true", False, True),
    ("yes", False, True),
    ("on", False, True),
    ("TRUE", False, True),
    ("2", False, True),
    ("1 #x", False, True),
    (None, False, False),
]


@pytest.mark.parametrize(("raw", "on", "unknown"), SSO_CASES)
def test_only_exactly_one_turns_sso_on(raw, on, unknown):
    assert config_mod.parse_sso_enabled(raw) == (on, unknown)


def test_the_module_settings_come_from_that_function():
    import os

    assert (config_mod.SWG_SSO_ENABLED, config_mod.SWG_SSO_UNKNOWN) in {
        config_mod.parse_sso_enabled(os.getenv("SWG_SSO_ENABLED")),
        (True, False),  # the suite's autouse fixture turns it on for the OIDC unit tests
    }
    src = Path(config_mod.__file__).read_text(encoding="utf-8")
    assert 'SWG_SSO_ENABLED, SWG_SSO_UNKNOWN = parse_sso_enabled(os.getenv("SWG_SSO_ENABLED"))' in src


@pytest.mark.parametrize(("raw", "on", "_unknown"), SSO_CASES)
def test_oidc_is_enabled_only_when_the_switch_is_on(monkeypatch, raw, on, _unknown):
    from sidecar.app import auth as auth_mod

    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "http://keycloak:8080/realms/ai-swg")
    monkeypatch.setattr(
        config_mod, "OIDC_JWKS_URL", "http://keycloak:8080/realms/ai-swg/protocol/openid-connect/certs"
    )
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", config_mod.parse_sso_enabled(raw)[0])
    assert auth_mod._is_oidc_enabled() is on


def test_no_sidecar_test_reloads_the_auth_module():
    """A reload of sidecar.app.auth breaks dependency overrides in every test that runs later."""
    offenders = []
    for path in sorted(Path(__file__).parent.glob("test_*.py")):
        text = path.read_text(encoding="utf-8")
        if path.name == Path(__file__).name:
            continue
        for needle in ("importlib.reload(auth", "reload(sidecar.app.auth"):
            if needle in text:
                offenders.append(f"{path.name}: {needle}")
    assert offenders == []


def test_sign_in_options_reports_sso_off(monkeypatch, tmp_path: Path):
    session_env(monkeypatch, tmp_path, [])
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    with TestClient(app_main.app) as client:
        r = client.get("/api/auth/sign-in-options")
    assert r.status_code == 200
    body = r.json()
    assert body["sso_enabled"] is False
    assert body["host_setting"] == "SWG_SSO_ENABLED"
    assert "runtime-set" in body["change_via"]
    assert "stack-restart" in body["change_via"]


def test_sign_in_options_reports_sso_on(monkeypatch, tmp_path: Path):
    session_env(monkeypatch, tmp_path, [])
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    monkeypatch.setattr("sidecar.app.routers.auth._is_oidc_enabled", lambda: True)
    with TestClient(app_main.app) as client:
        r = client.get("/api/auth/sign-in-options")
    assert r.status_code == 200
    body = r.json()
    assert body["sso_enabled"] is True
    assert body["oidc_configured"] is True


def test_sso_session_404_when_sso_off(monkeypatch, tmp_path: Path):
    session_env(monkeypatch, tmp_path, [])
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    monkeypatch.setattr(config_mod, "ADMIN_SESSION_COOKIE", True)
    monkeypatch.setattr("sidecar.app.routers.auth._is_oidc_enabled", lambda: False)
    with TestClient(app_main.app) as client:
        r = client.post("/api/auth/sso-session", json={"access_token": "x.y.z"})
    assert r.status_code == 404
