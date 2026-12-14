"""W2-L: realm/client settings for production Keycloak (unit tests, no live Keycloak)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/identity/keycloak_configure_ai_swg.py"

# Console throttle (sidecar login_throttle): 30 failures / 15 minutes per address.
CONSOLE_ADDRESS_FAILURE_LIMIT = 30
CONSOLE_ADDRESS_WINDOW_SECONDS = 900
# Sidecar re-checks SSO every ADMIN_SSO_RECHECK_SECONDS (capped at 300).
SSO_RECHECK_SECONDS = 300


def _load():
    spec = importlib.util.spec_from_file_location("keycloak_configure_ai_swg", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def kc():
    return _load()


def test_realm_settings_require_external_ssl_and_brute_force(kc):
    realm = kc.realm_settings()
    assert realm["sslRequired"] == "external"
    assert realm["bruteForceProtected"] is True
    assert realm["permanentLockout"] is False
    # Keycloak expresses a per-user failure count + window, not a per-address Redis key.
    # Map the console's 30 / 15 min as closely as Keycloak allows.
    assert realm["failureFactor"] == CONSOLE_ADDRESS_FAILURE_LIMIT
    assert realm["maxDeltaTimeSeconds"] == CONSOLE_ADDRESS_WINDOW_SECONDS
    assert realm["maxFailureWaitSeconds"] == CONSOLE_ADDRESS_WINDOW_SECONDS
    assert realm["ssoSessionIdleTimeout"] >= SSO_RECHECK_SECONDS


def test_admin_ui_client_disables_direct_grants_and_issues_refresh(kc):
    client = kc.admin_ui_client_representation(
        client_id="admin-ui",
        redirect_uris=["https://mgmt.example:8443/*"],
        web_origins=["https://mgmt.example:8443"],
    )
    assert client["directAccessGrantsEnabled"] is False
    assert client["standardFlowEnabled"] is True
    assert client["publicClient"] is True
    attrs = client["attributes"]
    assert attrs.get("use.refresh.tokens") == "true"


def test_admin_ui_urls_have_no_localhost_defaults(kc, monkeypatch):
    monkeypatch.delenv("SWG_MGMT_IP", raising=False)
    monkeypatch.delenv("SWG_ADMIN_FQDN", raising=False)
    redirects, origins = kc.admin_ui_client_urls(None)
    assert redirects == []
    assert origins == []
    redirects, origins = kc.admin_ui_client_urls("https://10.0.0.5:8443")
    assert redirects == [
        "https://10.0.0.5:8443/callback",
        "https://10.0.0.5:8443/login",
    ]
    assert origins == ["https://10.0.0.5:8443"]
    assert not any("*" in u for u in redirects)
    assert not any("localhost" in u or "127.0.0.1" in u for u in redirects + origins)


def test_assert_refresh_and_idle_requirements(kc):
    """Configuration must refuse a realm/client that cannot support the 5-minute re-check."""
    with pytest.raises(SystemExit):
        kc.assert_sso_recheck_ready(
            {"ssoSessionIdleTimeout": 60},
            {"attributes": {"use.refresh.tokens": "false"}},
        )
    kc.assert_sso_recheck_ready(
        {"ssoSessionIdleTimeout": SSO_RECHECK_SECONDS},
        {"attributes": {"use.refresh.tokens": "true"}},
    )


def test_merge_realm_keeps_stricter_admin_settings(kc):
    desired = kc.realm_settings()
    existing = {
        **desired,
        "failureFactor": 10,  # stricter than 30
        "ssoSessionIdleTimeout": 600,  # stricter than 1800
        "sslRequired": "all",
    }
    merged, report = kc.merge_realm_without_loosening(existing, desired)
    assert merged["failureFactor"] == 10
    assert merged["ssoSessionIdleTimeout"] == 600
    assert merged["sslRequired"] == "all"
    assert any("kept" in r or "left:" in r for r in report)


def test_merge_client_keeps_narrower_redirects(kc):
    desired = kc.admin_ui_client_representation(
        client_id="admin-ui",
        redirect_uris=["https://a.example/callback", "https://a.example/login", "https://b.example/callback"],
        web_origins=["https://a.example", "https://b.example"],
    )
    existing = {
        **desired,
        "directAccessGrantsEnabled": False,
        "redirectUris": ["https://a.example/callback"],
        "webOrigins": ["https://a.example"],
        "attributes": {"use.refresh.tokens": "true"},
    }
    merged, report = kc.merge_client_without_loosening(existing, desired)
    assert merged["redirectUris"] == ["https://a.example/callback"]
    assert merged["directAccessGrantsEnabled"] is False


def test_merge_realm_reviewer_seven_cases(kc):
    """P2-B: longer wait/window kept; revokeRefresh true kept; shorter token lifespans kept;
    idle below product re-check floor is raised; baseline repairs weaker realms."""
    desired = kc.realm_settings()
    # 1–2 already covered; harden like an admin
    existing = {
        **desired,
        "failureFactor": 10,
        "ssoSessionIdleTimeout": 600,  # shorter than baseline 1800, still ≥ re-check floor
        "maxFailureWaitSeconds": 3600,  # longer = stricter
        "maxDeltaTimeSeconds": 3600,
        "accessTokenLifespan": 60,  # shorter = stricter
        "revokeRefreshToken": True,  # true = stricter
        "ssoSessionMaxLifespan": 1800,  # shorter than baseline 36000
        "sslRequired": "all",
        "adminExtraField": "keep-me",
    }
    merged, report = kc.merge_realm_without_loosening(existing, desired)
    assert merged["failureFactor"] == 10
    assert merged["ssoSessionIdleTimeout"] == 600
    assert merged["maxFailureWaitSeconds"] == 3600
    assert merged["maxDeltaTimeSeconds"] == 3600
    assert merged["accessTokenLifespan"] == 60
    assert merged["revokeRefreshToken"] is True
    assert merged["ssoSessionMaxLifespan"] == 1800
    assert merged["sslRequired"] == "all"
    assert merged["adminExtraField"] == "keep-me"

    # Idle below console re-check minimum is raised (and reported).
    weak_idle = {**desired, "ssoSessionIdleTimeout": 60}
    merged2, report2 = kc.merge_realm_without_loosening(weak_idle, desired)
    assert merged2["ssoSessionIdleTimeout"] >= kc.SSO_RECHECK_SECONDS
    assert any("ssoSessionIdleTimeout" in r for r in report2)

    # Weaker-than-baseline realm is repaired toward baseline on each managed field.
    weak = {
        "failureFactor": 100,
        "maxFailureWaitSeconds": 60,
        "maxDeltaTimeSeconds": 60,
        "ssoSessionIdleTimeout": 60,
        "accessTokenLifespan": 3600,
        "revokeRefreshToken": False,
        "ssoSessionMaxLifespan": 86400,
        "sslRequired": "none",
        "bruteForceProtected": False,
        "permanentLockout": False,
    }
    repaired, _ = kc.merge_realm_without_loosening(weak, desired)
    assert repaired["failureFactor"] == desired["failureFactor"]
    assert repaired["maxFailureWaitSeconds"] == desired["maxFailureWaitSeconds"]
    assert repaired["maxDeltaTimeSeconds"] == desired["maxDeltaTimeSeconds"]
    assert repaired["ssoSessionIdleTimeout"] >= kc.SSO_RECHECK_SECONDS
    assert repaired["accessTokenLifespan"] == desired["accessTokenLifespan"]
    assert repaired["revokeRefreshToken"] == desired["revokeRefreshToken"]
    assert repaired["ssoSessionMaxLifespan"] == desired["ssoSessionMaxLifespan"]
    assert repaired["sslRequired"] == desired["sslRequired"]


# --- no password on a command line ---------------------------------------------------------

FIXTURE_PW = "fixture-master-password-never-an-argument"


@pytest.fixture()
def mod(kc):
    return kc


def _run_main(mod, monkeypatch, argv: list[str], env: dict[str, str]):
    """main() up to the first network call, which is replaced: returns (user, password) the
    script would log in with."""
    seen: dict = {}

    class _Stop(Exception):
        pass

    def fake_master_token(base, user, password):
        seen.update(user=user, password=password)
        raise _Stop

    for key in ("KEYCLOAK_MASTER_PASSWORD", "KEYCLOAK_ADMIN_PASSWORD", "KEYCLOAK_MASTER_USER", "KEYCLOAK_ADMIN", "KEYCLOAK_ADMIN_USER"):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(mod, "master_token", fake_master_token)
    monkeypatch.setattr(sys, "argv", ["keycloak_configure_ai_swg.py", *argv])
    with pytest.raises(_Stop):
        mod.main()
    return seen["user"], seen["password"]


@pytest.mark.parametrize("argv", [["--master-password", FIXTURE_PW], [f"--master-password={FIXTURE_PW}"]])
def test_password_argument_is_refused_without_echoing_it(mod, monkeypatch, capsys, argv):
    """Also when the environment has a password: the argument form itself is the leak."""
    monkeypatch.setenv("KEYCLOAK_ADMIN_PASSWORD", "fixture-env-password")
    monkeypatch.setattr(mod, "master_token", lambda *a: pytest.fail("logged in although the argument form was used"))
    monkeypatch.setattr(sys, "argv", ["keycloak_configure_ai_swg.py", *argv])
    with pytest.raises(SystemExit) as exc:
        mod.main()
    message = str(exc.value.code)
    out = capsys.readouterr()
    assert "refused" in message and "--master-password" in message
    assert FIXTURE_PW not in message and FIXTURE_PW not in out.out and FIXTURE_PW not in out.err


@pytest.mark.parametrize("argv", [["--master-pass", FIXTURE_PW], [f"--master-p={FIXTURE_PW}"], ["--master-passwd", FIXTURE_PW]])
def test_a_shortened_password_argument_is_refused_the_same_way(mod, monkeypatch, capsys, argv):
    """argparse would take `--master-pass X` as a prefix of an option, or report it as
    unrecognized with the value in the message. Neither: refused, value not echoed."""
    monkeypatch.setenv("KEYCLOAK_ADMIN_PASSWORD", "fixture-env-password")
    monkeypatch.setattr(mod, "master_token", lambda *a: pytest.fail("logged in with a shortened password argument"))
    monkeypatch.setattr(sys, "argv", ["keycloak_configure_ai_swg.py", *argv])
    with pytest.raises(SystemExit) as exc:
        mod.main()
    out = capsys.readouterr()
    assert "refused" in str(exc.value.code)
    assert FIXTURE_PW not in str(exc.value.code) and FIXTURE_PW not in out.out and FIXTURE_PW not in out.err


def test_password_comes_from_the_environment_keycloak_init_gets(mod, monkeypatch):
    """secrets/keycloak.env gives the job KEYCLOAK_ADMIN_PASSWORD and KEYCLOAK_ADMIN (the name
    Keycloak was started with): no argument is needed."""
    assert _run_main(mod, monkeypatch, [], {"KEYCLOAK_ADMIN_PASSWORD": FIXTURE_PW, "KEYCLOAK_ADMIN": "fixture-kc-admin"}) == (
        "fixture-kc-admin",
        FIXTURE_PW,
    )
    # The older names still win when a caller sets them.
    assert _run_main(
        mod, monkeypatch, [],
        {"KEYCLOAK_ADMIN_PASSWORD": "fixture-other", "KEYCLOAK_MASTER_PASSWORD": FIXTURE_PW,
         "KEYCLOAK_ADMIN": "fixture-kc-admin", "KEYCLOAK_MASTER_USER": "fixture-master"},
    ) == ("fixture-master", FIXTURE_PW)  # fmt: skip
    assert _run_main(mod, monkeypatch, [], {"KEYCLOAK_ADMIN_PASSWORD": FIXTURE_PW, "KEYCLOAK_ADMIN_USER": "fixture-user"})[0] == "fixture-user"
    assert _run_main(mod, monkeypatch, [], {"KEYCLOAK_ADMIN_PASSWORD": FIXTURE_PW})[0] == "admin"


def test_password_can_come_from_a_file(mod, monkeypatch, tmp_path):
    secret = tmp_path / "master-password"
    secret.write_text(FIXTURE_PW + "\n", encoding="utf-8")
    assert _run_main(mod, monkeypatch, ["--master-password-file", str(secret)], {"KEYCLOAK_ADMIN_PASSWORD": "fixture-env"})[1] == FIXTURE_PW


def test_no_password_anywhere_is_an_error(mod, monkeypatch, capsys):
    for key in ("KEYCLOAK_MASTER_PASSWORD", "KEYCLOAK_ADMIN_PASSWORD"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(mod, "master_token", lambda *a: pytest.fail("logged in without a password"))
    monkeypatch.setattr(sys, "argv", ["keycloak_configure_ai_swg.py"])
    with pytest.raises(SystemExit) as exc:
        mod.main()
    assert exc.value.code == 2
    assert "KEYCLOAK_ADMIN_PASSWORD" in capsys.readouterr().err
