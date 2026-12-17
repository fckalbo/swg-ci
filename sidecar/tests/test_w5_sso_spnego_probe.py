"""W5-SSO round 2 P1: SPNEGO probe must prove Keycloak authenticated via Kerberos.

Failing-first: call the REAL ``_run_spnego_probe_against_keycloak`` (never monkeypatch it)
through ``httpx.MockTransport``. Green only on 302/303 to the registered admin-ui
``/callback`` with ``code=`` + matching ``state`` and no ``error=``.
Realm-root 200 for a garbage Negotiate token must stay not-ok (old false-green).
"""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_keycloak_kerberos as kerb_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

# Realm-import names (keycloak_configure_ai_swg.py): public client admin-ui + /callback.
_PROBE_CLIENT_ID = "admin-ui"
_PROBE_ORIGIN = "https://admin.example.test:8443"
_PROBE_REDIRECT_URI = f"{_PROBE_ORIGIN}/callback"

_FAKE_KEYTAB = b"\x05\x02" + b"\x00" * 64
_GARBAGE_NEGOTIATE = "Negotiate Z2FyYmFnZS10b2tlbi1ub3QtYS1yZWFsLXRpY2tldA=="


def _auth_path() -> str:
    return f"/realms/{config_mod.KEYCLOAK_REALM}/protocol/openid-connect/auth"


def _patch_probe_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", "http://keycloak:8080")
    monkeypatch.setattr(config_mod, "KEYCLOAK_REALM", "ai-swg")
    monkeypatch.setattr(config_mod, "OIDC_CLIENT_ID", _PROBE_CLIENT_ID)
    # raising=False: attribute lands with the probe fix; tests still pin the value.
    monkeypatch.setattr(config_mod, "ADMIN_UI_ORIGIN", _PROBE_ORIGIN, raising=False)
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "http://idp.corp.example:8090/realms/ai-swg")


# Capture before any test patches kerb_mod.httpx.AsyncClient (same object as httpx.AsyncClient).
_REAL_ASYNC_CLIENT = httpx.AsyncClient


def _install_mock_transport(monkeypatch: pytest.MonkeyPatch, handler):
    """Force every AsyncClient in the kerberos module onto this MockTransport."""
    transport = httpx.MockTransport(handler)

    def _factory(*args, **kwargs):
        kwargs["transport"] = transport
        kwargs["follow_redirects"] = False
        return _REAL_ASYNC_CLIENT(*args, **kwargs)

    monkeypatch.setattr(kerb_mod.httpx, "AsyncClient", _factory)
    return transport


@pytest.fixture
def probe_box(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _audit_setup(monkeypatch)
    _patch_probe_config(monkeypatch)
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_ID", "ai-swg-directory")
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET", "kc-directory-not-a-real-secret")
    import os

    kdir = tmp_path / "kerberos"
    kdir.mkdir()
    # mkdir(2) drops the setgid bit and applies umask: chmod so custody is really safe
    # (dir 2750). A faulty dir would keep Windows login not_working by design.
    os.chmod(kdir, 0o2750)
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_GID", os.getgid())
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_DIR", str(kdir))
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_IDP_KEYTAB_PATH", str(kdir / "idp.keytab"))
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_KEYTAB_CONTAINER_PATH", "/opt/keycloak/conf/kerberos/idp.keytab")
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda _name: None)
    (kdir / "idp.keytab").write_bytes(_FAKE_KEYTAB)
    (kdir / "idp.keytab").chmod(0o640)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], sub="root")
    with TestClient(app_main.app, raise_server_exceptions=False) as client:
        yield {
            "client": client,
            "sa": {"Authorization": f"Bearer {tok}"},
            "redis": redis,
            "kdir": kdir,
        }


def _run_probe(authorization: str = _GARBAGE_NEGOTIATE) -> dict:
    return asyncio.run(kerb_mod._run_spnego_probe_against_keycloak(authorization=authorization))


# --- Unit cases against the REAL probe + MockTransport ---


def test_spnego_probe_false_green_realm_root_200_is_not_ok(monkeypatch: pytest.MonkeyPatch):
    """Old defect: realm-root GET returning 200 for garbage Negotiate must not green."""
    _patch_probe_config(monkeypatch)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        # Mimic the old probe target: realm root is a public 200.
        if request.url.path.rstrip("/").endswith(f"/realms/{config_mod.KEYCLOAK_REALM}"):
            return httpx.Response(200, text="<html>realm</html>")
        # Even if the new auth URL is hit, answer login form 200 (password fallback).
        if request.url.path.endswith("/protocol/openid-connect/auth"):
            return httpx.Response(200, text="<html>login form</html>")
        return httpx.Response(404, text="missing")

    _install_mock_transport(monkeypatch, handler)
    result = _run_probe(_GARBAGE_NEGOTIATE)
    assert result["ok"] is False
    assert result["detail"] in {"login_form", "password_fallback", "probe_http_200"}
    # Must not have greened on a realm-root 200.
    assert "spnego_ok" not in str(result.get("detail") or "")


def test_spnego_probe_login_form_200_is_not_ok(monkeypatch: pytest.MonkeyPatch):
    _patch_probe_config(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith(_auth_path()) or _auth_path() in request.url.path
        return httpx.Response(200, text="<html>login form</html>")

    _install_mock_transport(monkeypatch, handler)
    result = _run_probe()
    assert result["ok"] is False
    assert result["detail"] in {"login_form", "password_fallback", "probe_http_200"}


def test_spnego_probe_401_negotiate_refused_is_not_ok(monkeypatch: pytest.MonkeyPatch):
    _patch_probe_config(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, headers={"WWW-Authenticate": "Negotiate"}, text="refused")

    _install_mock_transport(monkeypatch, handler)
    result = _run_probe()
    assert result["ok"] is False
    assert result["detail"] in {"negotiate_rejected", "ticket_refused"}


def test_spnego_probe_redirect_with_error_is_not_ok(monkeypatch: pytest.MonkeyPatch):
    _patch_probe_config(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        qs = parse_qs(urlparse(str(request.url)).query)
        state = (qs.get("state") or [""])[0]
        loc = f"{_PROBE_REDIRECT_URI}?error=access_denied&state={state}"
        return httpx.Response(302, headers={"Location": loc})

    _install_mock_transport(monkeypatch, handler)
    result = _run_probe()
    assert result["ok"] is False
    assert "error" in str(result["detail"])


def test_spnego_probe_wrong_or_missing_state_is_not_ok(monkeypatch: pytest.MonkeyPatch):
    _patch_probe_config(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        # Deliberately wrong state; include a fake code that must never be logged.
        loc = f"{_PROBE_REDIRECT_URI}?code=NEVER_LOG_THIS_CODE&state=wrong-state"
        return httpx.Response(302, headers={"Location": loc})

    _install_mock_transport(monkeypatch, handler)
    result = _run_probe()
    assert result["ok"] is False
    assert result["detail"] in {"state_mismatch", "missing_state", "wrong_state"}
    assert "NEVER_LOG_THIS_CODE" not in str(result)


def test_spnego_probe_other_host_or_path_is_not_ok(monkeypatch: pytest.MonkeyPatch):
    _patch_probe_config(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        qs = parse_qs(urlparse(str(request.url)).query)
        state = (qs.get("state") or [""])[0]
        loc = f"https://evil.example/callback?code=NEVER_LOG&state={state}"
        return httpx.Response(302, headers={"Location": loc})

    _install_mock_transport(monkeypatch, handler)
    result = _run_probe()
    assert result["ok"] is False
    assert result["detail"] in {"redirect_uri_mismatch", "wrong_redirect", "other_host_or_path"}


@pytest.mark.parametrize(
    "loc_prefix",
    [
        f"{_PROBE_ORIGIN}/callbackX",  # prefix of the registered callback, other path
        f"{_PROBE_ORIGIN}/callback.evil.example/x",
        f"{_PROBE_ORIGIN}/callback/extra",
        "https://admin.example.test:9443/callback",  # same host, other port
        "http://admin.example.test:8443/callback",  # other scheme
    ],
)
def test_spnego_probe_callback_must_match_exactly(monkeypatch: pytest.MonkeyPatch, loc_prefix: str):
    """CTO review: a prefix match let "<origin>/callbackX" green the probe."""
    _patch_probe_config(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        state = (parse_qs(urlparse(str(request.url)).query).get("state") or [""])[0]
        return httpx.Response(302, headers={"Location": f"{loc_prefix}?code=NEVER_LOG&state={state}"})

    _install_mock_transport(monkeypatch, handler)
    result = _run_probe()
    assert result == {"ok": False, "detail": "redirect_uri_mismatch"}


def test_spnego_probe_redirect_uri_is_the_one_the_realm_registers():
    """The probe's redirect_uri must be registered on the admin-ui client, or Keycloak refuses every
    probe and Windows login can never turn green. Both sides read ADMIN_UI_ORIGIN: keycloak-init
    (realm import) and the sidecars must get the same value in every layout."""
    import re

    import yaml

    class _ComposeLoader(yaml.SafeLoader):
        """Compose's !override / !reset merge tags: keep the value, drop the tag."""

    for tag in ("!override", "!reset"):
        _ComposeLoader.add_constructor(
            tag,
            lambda loader, node: loader.construct_sequence(node)
            if isinstance(node, yaml.SequenceNode)
            else loader.construct_mapping(node)
            if isinstance(node, yaml.MappingNode)
            else loader.construct_scalar(node),
        )

    root = Path(__file__).resolve().parents[2]
    for rel in ("docker-compose.yml", "compose/admin-ui-https.yml"):
        doc = yaml.load((root / rel).read_text(encoding="utf-8"), Loader=_ComposeLoader)  # noqa: S506 - SafeLoader subclass
        services = doc.get("services", {})

        def origin(name: str) -> str | None:
            env = (services.get(name) or {}).get("environment") or []
            vals = [e.split("=", 1)[1] for e in env if isinstance(e, str) and e.startswith("ADMIN_UI_ORIGIN=")]
            return vals[0] if vals else None

        init = origin("keycloak-init")
        assert init, f"{rel}: keycloak-init must set ADMIN_UI_ORIGIN"
        for svc in ("sidecar-a", "sidecar-b"):
            assert origin(svc) == init, f"{rel}: {svc} ADMIN_UI_ORIGIN {origin(svc)!r} != keycloak-init {init!r}"
        assert not re.search(r"192\.168\.122\.", init), f"{rel}: no lab address in the product origin"


def test_spnego_probe_transport_error_is_not_ok(monkeypatch: pytest.MonkeyPatch):
    _patch_probe_config(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    _install_mock_transport(monkeypatch, handler)
    result = _run_probe()
    assert result["ok"] is False
    assert result["detail"] in {"keycloak_unreachable", "transport_error"}


def test_spnego_probe_302_code_matching_state_is_ok(monkeypatch: pytest.MonkeyPatch):
    _patch_probe_config(monkeypatch)
    captured_state: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert _auth_path() in request.url.path
        qs = parse_qs(urlparse(str(request.url)).query)
        assert (qs.get("response_type") or [""])[0] == "code"
        assert (qs.get("client_id") or [""])[0] == _PROBE_CLIENT_ID
        assert (qs.get("redirect_uri") or [""])[0] == _PROBE_REDIRECT_URI
        assert request.headers.get("authorization", "").lower().startswith("negotiate ")
        assert "cookie" not in {k.lower() for k in request.headers.keys()}
        state = (qs.get("state") or [""])[0]
        assert state
        captured_state.append(state)
        # Success: Keycloak authenticated the user; redirect carries code + state.
        loc = f"{_PROBE_REDIRECT_URI}?code=NEVER_STORE_OR_LOG_ME&state={state}&session_state=x"
        return httpx.Response(302, headers={"Location": loc})

    _install_mock_transport(monkeypatch, handler)
    result = _run_probe("Negotiate dGVzdC1yZWFsLWxvb2tpbmctdG9rZW4=")
    assert result["ok"] is True
    assert result["detail"] == "spnego_ok"
    assert captured_state
    assert "NEVER_STORE_OR_LOG_ME" not in str(result)
    assert "code=" not in str(result)


# --- Endpoint goes through the real probe with MockTransport ---


def test_spnego_probe_endpoint_real_probe_garbage_stays_not_ok_then_ok(probe_box, monkeypatch):
    client, headers = probe_box["client"], probe_box["sa"]
    asyncio.run(
        kerb_mod._store_kerberos_config_meta(
            {
                "configured": True,
                "server_principal": "HTTP/idp.corp.example@CORP.EXAMPLE",
                "kerberos_realm": "CORP.EXAMPLE",
                "keytab_path": "/opt/keycloak/conf/kerberos/idp.keytab",
                "spnego_requirement": "ALTERNATIVE",
            }
        )
    )

    def garbage_handler(request: httpx.Request) -> httpx.Response:
        # Old false-green shape: public 200 (login form / realm page).
        return httpx.Response(200, text="<html>ok</html>")

    _install_mock_transport(monkeypatch, garbage_handler)
    bad = client.post(
        "/admin/identity/kerberos/spnego-probe",
        headers=headers,
        json={"negotiate": "Z2FyYmFnZS1nYXJiYWdl"},
    )
    assert bad.status_code == 200, bad.text[:400]
    assert bad.json()["ok"] is False
    status = client.get("/admin/identity/kerberos", headers=headers).json()
    assert (status.get("last_probe") or {}).get("ok") is not True
    assert status["windows_login_status"] == "not_working"

    def ok_handler(request: httpx.Request) -> httpx.Response:
        qs = parse_qs(urlparse(str(request.url)).query)
        state = (qs.get("state") or [""])[0]
        loc = f"{_PROBE_REDIRECT_URI}?code=NEVER_LOG&state={state}"
        return httpx.Response(303, headers={"Location": loc})

    _install_mock_transport(monkeypatch, ok_handler)
    good = client.post(
        "/admin/identity/kerberos/spnego-probe",
        headers=headers,
        json={"negotiate": "dGVzdA=="},
    )
    assert good.status_code == 200, good.text[:400]
    body = good.json()
    assert body["ok"] is True, body
    assert "NEVER_LOG" not in str(body)
    status2 = client.get("/admin/identity/kerberos", headers=headers).json()
    assert status2["last_probe"]["ok"] is True
    assert status2["windows_login_status"] == "working"
    assert "NEVER_LOG" not in str(status2)
