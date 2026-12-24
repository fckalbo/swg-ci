"""W9-4 round 2: the brokered session cap (CTO Q2), with Keycloak logout and its failure mode.

Failing first on 6c46734a. Design: docs/design/w9-4-idp-broker.md §6, threat model T11.

Pinned:
  * ``config.parse_sso_broker_max_age``: default 3600, floor 300, ceiling 28800.
  * A brokered console session (token claim ``identity_provider``) ends at the cap. On every request,
    not only at the re-check, the console session is deleted first, then our Keycloak SSO session is
    logged out (POST .../protocol/openid-connect/logout, client_id + the session's refresh token).
    LDAP / Keycloak-local SSO sessions are not capped.
  * Fail closed: when that logout fails, the session still ends, and a brokered token whose
    ``auth_time`` is missing or older than the cap is refused at ``/api/auth/sso-session``. So a token
    minted from the surviving Keycloak SSO session cannot open a new console session.

Seams: one clock, ``admin_session._now`` (session age and ``auth_time`` age); Keycloak calls through
``auth.urlrequest`` (as ``refresh_oidc_tokens``).
"""

from __future__ import annotations

import json
import time
from types import SimpleNamespace
from urllib.error import URLError
from urllib.parse import parse_qs

import jwt
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_session as session_mod
from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app.identity import console_role_map as crm
from sidecar.tests.fake_admin_users import account, cookie_header, session_env
from sidecar.tests.fake_oidc_idp import (
    CLIENT_ID,
    IDP_KEY_PEM,
    JWKS_URL,
    KID,
    SUB,
    TOKEN_URL,
    _Resp,
    access_token,
    fake_idp,  # noqa: F401
)

ALIAS = "corp"
CAP = 3600
LOGOUT_URL = TOKEN_URL.rsplit("/token", 1)[0] + "/logout"


def _token(*, auth_time: float | None, brokered: bool, sub: str = SUB) -> str:
    raw = access_token(roles=["offline_access"], sub=sub)
    claims = jwt.decode(raw, options={"verify_signature": False})
    if brokered:
        claims["identity_provider"] = ALIAS
        claims["idp_groups"] = ["analysts"]
    else:
        claims["groups"] = ["LDAP-Auditors"]
    if auth_time is not None:
        claims["auth_time"] = int(auth_time)
    out = jwt.encode(claims, IDP_KEY_PEM, algorithm="RS256", headers={"kid": KID})
    return out.decode() if isinstance(out, bytes) else out


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path, fake_idp):  # noqa: F811
    redis, *_rest = session_env(monkeypatch, tmp_path, [account("localadmin", ["admin"])])
    wall = [time.time()]
    monkeypatch.setattr(session_mod, "_now", lambda: wall[0], raising=False)
    monkeypatch.setattr(config_mod, "ADMIN_SSO_BROKER_MAX_AGE_SECONDS", CAP, raising=False)

    async def _enabled(_tenant: str, alias: str) -> bool:
        return alias == ALIAS

    monkeypatch.setattr(crm, "broker_provider_enabled", _enabled, raising=False)

    # R3c: a provider row names the configured provider (seam backed by the broker store).
    async def _configured_alias(_tenant: str) -> str | None:
        return ALIAS

    monkeypatch.setattr(crm, "broker_configured_alias", _configured_alias, raising=False)
    st = SimpleNamespace(
        auth_time=wall[0], logout_mode="ok", logout_calls=[], n=0, redis=redis, watch_sid=None, alive_at_logout=[]
    )

    def urlopen(req, timeout=None):
        url = req.full_url
        if url == JWKS_URL:
            return _Resp(json.dumps(fake_idp.jwks).encode())
        form = parse_qs((req.data or b"").decode())
        if url == TOKEN_URL:
            rt = form["refresh_token"][0]
            brokered = rt.startswith("rt-b")
            st.n += 1
            out = {
                "access_token": _token(auth_time=st.auth_time, brokered=brokered),
                "refresh_token": f"{rt.split('~')[0]}~{st.n}",
                "expires_in": 300,
                "token_type": "Bearer",
            }
            return _Resp(json.dumps(out).encode())
        if url == LOGOUT_URL:
            st.logout_calls.append(form)
            if st.watch_sid:
                # Ruling R2d (review A P3): the console session must already be gone when the logout starts.
                st.alive_at_logout.append(f"{session_mod.SESSION_KEY_PREFIX}{st.watch_sid}" in st.redis.kv)
            if st.logout_mode == "slow":
                time.sleep(0.3)
                raise TimeoutError("logout timed out (stub)")
            if st.logout_mode == "fail":
                raise URLError("keycloak unreachable (stub)")
            return _Resp(b"")
        raise URLError(f"unexpected URL in test: {url}")

    monkeypatch.setattr(
        auth_mod, "urlrequest", SimpleNamespace(Request=auth_mod.urlrequest.Request, urlopen=urlopen)
    )
    return st, wall


def _seed_mappings() -> None:
    """In the test body (not the fixture), so the missing ``provider`` argument shows as a failure."""
    import asyncio

    asyncio.run(
        crm.upsert_mapping(
            tenant_id="global", group="analysts", role="soc_analyst", actor="root", confirm_superadmin=False, provider=ALIAS
        )
    )
    asyncio.run(
        crm.upsert_mapping(tenant_id="global", group="LDAP-Auditors", role="auditor", actor="root", confirm_superadmin=False)
    )


def _exchange(client: TestClient, token: str, refresh: str):
    client.cookies.clear()
    r = client.post("/api/auth/sso-session", json={"access_token": token, "refresh_token": refresh})
    sid = r.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)
    client.cookies.clear()
    return r, sid


def test_cap_setting_default_floor_and_ceiling() -> None:
    parse = config_mod.parse_sso_broker_max_age
    assert parse(None) == 3600
    assert parse("") == 3600
    assert parse("junk") == 3600
    assert parse("1800") == 1800
    assert parse("100") == 300
    assert parse("99999") == 28800


def test_brokered_session_ends_at_the_cap_with_keycloak_logout_ldap_does_not(env) -> None:
    st, wall = env
    _seed_mappings()
    with TestClient(app_main.app) as client:
        rb, sid_b = _exchange(client, _token(auth_time=wall[0], brokered=True), "rt-b")
        assert rb.status_code == 200 and sid_b, rb.text[:300]
        rl, sid_l = _exchange(client, _token(auth_time=wall[0], brokered=False), "rt-l")
        assert rl.status_code == 200 and sid_l, rl.text[:300]

        wall[0] += CAP - 1
        ok = client.get("/admin/auth-check", headers=cookie_header(sid_b))
        assert ok.status_code == 200, ok.text[:300]
        assert "soc_analyst" in (ok.json().get("roles") or [])

        wall[0] += 2
        gone = client.get("/admin/auth-check", headers=cookie_header(sid_b))
        assert gone.status_code == 401, gone.text[:300]
        assert st.logout_calls, "the Keycloak SSO session must be logged out at the cap"
        last = st.logout_calls[-1]
        assert last.get("client_id") == [CLIENT_ID]
        assert last["refresh_token"][0].startswith("rt-b")

        still = client.get("/admin/auth-check", headers=cookie_header(sid_l))
        assert still.status_code == 200, "LDAP / Keycloak-local SSO sessions are not capped"


def test_failed_logout_still_ends_the_session_and_old_sso_cannot_mint_a_new_one(env) -> None:
    st, wall = env
    _seed_mappings()
    st.logout_mode = "fail"
    original_auth_time = wall[0]
    with TestClient(app_main.app) as client:
        rb, sid_b = _exchange(client, _token(auth_time=original_auth_time, brokered=True), "rt-b")
        assert rb.status_code == 200 and sid_b, rb.text[:300]
        wall[0] += CAP + 1
        gone = client.get("/admin/auth-check", headers=cookie_header(sid_b))
        assert gone.status_code == 401, gone.text[:300]
        assert st.logout_calls, "the logout must have been attempted"

        # Keycloak's SSO session survived the failed logout: a silent re-login mints a token that keeps
        # the original auth_time. It must not open a console session.
        again, sid2 = _exchange(client, _token(auth_time=original_auth_time, brokered=True), "rt-b2")
        assert again.status_code in (401, 403), again.text[:300]
        assert sid2 is None

        # A real new sign-in at the customer's provider (fresh auth_time) works.
        fresh, sid3 = _exchange(client, _token(auth_time=wall[0], brokered=True), "rt-b3")
        assert fresh.status_code == 200 and sid3, fresh.text[:300]


@pytest.mark.parametrize("age", [None, CAP + 1])
def test_brokered_token_without_or_with_old_auth_time_is_refused(env, age) -> None:
    _st, wall = env
    _seed_mappings()
    auth_time = None if age is None else wall[0] - age
    with TestClient(app_main.app) as client:
        r, sid = _exchange(client, _token(auth_time=auth_time, brokered=True), "rt-b")
        assert r.status_code in (401, 403), (age, r.status_code, r.text[:300])
        assert sid is None
        ok, sid_ok = _exchange(client, _token(auth_time=wall[0] - 10, brokered=True), "rt-b-ok")
        assert ok.status_code == 200 and sid_ok, ok.text[:300]


@pytest.mark.parametrize("mode", ["ok", "fail", "slow"])
def test_console_session_is_deleted_before_the_logout_is_attempted(env, mode) -> None:
    """§6 order: delete the console session first, then try Keycloak's logout. A slow or failing
    logout can never keep the session alive, even for the request that hits the cap."""
    st, wall = env
    _seed_mappings()
    st.logout_mode = mode
    with TestClient(app_main.app) as client:
        rb, sid_b = _exchange(client, _token(auth_time=wall[0], brokered=True), "rt-b")
        assert rb.status_code == 200 and sid_b, rb.text[:300]
        st.watch_sid = sid_b
        wall[0] += CAP + 1
        gone = client.get("/admin/auth-check", headers=cookie_header(sid_b))
        assert gone.status_code == 401, gone.text[:300]
        assert st.alive_at_logout == [False], (mode, st.alive_at_logout)
        assert f"{session_mod.SESSION_KEY_PREFIX}{sid_b}" not in st.redis.kv
