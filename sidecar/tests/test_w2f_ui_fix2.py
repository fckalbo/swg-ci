"""W2-F Admin UI fix round 2 — regenerate throttle + atomic completion consume.

Fail on tip before the fix; pass after.
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import http_client_ip as client_ip_mod
from sidecar.app import main as app_main
from sidecar.app.totp_auth import totp_at
from sidecar.tests.fake_admin_users import PASSWORD, account, cookie_header, login, session_env

SECRET = "JBSWY3DPEHPK3PXP"
NGINX = "10.213.0.10"
BROWSER = "10.213.9.50"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", True)
    monkeypatch.setattr(config_mod, "ADMIN_UI_PROXY_HOSTS", NGINX, raising=False)
    e = session_env(
        monkeypatch,
        tmp_path,
        [
            account("karim", ["superadmin"], totp_secret=SECRET),
            account("noenroll", ["admin"]),
        ],
    )
    return e


@pytest.fixture
def delays(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    rec: list[float] = []
    from sidecar.app import login_throttle

    async def _fake_sleep(seconds: float) -> None:
        rec.append(seconds)

    monkeypatch.setattr(login_throttle, "_sleep", _fake_sleep)
    return rec


def test_regenerate_wrong_codes_hit_address_limit_then_good_code_is_429(env, delays) -> None:
    """30 wrong regenerate attempts then a good code → 429; shares the sign-in address counter."""
    with TestClient(app_main.app, client=(NGINX, 50000)) as client:
        st, sid = login(client, "karim", totp_code=totp_at(SECRET))
        assert st == 200 and sid
        hdr = {
            **cookie_header(sid),
            "X-Forwarded-For": BROWSER,
        }
        codes = []
        for i in range(30):
            # Distinct wrong digits so replay store does not short-circuit the throttle path.
            wrong = f"{(i % 9) + 1:06d}"
            if wrong == totp_at(SECRET) or wrong == totp_at(SECRET, when=time.time() + 30):
                wrong = "000000"
            r = client.post(
                "/api/auth/totp/regenerate-recovery-codes",
                json={"totp_code": wrong},
                headers=hdr,
            )
            codes.append(r.status_code)
        assert codes == [401] * 30, codes
        # Next attempt — even with a correct one-time code — must be refused.
        good = totp_at(SECRET, when=time.time() + 60)
        blocked = client.post(
            "/api/auth/totp/regenerate-recovery-codes",
            json={"totp_code": good},
            headers=hdr,
        )
        assert blocked.status_code == 429, blocked.text
        # Shared with sign-in: same address cannot password-login either.
        client.cookies.clear()
        login_blocked = client.post(
            "/api/auth/login",
            json={"username": "karim", "password": PASSWORD, "totp_code": good},
            headers={"X-Forwarded-For": BROWSER},
        )
        assert login_blocked.status_code == 429


def test_signin_failures_count_toward_regenerate_throttle(env, delays) -> None:
    """Wrong codes at sign-in fill the address window; regenerate then answers 429."""
    with TestClient(app_main.app, client=(NGINX, 50000)) as client:
        for i in range(30):
            client.cookies.clear()
            r = client.post(
                "/api/auth/login",
                json={"username": "karim", "password": "wrong-password-xx", "totp_code": "000000"},
                headers={"X-Forwarded-For": BROWSER},
            )
            assert r.status_code in (401, 429)
        # Sign in from another address so we have a session, then try regenerate from the sprayed one.
        st, sid = login(client, "karim", totp_code=totp_at(SECRET))
        assert st == 200 and sid
        # Re-bind client peer; regenerate carries the sprayed browser address.
        regen = client.post(
            "/api/auth/totp/regenerate-recovery-codes",
            json={"totp_code": totp_at(SECRET, when=time.time() + 30)},
            headers={**cookie_header(sid), "X-Forwarded-For": BROWSER},
        )
        assert regen.status_code == 429, regen.text


@pytest.mark.asyncio
async def test_complete_enrollment_consumes_token_atomically(env) -> None:
    """Two concurrent complete-enrollment calls: exactly one session (GETDEL)."""
    from httpx import ASGITransport, AsyncClient

    redis, users, audit, inbox = env
    transport = ASGITransport(app=app_main.app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/api/auth/login", json={"username": "noenroll", "password": PASSWORD})
        token = r.json()["enrollment_token"]
        enroll = await client.post("/api/auth/totp/enroll", json={"enrollment_token": token})
        secret = enroll.json()["secret"]
        confirm = await client.post(
            "/api/auth/totp/confirm-enrollment",
            json={"enrollment_token": token, "totp_code": totp_at(secret)},
        )
        assert confirm.status_code == 200
        completion = confirm.json()["completion_token"]

        async def _complete():
            return await client.post(
                "/api/auth/totp/complete-enrollment",
                json={"completion_token": completion},
            )

        r1, r2 = await asyncio.gather(_complete(), _complete())
        statuses = sorted([r1.status_code, r2.status_code])
        sids = [
            r1.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME),
            r2.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME),
        ]
        winners = [s for s in sids if s]
        assert statuses == [200, 401], statuses
        assert len(winners) == 1
