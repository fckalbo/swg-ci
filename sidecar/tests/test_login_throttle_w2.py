"""W2-E F-035 / F-094: console sign-in throttling stops spraying without locking anyone out.

- per client address: 30 failures in 15 min give 429 to that address only;
- per account: from 10 failures in 15 min each attempt waits 1 s, 2 s, 4 s ... (cap 30 s), but the
  right password still signs in: a stranger cannot lock an admin out;
- global: more than 200 failures in 5 min across accounts opens one inbox alert;
- the client address is the browser address that the Admin UI nginx puts last in
  X-Forwarded-For (never a header the browser can choose).

The sidecar sees the Admin UI nginx as its TCP peer (``10.213.0.10`` here) and the browser in
X-Forwarded-For. Addresses are strings in-process; no network is created.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import http_client_ip as client_ip_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_admin_users import PASSWORD, WRONG, account, parallel, session_env

NGINX = "10.213.0.10"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    e = session_env(
        monkeypatch,
        tmp_path,
        [account("admin", ["superadmin"]), account("alice", ["admin"]), account("bob", ["admin"])],
    )
    # The Admin UI nginx as a literal address: no DNS in tests.
    monkeypatch.setattr(config_mod, "ADMIN_UI_PROXY_HOSTS", NGINX, raising=False)
    return e


@pytest.fixture
def delays(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Record the per-account waits instead of sleeping."""
    rec: list[float] = []
    try:
        from sidecar.app import login_throttle
    except ImportError:  # before the fix there is no throttle module, so nothing is ever delayed
        return rec

    async def _fake_sleep(seconds: float) -> None:
        rec.append(seconds)

    monkeypatch.setattr(login_throttle, "_sleep", _fake_sleep)
    return rec


def _login(client: TestClient, user: str, pw: str, browser: str):
    client.cookies.clear()
    r = client.post(
        "/api/auth/login",
        json={"username": user, "password": pw},
        headers={"X-Forwarded-For": browser},
    )
    client.cookies.clear()
    return r.status_code


def test_spray_across_50_usernames_hits_the_address_limit(env, delays) -> None:
    with TestClient(app_main.app, client=(NGINX, 50000)) as client:
        codes = [_login(client, f"user{i:02d}", WRONG, "10.213.5.66") for i in range(50)]
        other_wrong = _login(client, "user99", WRONG, "10.213.5.77")
        other_right = _login(client, "alice", PASSWORD, "10.213.5.77")
    assert codes[:30] == [401] * 30
    assert codes[30:] == [429] * 20, "the spraying address must be refused after 30 failures"
    assert other_wrong == 401, "another address is not affected"
    assert other_right == 200


def test_eleven_failures_on_one_account_slow_it_down_without_lock(env, delays) -> None:
    with TestClient(app_main.app, client=(NGINX, 50000)) as client:
        codes = [_login(client, "admin", WRONG, f"10.213.6.{i + 1}") for i in range(11)]
        real_admin = _login(client, "admin", PASSWORD, "10.213.1.5")
    assert codes == [401] * 11, "no 429: the account is not locked"
    assert real_admin == 200, "the real admin still signs in"
    assert delays == [1, 2], "11th attempt waits 1 s, the next one 2 s"


def test_account_delay_is_progressive_and_capped(env, delays) -> None:
    with TestClient(app_main.app, client=(NGINX, 50000)) as client:
        for i in range(20):
            _login(client, "admin", WRONG, f"10.213.7.{i + 1}")
        assert _login(client, "admin", PASSWORD, "10.213.1.5") == 200
        # A success clears the account counter: the next attempt is not delayed.
        n = len(delays)
        assert _login(client, "admin", PASSWORD, "10.213.1.5") == 200
    assert delays[:10] == [1, 2, 4, 8, 16, 30, 30, 30, 30, 30]
    assert len(delays) == n


def test_two_admins_behind_one_address_not_locked_out_by_a_third(env, delays) -> None:
    """F-094: one office address, two admins signing in often, a third mistyping on alice's account."""
    office = "10.213.8.1"
    with TestClient(app_main.app, client=(NGINX, 50000)) as client:
        ok = [_login(client, u, PASSWORD, office) for _ in range(6) for u in ("alice", "bob")]
        third = [_login(client, "alice", WRONG, office) for _ in range(11)]
        alice = _login(client, "alice", PASSWORD, office)
        bob = _login(client, "bob", PASSWORD, office)
    assert ok == [200] * 12, "successful sign-ins are never counted"
    assert 429 not in third
    assert alice == 200
    assert bob == 200


def test_spray_over_200_failures_in_5_minutes_raises_one_inbox_alert(env, delays) -> None:
    inbox = env[3]
    with TestClient(app_main.app, client=(NGINX, 50000)) as client:
        for i in range(205):
            # 21 addresses x <= 10 failures: no address limit, many accounts.
            _login(client, f"ghost{i:03d}", WRONG, f"10.213.9.{i % 21 + 1}")
    rows = [r for r in inbox.rows.values() if r.get("name") == "auth.login_spray"]
    assert len(rows) == 1
    assert rows[0]["upserts"] == 1, "one alert per window, not one per failure"
    assert rows[0]["severity"] in ("warning", "critical")


def test_xff_from_a_peer_that_is_not_the_admin_ui_is_ignored(env, delays) -> None:
    """A caller that is not the Admin UI nginx cannot pick its address with X-Forwarded-For."""
    with TestClient(app_main.app, client=("10.213.0.99", 50000)) as client:
        codes = [_login(client, f"user{i:02d}", WRONG, f"10.213.10.{i + 1}") for i in range(31)]
    assert codes[-1] == 429


def test_envoy_header_through_the_admin_ui_is_ignored(env, delays) -> None:
    """nginx passes x-envoy-external-address through unchanged: it must not choose the address."""
    with TestClient(app_main.app, client=(NGINX, 50000)) as client:
        codes = []
        for i in range(31):
            client.cookies.clear()
            r = client.post(
                "/api/auth/login",
                json={"username": f"user{i:02d}", "password": WRONG},
                headers={"X-Forwarded-For": "10.213.11.1", "x-envoy-external-address": f"10.213.12.{i + 1}"},
            )
            codes.append(r.status_code)
    assert codes[-1] == 429


def test_default_trusts_the_admin_ui_service_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """Shipped default: the compose service ``admin-ui`` (Docker DNS) supplies the browser address."""
    import asyncio

    assert "admin-ui" in [h.strip() for h in getattr(config_mod, "ADMIN_UI_PROXY_HOSTS", "").split(",")]
    resolve = getattr(client_ip_mod, "console_client_ip", None)
    assert resolve is not None, "http_client_ip.console_client_ip is missing"
    monkeypatch.setattr(client_ip_mod, "_console_proxy_cache", {}, raising=False)
    monkeypatch.setattr(
        client_ip_mod,
        "_resolve_trusted_peer",
        lambda host: {NGINX} if host == "admin-ui" else set(),
    )
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    req = SimpleNamespace(
        client=SimpleNamespace(host=NGINX),
        headers={"x-forwarded-for": "203.0.113.9, 10.213.13.4"},
    )
    assert asyncio.run(resolve(req)) == "10.213.13.4"
    other = SimpleNamespace(client=SimpleNamespace(host="10.213.0.99"), headers=req.headers)
    assert asyncio.run(resolve(other)) == "10.213.0.99"


def test_redis_down_fails_closed_with_503(env, delays, monkeypatch: pytest.MonkeyPatch) -> None:
    redis = env[0]

    async def _boom(*_a, **_k):
        raise ConnectionError("redis down")

    with TestClient(app_main.app, client=(NGINX, 50000)) as client:
        monkeypatch.setattr(redis, "get", _boom)
        monkeypatch.setattr(redis, "eval", _boom)
        assert _login(client, "alice", PASSWORD, "10.213.1.5") == 503


# --- Fix round 1, review P1-1: the limits hold for attempts sent in parallel -----------------


@pytest.fixture
def checks(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Count real password checks (bcrypt) done by the sign-in route."""
    from sidecar.app.routers import auth as auth_router

    seen: list[str] = []
    real = auth_router.check_password

    async def _counting(secret: str, password_hash: str) -> bool:
        seen.append("check")
        return await real(secret, password_hash)

    monkeypatch.setattr(auth_router, "check_password", _counting)
    return seen


@pytest.fixture
def many_accounts(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    e = session_env(monkeypatch, tmp_path, [account(f"user{i:03d}", ["auditor"]) for i in range(60)])
    monkeypatch.setattr(config_mod, "ADMIN_UI_PROXY_HOSTS", NGINX, raising=False)
    return e


def test_parallel_spray_from_one_address_gets_30_password_checks(many_accounts, delays, checks) -> None:
    """60 wrong sign-ins in flight together from one address: 30 are checked, 30 refused (429)."""
    with TestClient(app_main.app, client=(NGINX, 50000)) as client:
        codes = parallel(
            [
                (lambda i=i: client.post(
                    "/api/auth/login",
                    json={"username": f"user{i:03d}", "password": WRONG},
                    headers={"X-Forwarded-For": "10.213.5.66"},
                ).status_code)
                for i in range(60)
            ]
        )
    assert len(checks) <= 30, f"{len(checks)} password checks for one address, limit 30"
    assert sorted(codes) == [401] * 30 + [429] * 30


def test_parallel_attempts_on_one_account_each_get_their_delay(env, delays) -> None:
    """40 wrong sign-ins on one account in flight together: attempts 11..40 are each delayed."""
    from sidecar.app.login_throttle import account_delay_seconds

    with TestClient(app_main.app, client=(NGINX, 50000)) as client:
        codes = parallel(
            [
                (lambda i=i: client.post(
                    "/api/auth/login",
                    json={"username": "admin", "password": WRONG},
                    headers={"X-Forwarded-For": f"10.213.14.{i + 1}"},
                ).status_code)
                for i in range(40)
            ]
        )
    assert codes == [401] * 40
    assert sorted(delays) == sorted(account_delay_seconds(k) for k in range(10, 40))


def test_successes_are_refunded_from_the_address_count(env, delays) -> None:
    """35 good sign-ins from one office address, then a typo: 401, not 429 (F-094)."""
    with TestClient(app_main.app, client=(NGINX, 50000)) as client:
        ok = [_login(client, "alice", PASSWORD, "10.213.15.1") for _ in range(35)]
        typo = _login(client, "alice", WRONG, "10.213.15.1")
    assert ok == [200] * 35
    assert typo == 401


def test_retry_after_is_what_is_left_of_the_window(env, delays) -> None:
    """Review P4-1: Retry-After is the remaining window, not a fixed 900."""
    redis = env[0]
    with TestClient(app_main.app, client=(NGINX, 50000)) as client:
        for i in range(30):
            _login(client, f"user{i:02d}", WRONG, "10.213.16.1")
        key = next(k for k in redis.kv if k.startswith("swg:login_fail:addr:") and k.endswith("10.213.16.1"))
        redis.ttls[key] = 321
        client.cookies.clear()
        r = client.post(
            "/api/auth/login",
            json={"username": "nobody", "password": WRONG},
            headers={"X-Forwarded-For": "10.213.16.1"},
        )
    assert r.status_code == 429
    assert r.headers.get("retry-after") == "321"


def test_unknown_user_costs_one_password_check(env, delays, checks) -> None:
    """Review P4-5: an unknown name is checked against a dummy hash (no timing oracle)."""
    with TestClient(app_main.app, client=(NGINX, 50000)) as client:
        assert _login(client, "no-such-user", WRONG, "10.213.17.1") == 401
    assert len(checks) == 1
