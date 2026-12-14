"""W2-E fix round 1, review P2-3: an SSO console session is re-checked with the IdP every 5 minutes.

The exchange keeps the IdP refresh token server-side (never in the browser). On the first request
after 300 s the sidecar refreshes it at the token endpoint. Refused (user disabled, IdP session
ended): the session ends. Roles changed: the session's roles follow. No console role left, or a
token for another subject: the session ends. IdP unreachable: 503 (fail closed, session kept),
retried at most every 30 s. The IdP is ``fake_oidc_idp`` (no network).
"""

from __future__ import annotations

import importlib
import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_session as session_mod
from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env
from sidecar.tests.fake_oidc_idp import access_token, fake_idp  # noqa: F401  (fixture)

CHECK = "/admin/auth-check"
GATE = "/api/auth/session-check"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fake_idp):
    e = session_env(monkeypatch, tmp_path, [account("localadmin", ["admin"])])
    wall = [time.time()]
    monkeypatch.setattr(session_mod, "_now", lambda: wall[0], raising=False)
    return e, fake_idp, wall


def _exchange(client: TestClient, *, refresh: str | None = "rt-initial", **claims) -> tuple[int, str | None, object]:
    body = {"access_token": access_token(**claims)}
    if refresh is not None:
        body["refresh_token"] = refresh
    client.cookies.clear()
    r = client.post("/api/auth/sso-session", json=body)
    sid = r.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)
    client.cookies.clear()
    return r.status_code, sid, r


def _get(client: TestClient, sid: str, path: str = CHECK):
    return client.get(path, headers=cookie_header(sid))


def test_recheck_interval_is_5_minutes() -> None:
    assert getattr(config_mod, "ADMIN_SSO_RECHECK_SECONDS", None) == 300


@pytest.mark.parametrize(("raw", "expected"), [("86400", 300), ("0", 30), ("120", 120)])
def test_recheck_interval_cannot_be_set_above_5_minutes(monkeypatch: pytest.MonkeyPatch, raw: str, expected: int) -> None:
    monkeypatch.setenv("ADMIN_SSO_RECHECK_SECONDS", raw)
    try:
        assert importlib.reload(config_mod).ADMIN_SSO_RECHECK_SECONDS == expected
    finally:
        monkeypatch.delenv("ADMIN_SSO_RECHECK_SECONDS", raising=False)
        importlib.reload(config_mod)


def test_refresh_token_is_never_returned_to_the_browser(env) -> None:
    (_redis, *_), idp, _wall = env
    with TestClient(app_main.app) as client:
        st, sid, r = _exchange(client)
    assert st == 200 and sid
    assert "rt-initial" not in r.text and "refresh" not in r.json()


def test_no_idp_call_within_5_minutes(env) -> None:
    _e, idp, wall = env
    with TestClient(app_main.app) as client:
        _st, sid, _r = _exchange(client)
        wall[0] += 299
        assert _get(client, sid).status_code == 200
    assert idp.refresh_calls == []


def test_after_5_minutes_one_refresh_then_quiet(env) -> None:
    _e, idp, wall = env
    with TestClient(app_main.app) as client:
        _st, sid, _r = _exchange(client)
        wall[0] += 301
        assert _get(client, sid).status_code == 200
        assert _get(client, sid).status_code == 200
        assert idp.refresh_calls == ["rt-initial"]
        wall[0] += 301
        assert _get(client, sid).status_code == 200
    # The rotated refresh token is the one used next.
    assert idp.refresh_calls == ["rt-initial", "rt-rotated-1"]


def test_idp_refusal_ends_the_session(env) -> None:
    (redis, *_), idp, wall = env
    with TestClient(app_main.app) as client:
        _st, sid, _r = _exchange(client)
        idp.mode = "refuse"
        wall[0] += 301
        assert _get(client, sid).status_code == 401
        idp.mode = "ok"
        assert _get(client, sid).status_code == 401
        assert _get(client, sid, GATE).status_code == 401
    assert f"{session_mod.SESSION_KEY_PREFIX}{sid}" not in redis.kv


def test_demoted_in_the_idp_role_follows(env) -> None:
    _e, idp, wall = env
    with TestClient(app_main.app) as client:
        _st, sid, _r = _exchange(client)
        assert _get(client, sid, GATE).status_code == 204
        idp.roles = ["auditor"]
        wall[0] += 301
        r = _get(client, sid)
        assert r.status_code == 200
        assert r.json()["roles"] == ["auditor"]
        assert _get(client, sid, GATE).status_code == 403, "Grafana closes for a demoted SSO operator"


def test_no_console_role_left_ends_the_session(env) -> None:
    _e, idp, wall = env
    with TestClient(app_main.app) as client:
        _st, sid, _r = _exchange(client)
        idp.roles = ["offline_access"]
        wall[0] += 301
        assert _get(client, sid).status_code == 401


def test_refreshed_token_for_another_subject_ends_the_session(env) -> None:
    _e, idp, wall = env
    with TestClient(app_main.app) as client:
        _st, sid, _r = _exchange(client)
        idp.sub = "someone-else"
        wall[0] += 301
        assert _get(client, sid).status_code == 401


def test_idp_outage_fails_closed_and_recovers(env) -> None:
    (redis, *_), idp, wall = env
    with TestClient(app_main.app) as client:
        _st, sid, _r = _exchange(client)
        idp.mode = "down"
        wall[0] += 301
        r = _get(client, sid)
        assert r.status_code == 503
        assert "identity provider" in r.json()["detail"].lower()
        assert _get(client, sid, GATE).status_code == 401  # Grafana gate stays shut
        calls = len(idp.refresh_calls)
        assert _get(client, sid).status_code == 503
        assert len(idp.refresh_calls) == calls, "no IdP call again within 30 s"
        assert f"{session_mod.SESSION_KEY_PREFIX}{sid}" in redis.kv, "the session is kept"
        idp.mode = "ok"
        wall[0] += 31
        assert _get(client, sid).status_code == 200


def test_local_sessions_never_call_the_idp(env) -> None:
    _e, idp, wall = env
    with TestClient(app_main.app) as client:
        st, sid = login(client, "localadmin")
        assert st == 200
        wall[0] += 3600
        assert _get(client, sid).status_code == 200
    assert idp.refresh_calls == []


def test_exchange_without_refresh_token_lives_at_most_5_minutes(env) -> None:
    (redis, *_), idp, wall = env
    with TestClient(app_main.app) as client:
        st, sid, r = _exchange(client, refresh=None)
        assert st == 200
        assert int(r.json()["expires_in"]) <= 300
        assert "max-age=" in (r.headers.get("set-cookie") or "").lower()
        assert redis.ttls[f"{session_mod.SESSION_KEY_PREFIX}{sid}"] <= 300
        wall[0] += 301
        assert _get(client, sid).status_code == 401


def test_record_keeps_the_refresh_token_server_side_only(env) -> None:
    (redis, *_), _idp, _wall = env
    with TestClient(app_main.app) as client:
        _st, sid, _r = _exchange(client)
    rec = json.loads(redis.kv[f"{session_mod.SESSION_KEY_PREFIX}{sid}"])
    assert rec["method"] == "sso"
    assert rec.get("sso_refresh_token") == "rt-initial"
