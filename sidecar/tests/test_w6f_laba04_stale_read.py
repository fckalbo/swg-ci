"""LABA-04 (Lab A S42) and LABA-03 (S41): Health and the bell stay readable during a short outage.

Before: with Mongo stopped the open console session got one 38-90 s Health answer, then 503
"Admin account store temporarily unavailable" for Health and the bell; with Redis stopped it got 401
for both, for the whole outage (the console looked signed out although the session survived).

Now an admin whose session this appliance fully checked (session lease in Redis + account in Mongo)
within the last ``STALE_READ_MAX_SECONDS`` keeps three read-only GETs while a store does not answer:
the console's session probe (``/admin/auth-check``), Health and the bell. Answers say so
(``read_only_since``) and, when they come from the last good copy, since when (``stale_since``).
Every other route, every write and every new sign-in still fails closed, exactly as before.

This file tests the read-only window (``stale_read`` "READ-ONLY WINDOW" block and its hooks in
``admin_session`` / ``admin_identity``; founder ruling 2026-12-20, capped at 10 minutes). Health and
the bell answering in seconds during an outage are in ``test_w6f_laba04_outage_answers.py``.
"""

from __future__ import annotations

import os
import time

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_session as session_mod
from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app import stale_read
from sidecar.tests.fake_admin_users import as_user, login
from sidecar.tests.outage_env import (  # noqa: F401 — env is a fixture
    BELL,
    CHECK,
    GRAFANA_GATE,
    HEALTH,
    ITEMS,
    env,
    mongo_down,
    redis_down,
    rows,
    signed_in,
)


# --- LABA-03: Redis (session store) stopped ------------------------------------------------------


def test_redis_outage_keeps_health_and_bell_readable(env, monkeypatch: pytest.MonkeyPatch) -> None:
    with TestClient(app_main.app) as client:
        sid = signed_in(client)
        redis_down(env, monkeypatch)
        assert as_user(client, sid, "GET", CHECK).status_code == 200
        h = as_user(client, sid, "GET", HEALTH)
        assert h.status_code == 200, h.text
        body = h.json()
        assert body.get("read_only_since"), body.keys()
        assert rows(body)["redis"]["status"] == "unhealthy"
        b = as_user(client, sid, "GET", BELL)
        assert b.status_code == 200, b.text
        assert b.json()["items"] == ITEMS["items"]
        assert b.json().get("read_only_since")


def test_redis_outage_writes_other_pages_and_sign_in_stay_closed(env, monkeypatch: pytest.MonkeyPatch) -> None:
    with TestClient(app_main.app) as client:
        sid = signed_in(client)
        redis_down(env, monkeypatch)
        assert as_user(client, sid, "POST", f"{BELL}/evt:dataplane.envoy_not_ready/ack").status_code == 401
        assert as_user(client, sid, "POST", f"{BELL}/evt:x/close", json={"reason": "r"}).status_code == 401
        assert as_user(client, sid, "GET", "/admin/users").status_code == 401
        assert as_user(client, sid, "GET", f"{BELL}?state=open").status_code == 200
        assert as_user(client, sid, "HEAD", HEALTH).status_code in (401, 405)
        # Grafana's gate reads every log stream: not part of the read-only set.
        assert as_user(client, sid, "GET", GRAFANA_GATE).status_code == 401
        st, new_sid = login(client, "leila")
        assert st == 503 and not new_sid


def test_redis_outage_refuses_sessions_not_checked_here(env, monkeypatch: pytest.MonkeyPatch) -> None:
    with TestClient(app_main.app) as client:
        sid = signed_in(client)
        st, ended = login(client, "leila")
        assert st == 200 and ended
        assert as_user(client, ended, "GET", CHECK).status_code == 200
        assert as_user(client, ended, "POST", "/admin/logout").status_code in (200, 204)
        redis_down(env, monkeypatch)
        assert as_user(client, ended, "GET", HEALTH).status_code == 401  # signed out before the outage
        assert as_user(client, "never-issued-" + "x" * 30, "GET", HEALTH).status_code == 401
        assert as_user(client, None, "GET", HEALTH).status_code == 401
        assert as_user(client, sid, "GET", HEALTH).status_code == 200


def test_read_only_window_is_bounded(env, monkeypatch: pytest.MonkeyPatch) -> None:
    with TestClient(app_main.app) as client:
        sid = signed_in(client)
        redis_down(env, monkeypatch)
        base = time.time()
        monkeypatch.setattr(stale_read, "_now", lambda: base + stale_read.STALE_READ_MAX_SECONDS - 5)
        assert as_user(client, sid, "GET", HEALTH).status_code == 200
        monkeypatch.setattr(stale_read, "_now", lambda: base + stale_read.STALE_READ_MAX_SECONDS + 61)
        assert as_user(client, sid, "GET", HEALTH).status_code == 401
        assert as_user(client, sid, "GET", CHECK).status_code == 401


def test_clock_stepped_back_before_the_check_refuses_the_lease(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Round 2 (review P4): a wall clock stepped back would stretch the window; fail closed instead."""
    with TestClient(app_main.app) as client:
        sid = signed_in(client)
        redis_down(env, monkeypatch)
        base = time.time()
        # NTP steps the clock back 2 minutes: "now" is earlier than the check that made the lease.
        monkeypatch.setattr(stale_read, "_now", lambda: base - 120)
        assert as_user(client, sid, "GET", HEALTH).status_code == 401
        assert as_user(client, sid, "GET", CHECK).status_code == 401
        # Back on time: the same lease answers again (the step back itself grants nothing).
        monkeypatch.setattr(stale_read, "_now", lambda: base + 1)
        assert as_user(client, sid, "GET", HEALTH).status_code == 200


def test_session_stamped_later_than_now_is_refused(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Round 2: a session created "in the future" for this clock (stepped back since sign-in, or a
    sidecar whose clock is ahead) gets no read-only answer."""
    ahead = time.time() + 300
    real = session_mod._now
    monkeypatch.setattr(session_mod, "_now", lambda: real() + 300)
    with TestClient(app_main.app) as client:
        sid = signed_in(client)
        redis_down(env, monkeypatch)
        monkeypatch.setattr(stale_read, "_now", lambda: ahead - 290)
        assert as_user(client, sid, "GET", HEALTH).status_code == 401
        assert as_user(client, sid, "GET", CHECK).status_code == 401


def test_read_only_window_never_outlives_the_session(env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "ADMIN_SESSION_TTL_SECONDS", 300)
    with TestClient(app_main.app) as client:
        sid = signed_in(client)
        redis_down(env, monkeypatch)
        base = time.time()
        monkeypatch.setattr(stale_read, "_now", lambda: base + 301)
        assert as_user(client, sid, "GET", HEALTH).status_code == 401


def test_lease_is_shared_by_workers_private_and_holds_no_secret(env, monkeypatch: pytest.MonkeyPatch) -> None:
    with TestClient(app_main.app) as client:
        sid = signed_in(client)
        d = env["dir"]
        assert d.is_dir()
        assert (d.stat().st_mode & 0o777) == 0o700
        files = [p for p in d.iterdir() if p.is_file()]
        assert files
        for p in files:
            assert (p.stat().st_mode & 0o777) == 0o600, p
            text = p.read_text(encoding="utf-8")
            assert sid not in text
            for secret in ("jwt_token", "sso_refresh_token", "password", "totp"):
                assert secret not in text, (p.name, secret)
        # Another worker of the same sidecar: nothing in its own memory, the lease file is enough.
        monkeypatch.setattr(stale_read, "_process_memo", {}, raising=False)
        redis_down(env, monkeypatch)
        assert as_user(client, sid, "GET", HEALTH).status_code == 200


def test_lease_folder_open_to_others_is_not_trusted(env, monkeypatch: pytest.MonkeyPatch) -> None:
    with TestClient(app_main.app) as client:
        sid = signed_in(client)
        os.chmod(env["dir"], 0o755)
        monkeypatch.setattr(stale_read, "_process_memo", {}, raising=False)
        redis_down(env, monkeypatch)
        assert as_user(client, sid, "GET", HEALTH).status_code == 401


# --- LABA-04: Mongo (account store) stopped --------------------------------------------------------


def test_mongo_outage_keeps_health_and_bell_readable_and_marks_them_stale(env, monkeypatch: pytest.MonkeyPatch) -> None:
    with TestClient(app_main.app) as client:
        sid = signed_in(client)
        before = as_user(client, sid, "GET", HEALTH).json()
        mongo_down(env, monkeypatch)
        assert as_user(client, sid, "GET", CHECK).status_code == 200
        t0 = time.monotonic()
        h = as_user(client, sid, "GET", HEALTH)
        took = time.monotonic() - t0
        assert h.status_code == 200, h.text
        assert took < 10, took
        body = h.json()
        assert body["stale_since"] == before["checked_at"], body.get("stale_since")
        assert body.get("read_only_since")
        got = rows(body)
        # The two stores are checked live, the rest is the last full check.
        assert got["mongodb"]["status"] == "unhealthy" and got["mongodb"].get("live") is True
        assert got["redis"]["status"] == "healthy" and got["redis"].get("live") is True
        b = as_user(client, sid, "GET", BELL)
        assert b.status_code == 200, b.text
        assert b.json()["items"] == ITEMS["items"]
        assert b.json().get("stale_since")
        assert b.json().get("read_only_since")


def test_mongo_outage_writes_and_sign_in_stay_closed(env, monkeypatch: pytest.MonkeyPatch) -> None:
    with TestClient(app_main.app) as client:
        sid = signed_in(client)
        mongo_down(env, monkeypatch)
        assert as_user(client, sid, "POST", f"{BELL}/evt:dataplane.envoy_not_ready/ack").status_code == 503
        assert as_user(client, sid, "GET", "/admin/users").status_code == 503
        st, new_sid = login(client, "leila")
        assert st == 503 and not new_sid
