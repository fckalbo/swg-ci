"""LABA-04 (Lab A S42): Health and the bell answer in seconds while the database does not answer.

Before W6F: with Mongo stopped, Health waited 38-90 s, then the console got 503. These tests use an
ordinary signed-in identity (the first 30 s of an outage, while the session check still passes from
its account cache), so they do not depend on the read-only window (``test_w6f_laba04_stale_read.py``).

- A store down and a last good copy: that copy, marked ``stale_since``, with the store rows live.
- A store down and no copy yet: a plain-words 503 in seconds (Health and the bell alike), never a
  wait for a check that cannot finish.
- Both stores up but a slow check: the check is waited for, never replaced by a copy.
"""

from __future__ import annotations

import asyncio
import time

import pytest
from fastapi.testclient import TestClient

from sidecar.app import main as app_main
from sidecar.app import metrics_api as metrics_mod
from sidecar.tests.fake_admin_users import as_user, login
from sidecar.tests.outage_env import (  # noqa: F401 — env is a fixture
    BELL,
    CHECK,
    HEALTH,
    ITEMS,
    env,
    mongo_down,
    rows,
    signed_in,
)


def _signed_in_without_a_copy(client: TestClient) -> str:
    """Signed in, session probed, but Health and the bell never read: nothing kept to fall back on."""
    st, sid = login(client, "karim")
    assert st == 200 and sid
    assert as_user(client, sid, "GET", CHECK).status_code == 200
    return sid


def test_health_without_a_copy_fails_fast_in_plain_words(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Round 2 (review P3): no copy yet and the database down: say so in seconds, like the bell."""
    with TestClient(app_main.app) as client:
        sid = _signed_in_without_a_copy(client)
        # The check would wait far past the time limit for the database (Motor waits 30 s; 4 s here
        # keeps the run short where nothing stops it).
        mongo_down(env, monkeypatch, past_account_cache=False, hang_seconds=4)
        t0 = time.monotonic()
        h = as_user(client, sid, "GET", HEALTH)
        took = time.monotonic() - t0
        assert h.status_code == 503, (h.status_code, h.text[:300])
        assert took < 3, took
        detail = h.json()["detail"]
        assert isinstance(detail, str)
        low = detail.lower()
        assert "service status" in low and "database" in low and "not answering" in low, detail  # the page by its new name (RULING (CTO) W8 SWEEP EXTENSION)
        assert "try again" in low, detail
        for leak in ("mongo", "redis", "exception", "timeout", "traceback"):
            assert leak not in low, (leak, detail)


def test_bell_without_a_copy_fails_fast_in_plain_words(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """No earlier answer to fall back on: the bell says it cannot be read, it does not invent one."""
    with TestClient(app_main.app) as client:
        sid = _signed_in_without_a_copy(client)
        mongo_down(env, monkeypatch, past_account_cache=False, hang_seconds=4)
        t0 = time.monotonic()
        b = as_user(client, sid, "GET", BELL)
        took = time.monotonic() - t0
        assert b.status_code == 503, b.text
        assert took < 3, took
        assert "database" in b.json()["detail"].lower()


def test_database_down_gives_the_last_good_copy_marked_stale(env, monkeypatch: pytest.MonkeyPatch) -> None:
    with TestClient(app_main.app) as client:
        sid = signed_in(client)
        before = as_user(client, sid, "GET", HEALTH).json()
        mongo_down(env, monkeypatch, past_account_cache=False, hang_seconds=4)
        t0 = time.monotonic()
        h = as_user(client, sid, "GET", HEALTH)
        took = time.monotonic() - t0
        assert h.status_code == 200, h.text
        assert took < 3, took
        body = h.json()
        assert body["stale_since"] == before["checked_at"], body.get("stale_since")
        got = rows(body)
        # The two stores are checked live, the rest is the last full check.
        assert got["mongodb"]["status"] == "unhealthy" and got["mongodb"].get("live") is True
        assert got["redis"]["status"] == "healthy" and got["redis"].get("live") is True
        b = as_user(client, sid, "GET", BELL)
        assert b.status_code == 200, b.text
        assert b.json()["items"] == ITEMS["items"]
        assert b.json().get("stale_since")


def test_slow_check_with_stores_up_is_fresh_not_stale(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """The time limit serves the last good copy (or a 503) only when a store does not answer."""
    with TestClient(app_main.app) as client:
        sid = signed_in(client)

        async def slow(*_a, **_k):
            await asyncio.sleep(0.8)
            return None

        monkeypatch.setattr(metrics_mod, "_last_backup_at_fact", slow)
        h = as_user(client, sid, "GET", HEALTH)
        assert h.status_code == 200
        assert "stale_since" not in h.json()
