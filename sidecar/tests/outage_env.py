"""Shared set-up for the W6F LABA-03 / LABA-04 store-outage tests (no Mongo, no Redis server).

Two test files use it:

- ``test_w6f_laba04_outage_answers.py``: Health and the bell answer in seconds during a database
  outage (the last good copy, or a plain-words 503), for an ordinary signed-in identity.
- ``test_w6f_laba04_stale_read.py``: the read-only window (a session checked here keeps three GETs
  during a store outage; founder ruling 2026-12-20).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
import redis.exceptions as rexc
from fastapi.testclient import TestClient
from pymongo.errors import ServerSelectionTimeoutError

from sidecar.app import admin_session as session_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app import stale_read
from sidecar.app.notifications import inbox as inbox_mod
from sidecar.tests.fake_admin_users import account, as_user, login, session_env
from sidecar.tests.test_system_health import _patch_extras, _patch_optional_ffs_off

CHECK = "/admin/auth-check"
HEALTH = "/api/dashboard/system-health"
BELL = "/admin/notifications/inbox"
GRAFANA_GATE = "/api/auth/session-check"
ITEMS = {
    "items": [{"id": "evt:dataplane.envoy_not_ready", "title": "Proxy (Envoy) not ready", "state": "open", "severity": "critical"}],
    "counts": {"critical": 1},
    "available": True,
}


class _Resp:
    status_code = 200
    text = "ready"


class _FakeHttp:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return None

    async def get(self, *_a, **_k):
        return _Resp()


def _mongo(ping: AsyncMock) -> MagicMock:
    """Motor client stub: ``admin.command("ping")`` for Health, empty collections for the rest."""
    coll = MagicMock(
        find_one=AsyncMock(return_value=None),
        insert_one=AsyncMock(),
        update_one=AsyncMock(),
        update_many=AsyncMock(return_value=MagicMock(modified_count=0)),
    )
    db = MagicMock()
    db.__getitem__.return_value = coll
    client = MagicMock(admin=MagicMock(command=ping))
    client.__getitem__.return_value = db
    return client


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    from sidecar.circuit_breaker import circuit_breaker as cb

    # Redis errors below must not leave the shared breaker open for later tests.
    for attr in ("state", "failure_count", "last_failure_time", "open_until"):
        monkeypatch.setattr(cb, attr, getattr(cb, attr))
    monkeypatch.setenv("SWG_STALE_READ_DIR", str(tmp_path / "stale"))
    # Leases and last good copies live per process: none from an earlier test.
    monkeypatch.setattr(stale_read, "_process_memo", {}, raising=False)
    redis, users, _audit, _inbox = session_env(
        monkeypatch, tmp_path, [account("karim", ["admin"]), account("leila", ["auditor"])]
    )
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: _FakeHttp())
    monkeypatch.setattr(database_mod, "mongo_client", _mongo(AsyncMock()))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    _patch_extras(monkeypatch, healthy=True)
    _patch_optional_ffs_off(monkeypatch)
    monkeypatch.setattr(inbox_mod, "list_items", AsyncMock(return_value=json.loads(json.dumps(ITEMS))))
    monkeypatch.setattr(inbox_mod, "sync_if_due", AsyncMock())
    monkeypatch.setattr(stale_read, "HEALTH_BUDGET_SECONDS", 0.3, raising=False)
    monkeypatch.setattr(stale_read, "INBOX_READ_SECONDS", 0.3, raising=False)
    clock = [1000.0]
    monkeypatch.setattr(session_mod, "_monotonic", lambda: clock[0])
    return {"redis": redis, "users": users, "clock": clock, "dir": tmp_path / "stale"}


def signed_in(client: TestClient, user: str = "karim") -> str:
    st, sid = login(client, user)
    assert st == 200 and sid
    # A normal page load: the console probes the session, reads Health and the bell.
    assert as_user(client, sid, "GET", CHECK).status_code == 200
    h = as_user(client, sid, "GET", HEALTH)
    assert h.status_code == 200, h.text
    assert "stale_since" not in h.json() and "read_only_since" not in h.json()
    b = as_user(client, sid, "GET", BELL)
    assert b.status_code == 200 and b.json()["items"] == ITEMS["items"]
    return sid


def redis_down(env, monkeypatch: pytest.MonkeyPatch) -> None:
    async def boom(*_a, **_k):
        raise rexc.ConnectionError("redis stopped")

    for name in ("get", "set", "setex", "delete", "sadd", "srem", "smembers", "expire", "ping", "eval", "incr", "getdel", "ttl"):
        monkeypatch.setattr(env["redis"], name, boom, raising=False)


def mongo_down(env, monkeypatch: pytest.MonkeyPatch, *, past_account_cache: bool = True, hang_seconds: float = 30) -> None:
    """Mongo stops. ``past_account_cache=False`` is the first 30 s: the session check still passes
    from its account cache, so Health and the bell are reached with an ordinary signed-in identity."""

    async def boom(*_a, **_k):
        raise ServerSelectionTimeoutError("mongo stopped")

    async def hang(*_a, **_k):
        await asyncio.sleep(hang_seconds)  # Motor waits serverSelectionTimeoutMS (30 s) before it fails

    monkeypatch.setattr(env["users"], "find_one", boom)
    monkeypatch.setattr(database_mod, "mongo_client", _mongo(AsyncMock(side_effect=boom)))
    monkeypatch.setattr(metrics_mod, "_last_backup_at_fact", hang)
    monkeypatch.setattr(inbox_mod, "list_items", hang)
    if past_account_cache:
        # Past the 30 s account cache: every request has to ask Mongo again.
        env["clock"][0] += session_mod.SESSION_USER_CACHE_SECONDS + 1


def rows(body: dict) -> dict[str, dict]:
    return {c["id"]: c for c in body["components"]}
