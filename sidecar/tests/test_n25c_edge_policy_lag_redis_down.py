"""W3-N25c / F-347: EdgePolicyChangeLag reaches Mongo (and the bell) while Redis is down.

Reproduce Attempt 14 Item 2d: Alertmanager fires during a Redis outage, but the System
bell only sees the row after Redis returns — and then already resolved with
``first_seen == last_seen`` at recovery time.

Root causes under test:
- Inbox sync was console-GET gated; session auth needs Redis and fails closed.
- ``first_seen`` ignored Alertmanager ``startsAt``.
"""

from __future__ import annotations

import asyncio
import copy
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_session as session_mod
from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.jwt_tokens import issue_access_token
from sidecar.app.notifications import inbox, preferences
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH
from sidecar.tests.test_logs_api import _patch_lifespan_deps
from sidecar.tests.test_notifications_inbox import FakeColl

STARTS_AT = datetime(2026, 12, 8, 16, 33, 35, tzinfo=UTC)
STARTS_AT_RFC3339 = "2026-12-08T16:33:35.000Z"
FP = "adcc364211fc64a0"
KEY = f"am:{FP}"


class DownRedis:
    """Every Redis call raises ConnectionError (outage / open circuit)."""

    async def get(self, *a, **k):
        raise ConnectionError("redis down")

    async def set(self, *a, **k):
        raise ConnectionError("redis down")

    async def setex(self, *a, **k):
        raise ConnectionError("redis down")

    async def delete(self, *a, **k):
        raise ConnectionError("redis down")

    async def sadd(self, *a, **k):
        raise ConnectionError("redis down")

    async def srem(self, *a, **k):
        raise ConnectionError("redis down")

    async def smembers(self, *a, **k):
        raise ConnectionError("redis down")

    async def expire(self, *a, **k):
        raise ConnectionError("redis down")

    async def incr(self, *a, **k):
        raise ConnectionError("redis down")

    async def eval(self, *a, **k):
        raise ConnectionError("redis down")

    async def ping(self, *a, **k):
        raise ConnectionError("redis down")

    async def aclose(self):
        return None


def _firing_payload(*, ends: bool = False) -> list[dict]:
    alert = {
        "fingerprint": FP,
        "startsAt": STARTS_AT_RFC3339,
        "labels": {"alertname": "EdgePolicyChangeLag", "severity": "warning"},
        "annotations": {
            "summary": "A block or allow change has not reached the proxy yet",
        },
    }
    if ends:
        alert["endsAt"] = "2026-12-08T16:35:00.000Z"
    return [alert]


@pytest.fixture
def coll(monkeypatch: pytest.MonkeyPatch) -> FakeColl:
    fake = FakeColl()
    monkeypatch.setattr(inbox, "_coll", lambda: fake)
    return fake


@pytest.fixture
def redis_down(monkeypatch: pytest.MonkeyPatch) -> DownRedis:
    down = DownRedis()
    monkeypatch.setattr(database_mod, "redis_client", down)
    return down


def _am_client(payload: list[dict]):
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v2/alerts"
        return httpx.Response(200, json=payload)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.mark.asyncio
async def test_sync_writes_open_row_with_starts_at_while_redis_down(
    coll: FakeColl, redis_down: DownRedis
) -> None:
    """2a: Alertmanager sync persists EdgePolicyChangeLag to Mongo without Redis."""
    firing = _firing_payload()
    async with _am_client(firing) as client:
        n = await inbox.sync_alertmanager(client, "http://am")
    assert n == 1
    row = coll.docs[KEY]
    assert row["state"] == inbox.OPEN
    assert row["name"] == "EdgePolicyChangeLag"
    assert row["severity"] == "warning"
    assert row["category"] == "system"
    assert row["title"] == "A block or allow change has not reached the proxy yet"
    assert row["first_seen"] == STARTS_AT
    assert preferences.category_for("EdgePolicyChangeLag", "warning") == "system"


@pytest.mark.asyncio
async def test_resolve_keeps_original_first_seen(coll: FakeColl, redis_down: DownRedis) -> None:
    """2c: resolved transition keeps outage-window first_seen (not recovery wall clock)."""
    firing = _firing_payload()
    async with _am_client(firing) as client:
        await inbox.sync_alertmanager(client, "http://am")
    first = coll.docs[KEY]["first_seen"]
    assert first == STARTS_AT

    async with _am_client([]) as client:
        assert await inbox.sync_alertmanager(client, "http://am") == 0
    row = coll.docs[KEY]
    assert row["state"] == inbox.RESOLVED
    assert row["first_seen"] == first == STARTS_AT


@pytest.mark.asyncio
async def test_concurrent_syncs_do_not_duplicate_rows(coll: FakeColl, redis_down: DownRedis) -> None:
    """Two workers syncing the same fingerprint yield one Mongo row (upsert by key)."""
    firing = _firing_payload()

    async def once() -> None:
        async with _am_client(copy.deepcopy(firing)) as client:
            await inbox.sync_alertmanager(client, "http://am")

    await asyncio.gather(once(), once(), once())
    assert list(coll.docs.keys()) == [KEY]
    assert coll.docs[KEY]["count"] == 1
    assert coll.docs[KEY]["first_seen"] == STARTS_AT


@pytest.mark.asyncio
async def test_background_sync_writes_without_console_get(
    coll: FakeColl, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    """2a: lifespan background task pulls AM → Mongo with nobody hitting the bell."""
    calls = {"n": 0}
    firing = _firing_payload()
    # A prior TestClient may have left shutdown_event set; the loop would exit early.
    monkeypatch.setattr(database_mod, "shutdown_event", None)

    async def sleep(_s: float) -> None:
        calls["n"] += 1
        if calls["n"] > 1:
            raise StopAsyncIteration

    monkeypatch.setattr(inbox, "_alertmanager_sync_sleep", sleep)
    monkeypatch.setattr(inbox, "_alertmanager_url_for_sync", lambda: "http://am")

    class _CM:
        def __init__(self, client: httpx.AsyncClient) -> None:
            self._client = client

        async def __aenter__(self) -> httpx.AsyncClient:
            return self._client

        async def __aexit__(self, *a: object) -> None:
            return None

    async def run_once() -> None:
        async with _am_client(firing) as client:
            monkeypatch.setattr(inbox, "_alertmanager_http_client", lambda **_k: _CM(client))
            with pytest.raises(StopAsyncIteration):
                await inbox.background_alertmanager_sync_task()

    await run_once()
    row = coll.docs[KEY]
    assert row["state"] == inbox.OPEN
    assert row["first_seen"] == STARTS_AT


@pytest.mark.asyncio
async def test_background_sync_survives_alertmanager_and_mongo_down(
    monkeypatch: pytest.MonkeyPatch, redis_down: DownRedis
) -> None:
    """Background loop must not crash or spin when AM or Mongo is unavailable."""
    ticks = {"n": 0}
    monkeypatch.setattr(database_mod, "shutdown_event", None)

    async def sleep(_s: float) -> None:
        ticks["n"] += 1
        if ticks["n"] > 2:
            raise StopAsyncIteration

    def boom_client(**_k: object) -> httpx.AsyncClient:
        raise httpx.ConnectError("am down")

    monkeypatch.setattr(inbox, "_alertmanager_sync_sleep", sleep)
    monkeypatch.setattr(inbox, "_alertmanager_url_for_sync", lambda: "http://am.invalid")
    monkeypatch.setattr(inbox, "_alertmanager_http_client", boom_client)
    monkeypatch.setattr(inbox, "_coll", lambda: None)

    with pytest.raises(StopAsyncIteration):
        await inbox.background_alertmanager_sync_task()
    assert ticks["n"] > 2


def _wire_jwt(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> str:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    # Lifespan must not touch Redis; product Redis stays DownRedis for the request path.
    monkeypatch.setattr(
        "sidecar.app.admin_network_dns.ensure_bootstrap_dns_resolvers",
        AsyncMock(),
    )
    # Do not start the real AM sync loop (30s sleep) inside TestClient lifespan.
    async def _no_bg() -> None:
        return None

    monkeypatch.setattr(inbox, "background_alertmanager_sync_task", _no_bg)
    monkeypatch.setattr(database_mod, "redis_client", DownRedis())
    monkeypatch.setattr(config_mod, "ADMIN_SESSION_COOKIE", True)
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "pub.pem"))
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(tmp_path / "priv.pem"))
    (tmp_path / "pub.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    (tmp_path / "priv.pem").write_text(RSA_PRIVATE_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    from sidecar.app import jwt_tokens as jt

    jt._load_jwt_private_key.cache_clear()

    users = MagicMock()
    users.find_one = AsyncMock(
        return_value={
            "username": "alice",
            "roles": ["admin", "auditor"],
            "disabled": False,
            "auth_epoch": 0,
        }
    )
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    monkeypatch.setattr(session_mod, "_session_user_cache", {})

    # Two-step gate reads console_security via authenticated_collection — keep it off.
    async def _sec_doc():
        return {"two_step_signin_enabled": False}

    monkeypatch.setattr(
        "sidecar.app.console_security.ensure_console_security_doc",
        _sec_doc,
    )

    return issue_access_token(
        sub="alice",
        tenant_id="global",
        roles=["admin", "auditor"],
        auth_epoch=0,
        second_step=True,
    )


@pytest.mark.asyncio
async def test_bell_get_with_bearer_returns_open_row_while_redis_down(
    coll: FakeColl, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """2b: Bearer JWT (verifiable without Redis) still reads the open System row."""
    token = _wire_jwt(monkeypatch, tmp_path)
    firing = _firing_payload()
    async with _am_client(firing) as client:
        await inbox.sync_alertmanager(client, "http://am")

    # Route sync must not depend on Redis either.
    async def _sync(client, am_url, *, force: bool = False):
        await inbox.sync_alertmanager(client, am_url)

    monkeypatch.setattr(inbox, "sync_if_due", _sync)
    monkeypatch.setattr(
        "sidecar.app.notifications.routes._alertmanager_url",
        lambda: "http://am",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=firing)

    # httpx inside the route builds its own client; stub transport via sync already done.
    monkeypatch.setattr(inbox, "sync_if_due", AsyncMock())

    with TestClient(app_main.app) as client:
        r = client.get(
            "/admin/notifications/inbox",
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 200, r.text
    body = r.json()
    items = body.get("items") or []
    match = next((i for i in items if i.get("id") == KEY or i.get("name") == "EdgePolicyChangeLag"), None)
    assert match is not None, body
    assert match["state"] == inbox.OPEN
    assert match["category"] == "system"
    assert match["first_seen"].startswith("2026-12-08T16:33:35")


def test_session_cookie_auth_still_fails_closed_while_redis_down(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Security lock: BFF session lease lives in Redis — cannot verify → refuse."""
    _wire_jwt(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        client.cookies.set(config_mod.ADMIN_SESSION_COOKIE_NAME, "sess-during-outage", path="/")
        r = client.get("/admin/notifications/inbox")
    assert r.status_code in (401, 503)
