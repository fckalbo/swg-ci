"""W3-R1 / F-048: reuse only a session whose target host equals the new one."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rbi_service
from sidecar.app.rbi import engine as rbi_engine
from sidecar.app.rbi import goblin_hop as hop
from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore
from sidecar.tests.test_admin_routes_coverage import PolicyRedis


def _patch_goblin_list(monkeypatch: pytest.MonkeyPatch, rows: list[hop.Session]):
    async def _ok():
        return tuple(rows)

    monkeypatch.setattr(rbi_engine, "hop_client", lambda: SimpleNamespace(list_sessions=_ok))


@pytest.fixture
def reuse_env(monkeypatch: pytest.MonkeyPatch):
    store = FakeRbiMongoStore()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(config_mod, "SAAS_RBI_MINUTES", 15)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 4)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS_PER_USER", 2)
    monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=True))
    monkeypatch.setattr(
        rbi_service,
        "list_rbi_images",
        AsyncMock(return_value=[{"image_id": "firefox", "friendly_name": "Firefox", "enabled": True}]),
    )
    return store


@pytest.mark.asyncio
async def test_second_risky_host_opens_its_own_session(
    monkeypatch: pytest.MonkeyPatch, reuse_env: FakeRbiMongoStore
) -> None:
    now = datetime.now(timezone.utc)
    reuse_env.docs.append(
        {
            "rbi_session_id": "gbl_hostaaaaaaaaaa",
            "kasm_id": "gbl_hostaaaaaaaaaa",
            "status": "active",
            "tenant_id": "global",
            "requester_user_id": "alice",
            "target_url": "https://first.example/a",
            "expires_at": now + timedelta(minutes=20),
            "created_at": now - timedelta(minutes=1),
            "engine": "goblin",
            "connect_url": "https://hop.example/s/a/?t=old",
        }
    )

    opened: list[str] = []
    destroyed: list[str] = []

    async def _open(_tenant, _user, url, **_k):
        opened.append(url)
        return {
            "rbi_session_id": "gbl_hostbbbbbbbbbb",
            "kasm_id": "gbl_hostbbbbbbbbbb",
            "connect_url": "https://hop.example/s/b/?t=new",
            "reused": False,
            "engine": "goblin",
            "user_key": "global:alice",
        }

    async def _ticket(sid: str) -> str:
        raise AssertionError(f"must not reuse other-host session via ticket({sid})")

    async def _destroy(sid: str) -> bool:
        destroyed.append(sid)
        return True

    monkeypatch.setattr(rbi_engine, "open_for_user", _open)
    monkeypatch.setattr(rbi_engine, "issue_fresh_ticket", _ticket)
    monkeypatch.setattr(rbi_engine, "destroy", _destroy)
    # Other-host session still listed running; create path must not reuse it for a new host.
    _patch_goblin_list(
        monkeypatch,
        [
            hop.Session(
                id="gbl_hostaaaaaaaaaa",
                connect_url="",
                image_id="firefox",
                status="running",
            )
        ],
    )

    handoff = await rbi_service.create_or_reuse_saas_rbi_session(
        url="https://second.example/b",
        user_id="alice",
        tenant_id="global",
        client_ip="10.0.0.5",
    )
    assert handoff.get("status") in ("ok", "preparing")
    assert opened == ["https://second.example/b"] or handoff.get("status") == "preparing"
    # Old other-host session must be ended (Goblin has no navigate API).
    assert "gbl_hostaaaaaaaaaa" in destroyed or any(
        d.get("status") == "ended" and d.get("rbi_session_id") == "gbl_hostaaaaaaaaaa"
        for d in reuse_env.docs
    )


@pytest.mark.asyncio
async def test_same_host_may_reuse(
    monkeypatch: pytest.MonkeyPatch, reuse_env: FakeRbiMongoStore
) -> None:
    now = datetime.now(timezone.utc)
    reuse_env.docs.append(
        {
            "rbi_session_id": "gbl_hostcccccccccc",
            "kasm_id": "gbl_hostcccccccccc",
            "status": "active",
            "tenant_id": "global",
            "requester_user_id": "alice",
            "target_url": "https://same.example/old",
            "expires_at": now + timedelta(minutes=20),
            "created_at": now - timedelta(minutes=1),
            "engine": "goblin",
            "connect_url": "https://hop.example/s/c/?t=old",
        }
    )

    monkeypatch.setattr(
        rbi_engine,
        "issue_fresh_ticket",
        AsyncMock(return_value="https://hop.example/s/c/?t=fresh"),
    )
    monkeypatch.setattr(
        rbi_engine,
        "open_for_user",
        AsyncMock(side_effect=AssertionError("must reuse same-host session")),
    )
    _patch_goblin_list(
        monkeypatch,
        [
            hop.Session(
                id="gbl_hostcccccccccc",
                connect_url="",
                image_id="firefox",
                status="running",
            )
        ],
    )

    handoff = await rbi_service.create_or_reuse_saas_rbi_session(
        url="https://same.example/new",
        user_id="alice",
        tenant_id="global",
        client_ip="10.0.0.5",
    )
    assert handoff.get("status") == "reuse"
    assert handoff.get("connect_url") == "https://hop.example/s/c/?t=fresh"
    assert handoff.get("reused") is True
