"""W3-R1 / F-107: do not reuse a Mongo session Goblin no longer has; reconcile on start."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rbi_service
from sidecar.app.rbi import engine as rbi_engine
from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore
from sidecar.tests.test_admin_routes_coverage import PolicyRedis


@pytest.fixture
def restart_env(monkeypatch: pytest.MonkeyPatch):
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
async def test_missing_goblin_session_is_ended_and_new_created(
    monkeypatch: pytest.MonkeyPatch, restart_env: FakeRbiMongoStore
) -> None:
    now = datetime.now(timezone.utc)
    restart_env.docs.append(
        {
            "rbi_session_id": "gbl_stale000000001",
            "kasm_id": "gbl_stale000000001",
            "status": "active",
            "tenant_id": "global",
            "requester_user_id": "alice",
            "target_url": "https://risky.example/",
            "expires_at": now + timedelta(minutes=20),
            "created_at": now - timedelta(minutes=5),
            "engine": "goblin",
            "connect_url": "https://hop.example/s/stale/?t=old",
        }
    )

    # Goblin reachable with an empty live list (include_dead=False): session is gone.
    async def _empty_list():
        return ()

    monkeypatch.setattr(
        rbi_engine, "hop_client", lambda: SimpleNamespace(list_sessions=_empty_list)
    )
    monkeypatch.setattr(
        rbi_engine,
        "open_for_user",
        AsyncMock(
            return_value={
                "rbi_session_id": "gbl_fresh000000001",
                "kasm_id": "gbl_fresh000000001",
                "connect_url": "https://hop.example/s/fresh/?t=new",
                "reused": False,
                "engine": "goblin",
                "user_key": "global:alice",
            }
        ),
    )
    monkeypatch.setattr(
        rbi_engine,
        "issue_fresh_ticket",
        AsyncMock(side_effect=AssertionError("must not ticket a missing Goblin session")),
    )

    handoff = await rbi_service.create_or_reuse_saas_rbi_session(
        url="https://risky.example/",
        user_id="alice",
        tenant_id="global",
        client_ip="10.0.0.5",
    )
    assert handoff.get("status") in ("ok", "preparing")
    stale = next(d for d in restart_env.docs if d["rbi_session_id"] == "gbl_stale000000001")
    assert stale.get("status") == "ended"


@pytest.mark.asyncio
async def test_startup_marks_sessions_missing_from_goblin_as_ended(
    monkeypatch: pytest.MonkeyPatch, restart_env: FakeRbiMongoStore
) -> None:
    now = datetime.now(timezone.utc)
    restart_env.docs.extend(
        [
            {
                "rbi_session_id": "gbl_keep0000000001",
                "status": "active",
                "tenant_id": "global",
                "requester_user_id": "a",
                "target_url": "https://a.example/",
                "expires_at": now + timedelta(minutes=10),
                "created_at": now - timedelta(minutes=1),
            },
            {
                "rbi_session_id": "gbl_gone0000000001",
                "status": "active",
                "tenant_id": "global",
                "requester_user_id": "b",
                "target_url": "https://b.example/",
                "expires_at": now + timedelta(minutes=10),
                "created_at": now - timedelta(minutes=1),
            },
        ]
    )

    class _Row:
        def __init__(self, sid: str):
            self.id = sid

    monkeypatch.setattr(
        rbi_engine,
        "list_live_session_ids",
        AsyncMock(return_value=frozenset({"gbl_keep0000000001"})),
        raising=False,
    )

    ended = await rbi_service.reconcile_sessions_after_goblin_restart()
    assert "gbl_gone0000000001" in ended
    keep = next(d for d in restart_env.docs if d["rbi_session_id"] == "gbl_keep0000000001")
    gone = next(d for d in restart_env.docs if d["rbi_session_id"] == "gbl_gone0000000001")
    assert keep["status"] == "active"
    assert gone["status"] == "ended"
