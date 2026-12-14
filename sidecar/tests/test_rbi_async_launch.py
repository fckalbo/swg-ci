"""W3-R1 / F-029: classify must return a Preparing page at once; unpolled launches cancel."""

from __future__ import annotations

import asyncio
import time
from unittest.mock import AsyncMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rbi_service
from sidecar.app.rbi import engine as rbi_engine
from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore
from sidecar.tests.test_admin_routes_coverage import PolicyRedis


@pytest.fixture
def rbi_async_env(monkeypatch: pytest.MonkeyPatch, jwt_key_paths):
    # R3 / P2: poll tokens need real key material (the committed RSA example PEM).
    store = FakeRbiMongoStore()
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", "https://gw.example.com")
    monkeypatch.setattr(config_mod, "SAAS_RBI_MINUTES", 15)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 4)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS_PER_USER", 2)
    monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=True))
    return store, redis


@pytest.mark.asyncio
async def test_classify_rbi_returns_under_200ms_with_slow_goblin(
    monkeypatch: pytest.MonkeyPatch, rbi_async_env
) -> None:
    """F-029: a slow Goblin create must not hold the classify answer."""

    async def _slow_open(*_a, **_k):
        await asyncio.sleep(1.5)
        return {
            "rbi_session_id": "gbl_slow0000000001",
            "kasm_id": "gbl_slow0000000001",
            "connect_url": "https://hop.example/s/slow/?t=ticket",
            "reused": False,
            "engine": "goblin",
            "user_key": "global:alice",
        }

    monkeypatch.setattr(rbi_engine, "open_for_user", _slow_open)
    monkeypatch.setattr(rbi_service, "find_active_session_for_user", AsyncMock(return_value=None))

    t0 = time.perf_counter()
    handoff = await rbi_service.begin_saas_rbi_launch(
        url="https://risky.example/path",
        user_id="alice",
        tenant_id="global",
        client_ip="10.0.0.8",
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000

    assert elapsed_ms < 200, f"classify-side launch start took {elapsed_ms:.1f}ms"
    assert handoff.get("status") == "preparing"
    assert handoff.get("launch_id")
    redirect = str(handoff.get("redirect_url") or "")
    assert "/appeal/rbi/launch/" in redirect
    page = str(handoff.get("preparing_html") or "")
    assert "Preparing" in page or "safe browser" in page.lower()


@pytest.mark.asyncio
async def test_unpolled_launch_is_cancelled(monkeypatch: pytest.MonkeyPatch, rbi_async_env) -> None:
    """F-029: a launch nobody polls for 60s must be cancelled (no orphan Goblin session)."""
    created: list[str] = []

    async def _open(*_a, **_k):
        created.append("opened")
        await asyncio.sleep(0.02)
        return {
            "rbi_session_id": "gbl_orphan00000001",
            "kasm_id": "gbl_orphan00000001",
            "connect_url": "https://hop.example/s/orphan/?t=ticket",
            "reused": False,
            "engine": "goblin",
            "user_key": "global:bob",
        }

    destroyed: list[str] = []

    async def _destroy(sid: str) -> bool:
        destroyed.append(sid)
        return True

    monkeypatch.setattr(rbi_engine, "open_for_user", _open)
    monkeypatch.setattr(rbi_engine, "destroy", _destroy)
    monkeypatch.setattr(rbi_service, "find_active_session_for_user", AsyncMock(return_value=None))
    monkeypatch.setattr(rbi_service, "RBI_LAUNCH_IDLE_CANCEL_SEC", 0.05)

    handoff = await rbi_service.begin_saas_rbi_launch(
        url="https://other.example/",
        user_id="bob",
        tenant_id="global",
        client_ip="10.0.0.9",
    )
    launch_id = handoff["launch_id"]

    # Never poll. Wait past the idle cancel window (plus create time).
    await asyncio.sleep(0.3)
    status = await rbi_service.saas_rbi_launch_status(
        launch_id,
        poll_token=handoff.get("poll_token"),
        client_ip="10.0.0.9",
    )
    assert status is not None
    assert status.get("status") in {"cancelled", "failed"}
    if created:
        assert destroyed, "orphan Goblin session was not cancelled"
