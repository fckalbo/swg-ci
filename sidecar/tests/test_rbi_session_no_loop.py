"""W3-R2: traffic from a live RBI session must not re-enter remote-browser (no loop)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from sidecar.app import database as database_mod
from sidecar.app import rbi_service
from sidecar.app.policy import source_identity
from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore
from sidecar.tests.test_admin_routes_coverage import PolicyRedis


@pytest.mark.asyncio
async def test_rbi_verdict_from_session_ip_becomes_allow(monkeypatch: pytest.MonkeyPatch) -> None:
    """A live session address with verdict 'remote browser' is allowed inside the session."""
    store = FakeRbiMongoStore()
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    monkeypatch.setattr(database_mod, "redis_client", redis)

    session_ip = "172.30.0.91"
    now = datetime.now(timezone.utc)
    await store.update_one(
        {"rbi_session_id": "gbl_dddddddddddddddd"},
        {
            "$set": {
                "rbi_session_id": "gbl_dddddddddddddddd",
                "kasm_id": "gbl_dddddddddddddddd",
                "status": "active",
                "session_ip": session_ip,
                "requester_user_id": "alice",
                "tenant_id": "global",
                "expires_at": now + timedelta(minutes=20),
                "created_at": now,
            }
        },
        upsert=True,
    )
    await source_identity.remember_rbi_session_source(
        tenant_id="global",
        session_ip=session_ip,
        binding=source_identity.SourceBinding(
            hostname="PC-ALICE",
            os_user="alice",
            client_ip=session_ip,
        ),
        requester_user_id="alice",
        session_id="gbl_dddddddddddddddd",
    )

    decision = await rbi_service.apply_session_no_loop(
        verdict="rbi",
        client_ip=session_ip,
        tenant_id="global",
        url="https://isolated.example/",
    )
    assert decision["verdict"] == "allow"
    assert decision.get("via") == "rbi_session"
    assert decision.get("requester_user_id") == "alice"
    assert decision.get("rbi_session_id") == "gbl_dddddddddddddddd"


@pytest.mark.asyncio
async def test_block_stays_block_inside_session(monkeypatch: pytest.MonkeyPatch) -> None:
    """A block inside the session stays a block (staff see the block page)."""
    store = FakeRbiMongoStore()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    now = datetime.now(timezone.utc)
    await store.update_one(
        {"rbi_session_id": "gbl_eeeeeeeeeeeeeeee"},
        {
            "$set": {
                "rbi_session_id": "gbl_eeeeeeeeeeeeeeee",
                "status": "active",
                "session_ip": "172.30.0.92",
                "requester_user_id": "alice",
                "tenant_id": "global",
                "expires_at": now + timedelta(minutes=20),
            }
        },
        upsert=True,
    )
    decision = await rbi_service.apply_session_no_loop(
        verdict="block",
        client_ip="172.30.0.92",
        tenant_id="global",
        url="https://blocked.example/",
    )
    assert decision["verdict"] == "block"
    assert decision.get("via") == "rbi_session"


@pytest.mark.asyncio
async def test_session_traffic_writes_activity_via_rbi_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every request from a session gets an Activity row with via=rbi_session and requester."""
    rows: list[dict[str, Any]] = []

    async def _log(**kwargs):
        rows.append(kwargs)

    monkeypatch.setattr(rbi_service, "write_rbi_session_activity", _log, raising=False)
    store = FakeRbiMongoStore()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    now = datetime.now(timezone.utc)
    await store.update_one(
        {"rbi_session_id": "gbl_ffffffffffffffff"},
        {
            "$set": {
                "rbi_session_id": "gbl_ffffffffffffffff",
                "status": "active",
                "session_ip": "172.30.0.93",
                "requester_user_id": "carol",
                "tenant_id": "global",
                "expires_at": now + timedelta(minutes=20),
            }
        },
        upsert=True,
    )
    await rbi_service.record_session_traffic_activity(
        client_ip="172.30.0.93",
        tenant_id="global",
        url="https://news.example/story",
        verdict="allow",
        decided_by="allow_list",
    )
    assert rows, "expected Activity row for session traffic"
    row = rows[0]
    assert row.get("via") == "rbi_session"
    assert row.get("user_id") == "carol"
    assert "news.example" in str(row.get("url") or row.get("target") or "")


@pytest.mark.asyncio
async def test_overview_filtered_true_when_gateway_policy_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-018: once proof-VM flag is on, overview reports filtered=True."""
    from sidecar.app import config
    from sidecar.app.rbi import engine as rbi_engine

    monkeypatch.setattr(config, "RBI_GATEWAY_POLICY_PROVEN", True)
    monkeypatch.setattr(rbi_engine, "hop_client", lambda: None)
    out = await rbi_engine.overview()
    assert out.get("filtered") is True
