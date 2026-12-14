"""W3-R2: RBI session container address maps to the requester (F-018 identity)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from sidecar.app import database as database_mod
from sidecar.app import rbi_service
from sidecar.app.policy import source_identity
from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore
from sidecar.tests.test_admin_routes_coverage import PolicyRedis


@pytest.mark.asyncio
async def test_remember_session_ip_binds_requester(monkeypatch: pytest.MonkeyPatch) -> None:
    """Goblin session IP is stored and resolve_source returns the requester while live."""
    store = FakeRbiMongoStore()
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    monkeypatch.setattr(database_mod, "redis_client", redis)

    session_ip = "172.30.0.42"
    await source_identity.remember_rbi_session_source(
        tenant_id="global",
        session_ip=session_ip,
        binding=source_identity.SourceBinding(
            device_id="dev-1",
            hostname="PC-ALICE",
            os_user="alice",
            client_ip=session_ip,
        ),
        requester_user_id="alice",
        session_id="gbl_aaaaaaaaaaaaaaaa",
        ttl_seconds=900,
    )

    resolved = await source_identity.resolve_source("global", session_ip)
    assert resolved.hostname == "PC-ALICE"
    assert resolved.os_user == "alice"
    assert resolved.device_id == "dev-1"

    user_id, bound = await source_identity.bind_classify_source(
        tenant_id="global",
        jwt_sub="envoy-wasm",
        client_ip=session_ip,
    )
    assert "alice" in user_id
    assert bound.hostname == "PC-ALICE"


@pytest.mark.asyncio
async def test_persist_stores_session_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    """Session row keeps the container address Goblin returned."""
    store = FakeRbiMongoStore()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)

    out = await rbi_service.persist_rbi_session_doc(
        created={
            "rbi_session_id": "gbl_bbbbbbbbbbbbbbbb",
            "kasm_id": "gbl_bbbbbbbbbbbbbbbb",
            "connect_url": "https://hop.example/s/x/?t=t",
            "engine": "goblin",
            "session_ip": "172.30.0.55",
        },
        url="https://example.test/",
        duration_minutes=15,
        purpose=rbi_service.PURPOSE_SAAS_RBI,
        created_by="alice",
        tenant_id="global",
        requester_user_id="alice",
    )
    doc = await store.find_one({"rbi_session_id": "gbl_bbbbbbbbbbbbbbbb"})
    assert doc is not None
    assert doc.get("session_ip") == "172.30.0.55"
    assert out.get("session_ip") == "172.30.0.55" or doc.get("session_ip") == "172.30.0.55"


@pytest.mark.asyncio
async def test_lookup_live_session_by_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    """Active session for a container IP is found while expires_at is in the future."""
    store = FakeRbiMongoStore()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    now = datetime.now(timezone.utc)
    await store.update_one(
        {"rbi_session_id": "gbl_cccccccccccccccc"},
        {
            "$set": {
                "rbi_session_id": "gbl_cccccccccccccccc",
                "kasm_id": "gbl_cccccccccccccccc",
                "status": "active",
                "session_ip": "172.30.0.77",
                "requester_user_id": "bob",
                "tenant_id": "global",
                "expires_at": now + timedelta(minutes=10),
                "created_at": now,
            }
        },
        upsert=True,
    )
    row = await rbi_service.find_active_session_by_ip("172.30.0.77", tenant_id="global")
    assert row is not None
    assert row.get("requester_user_id") == "bob"
    assert row.get("rbi_session_id") == "gbl_cccccccccccccccc"
