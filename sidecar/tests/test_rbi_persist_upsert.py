"""Mongo upsert semantics for RBI session persistence."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest

from sidecar.app import database as database_mod
from sidecar.app import rbi_service
from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore


@pytest.mark.asyncio
async def test_persist_upsert_rejects_set_and_setoninsert_path_conflict(monkeypatch: pytest.MonkeyPatch) -> None:
    store = FakeRbiMongoStore()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    with pytest.raises(ValueError, match="conflict"):
        await store.update_one(
            {"rbi_session_id": "gbl_0123456789abcdef"},
            {"$set": {"created_at": datetime.now(timezone.utc)}, "$setOnInsert": {"created_at": datetime.now(timezone.utc)}},
            upsert=True,
        )


@pytest.mark.asyncio
async def test_persist_rbi_session_doc_upserts_without_created_at_in_set(monkeypatch: pytest.MonkeyPatch) -> None:
    store = FakeRbiMongoStore()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    created = {
        "rbi_session_id": "gbl_0123456789abcdef",
        "kasm_id": "gbl_0123456789abcdef",
        "connect_url": "https://hop/s1/?t=ticket",
        "reused": False,
        "engine": "goblin",
        "expires_at": "2099-06-01T00:00:00Z",
    }
    out = await rbi_service.persist_rbi_session_doc(
        created=created,
        url="https://example.com",
        duration_minutes=15,
        purpose="admin",
        created_by="admin",
        tenant_id="global",
        requester_user_id="alice",
    )
    assert out["connect_url"] == created["connect_url"]
    assert len(store.docs) == 1
    assert "created_at" in store.docs[0]
    assert "t=" not in (store.docs[0].get("connect_url") or "")


@pytest.mark.asyncio
async def test_persist_rbi_reuse_updates_same_row(monkeypatch: pytest.MonkeyPatch) -> None:
    store = FakeRbiMongoStore()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    sid = "gbl_0123456789abcdef"
    await store.insert_one(
        {
            "rbi_session_id": sid,
            "kasm_id": sid,
            "status": "active",
            "created_at": datetime.now(timezone.utc),
            "expires_at": datetime(2099, 1, 1, tzinfo=timezone.utc),
        }
    )
    created = {
        "rbi_session_id": sid,
        "kasm_id": sid,
        "connect_url": "https://hop/s1/?t=fresh",
        "reused": True,
        "engine": "goblin",
        "expires_at": "2099-06-01T00:00:00Z",
    }
    await rbi_service.persist_rbi_session_doc(
        created=created,
        url="https://example.com",
        duration_minutes=15,
        purpose="admin",
        created_by="admin",
        tenant_id="global",
        requester_user_id="alice",
    )
    assert len(store.docs) == 1
    assert store.docs[0]["reused"] is True