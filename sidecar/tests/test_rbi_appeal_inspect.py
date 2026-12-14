"""Unit tests for appeal → Inspect in RBI and shared RBI session helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from bson import ObjectId
from fastapi import HTTPException
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import rbi_service
from sidecar.app.rbi import engine as rbi_engine
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore as _RbiStore


class _AppealsStore:
    def __init__(self, docs: list[dict] | None = None):
        self.docs = list(docs or [])

    async def find_one(self, filt):
        for d in self.docs:
            if all(d.get(k) == v for k, v in filt.items()):
                return d
        return None

    async def update_one(self, filt, update):
        d = await self.find_one(filt)
        if not d:
            return SimpleNamespace(modified_count=0)
        if "$set" in update:
            d.update(update["$set"])
        return SimpleNamespace(modified_count=1)

    def find(self, filt):
        store = self

        class _Cur:
            def sort(self, *_a, **_k):
                return self

            def skip(self, *_n):
                return self

            def limit(self, *_n):
                return self

            async def to_list(self, length=None):
                out = [d for d in store.docs if all(d.get(k) == v for k, v in filt.items())]
                return out[: (length or 200)]

        return _Cur()

    async def count_documents(self, filt):
        return sum(1 for d in self.docs if all(d.get(k) == v for k, v in filt.items()))


@pytest.fixture
def rbi_env(monkeypatch):
    store = _RbiStore()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=True))
    monkeypatch.setattr(
        rbi_service,
        "list_rbi_images",
        AsyncMock(
            return_value=[
                {"image_id": "ff-1", "friendly_name": "Firefox", "enabled": True},
                {"image_id": "ch-1", "friendly_name": "Chrome", "enabled": True},
            ]
        ),
    )
    monkeypatch.setattr(
        rbi_engine,
        "open_for_user",
        AsyncMock(
            return_value={
                "kasm_id": "gbl_0123456789abcdef",
                "rbi_session_id": "gbl_0123456789abcdef",
                "connect_url": "https://hop.example/s1/?t=ticket",
                "reused": False,
                "engine": "goblin",
            }
        ),
    )
    monkeypatch.setattr(rbi_service, "find_active_session_for_user", AsyncMock(return_value=None))
    monkeypatch.setattr(rbi_service, "destroy_rbi_session", AsyncMock(return_value=True))
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 2)
    monkeypatch.setattr(config_mod, "RBI_INSPECT_MINUTES", 20)
    monkeypatch.setattr(config_mod, "GOBLIN_HOP_URL", "https://goblin-control:8443")
    return store


@pytest.mark.asyncio
async def test_create_tracked_session_records_purpose(rbi_env):
    session = await rbi_service.create_tracked_rbi_session(
        url="https://blocked.example/path",
        duration_minutes=20,
        purpose=rbi_service.PURPOSE_APPEAL_INSPECT,
        created_by="reviewer-1",
        tenant_id="global",
        appeal_id="appeal-1",
        browser="firefox",
    )
    assert session["kasm_id"] == "gbl_0123456789abcdef"
    assert session["purpose"] == "appeal_inspect"
    assert session["appeal_id"] == "appeal-1"
    assert session["image_name"] == "Firefox"
    assert rbi_env.docs[0]["purpose"] == "appeal_inspect"


@pytest.mark.asyncio
async def test_capacity_exhausted(rbi_env, monkeypatch):
    # pf23-rbi-admin: same admin switching host ends the other-host session (staff parity).
    # Global capacity is still enforced when a *different* requester already holds the only seat.
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 1)
    monkeypatch.setattr(rbi_engine, "destroy", AsyncMock(return_value=True))
    opens = [
        {
            "kasm_id": "gbl_capa00000000001",
            "rbi_session_id": "gbl_capa00000000001",
            "connect_url": "https://hop.example/s1/?t=a",
            "reused": False,
            "engine": "goblin",
        },
        {
            "kasm_id": "gbl_capb00000000002",
            "rbi_session_id": "gbl_capb00000000002",
            "connect_url": "https://hop.example/s2/?t=b",
            "reused": False,
            "engine": "goblin",
        },
    ]
    monkeypatch.setattr(rbi_engine, "open_for_user", AsyncMock(side_effect=opens))
    await rbi_service.create_tracked_rbi_session(
        url="https://a.example",
        duration_minutes=15,
        purpose=rbi_service.PURPOSE_ADMIN,
        created_by="admin",
        tenant_id="global",
        requester_user_id="admin",
    )
    out = await rbi_service.create_tracked_rbi_session(
        url="https://b.example",
        duration_minutes=15,
        purpose=rbi_service.PURPOSE_ADMIN,
        created_by="admin",
        tenant_id="global",
        requester_user_id="admin",
    )
    assert out["rbi_session_id"] == "gbl_capb00000000002"
    assert "b.example" in (out.get("target_url") or out.get("url") or "")
    ended = [d for d in rbi_env.docs if d.get("status") == "ended"]
    assert any(d.get("rbi_session_id") == "gbl_capa00000000001" for d in ended)

    # A second requester still hits the global pool (RBI_MAX_SESSIONS=1).
    with pytest.raises(HTTPException) as ei:
        await rbi_service.create_tracked_rbi_session(
            url="https://c.example",
            duration_minutes=15,
            purpose=rbi_service.PURPOSE_ADMIN,
            created_by="other",
            tenant_id="global",
            requester_user_id="other",
        )
    assert ei.value.status_code == 429
    assert ei.value.detail["reason"] == "max_sessions"


@pytest.mark.asyncio
async def test_capacity_exhausted_same_host(rbi_env, monkeypatch):
    # Capacity must also refuse a second session on the same host.
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 1)
    await rbi_service.create_tracked_rbi_session(
        url="https://a.example/one",
        duration_minutes=15,
        purpose=rbi_service.PURPOSE_ADMIN,
        created_by="admin",
        tenant_id="global",
    )
    with pytest.raises(HTTPException) as ei:
        await rbi_service.create_tracked_rbi_session(
            url="https://a.example/two",
            duration_minutes=15,
            purpose=rbi_service.PURPOSE_ADMIN,
            created_by="admin",
            tenant_id="global",
        )
    assert ei.value.status_code == 429


@pytest.mark.asyncio
async def test_rbi_unavailable(rbi_env, monkeypatch):
    monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=False))
    with pytest.raises(HTTPException) as ei:
        await rbi_service.create_tracked_rbi_session(
            url="https://a.example",
            duration_minutes=15,
            purpose=rbi_service.PURPOSE_ADMIN,
            created_by="admin",
            tenant_id="global",
        )
    assert ei.value.status_code == 503


def test_missing_url_rejected_by_inspect_path(rbi_env, monkeypatch, tmp_path):
    """Appeal with empty URL returns 422 from inspect endpoint."""
    oid = ObjectId()
    appeals = _AppealsStore(
        [
            {
                "_id": oid,
                "url": "   ",
                "tenant_id": "t-acme",
                "user_id": "alice",
                "status": "pending",
                "wildcard_pattern": "*.empty.example",
                "reason": "x",
                "created_at": datetime.now(timezone.utc),
            }
        ]
    )
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "appeals_collection", appeals)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="t-acme", sub="reviewer")
    with TestClient(app_main.app) as client:
        r = client.post(
            f"/admin/appeals/{oid}/inspect",
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 422


def test_appeals_inspect_happy_path_and_edges(monkeypatch, rbi_env, tmp_path):
    oid = ObjectId()
    appeals = _AppealsStore(
        [
            {
                "_id": oid,
                "url": "https://malware.example/landing",
                "tenant_id": "t-acme",
                "user_id": "alice",
                "status": "pending",
                "wildcard_pattern": "*.malware.example",
                "reason": "need for work",
                "created_at": datetime.now(timezone.utc),
            }
        ]
    )
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "appeals_collection", appeals)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "RBI_INSPECT_MINUTES", 20)

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="t-acme", sub="reviewer")
    headers = {"Authorization": f"Bearer {tok}"}

    with TestClient(app_main.app) as client:
        r = client.get("/admin/appeals?status=pending", headers=headers)
        assert r.status_code == 200, r.text
        row = r.json()["appeals"][0]
        assert row["appeal_id"] == str(oid)
        assert row.get("inspected_at") is None

        r = client.post(f"/admin/appeals/{oid}/inspect", headers=headers)
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["status"] == "created"
        assert body["idempotent"] is False
        assert body["session"]["purpose"] == "appeal_inspect"
        assert body["session"]["connect_url"]
        assert appeals.docs[0].get("inspected_by") == "reviewer"
        assert appeals.docs[0].get("inspect_kasm_id") == "gbl_0123456789abcdef"
        assert len(rbi_env.docs) == 1

        # Reuse active session
        r2 = client.post(f"/admin/appeals/{oid}/inspect", headers=headers)
        assert r2.status_code == 201, r2.text
        assert r2.json().get("idempotent") is True
        assert len(rbi_env.docs) == 1

        # Missing appeal
        r3 = client.post(f"/admin/appeals/{ObjectId()}/inspect", headers=headers)
        assert r3.status_code == 404

        # Invalid id
        r4 = client.post("/admin/appeals/not-an-oid/inspect", headers=headers)
        assert r4.status_code == 422

        # Cross-tenant denied for non-admin
        other = ObjectId()
        appeals.docs.append(
            {
                "_id": other,
                "url": "https://other.example/",
                "tenant_id": "t-other",
                "user_id": "bob",
                "status": "pending",
                "wildcard_pattern": "*.other.example",
                "reason": "x",
                "created_at": datetime.now(timezone.utc),
            }
        )
        r5 = client.post(f"/admin/appeals/{other}/inspect", headers=headers)
        assert r5.status_code == 403


def test_appeals_inspect_requires_auth(monkeypatch, rbi_env):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "appeals_collection", _AppealsStore([]))
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    with TestClient(app_main.app) as client:
        r = client.post(f"/admin/appeals/{ObjectId()}/inspect")
    assert r.status_code in (401, 403)


def test_appeals_inspect_capacity_429(monkeypatch, rbi_env, tmp_path):
    oid = ObjectId()
    appeals = _AppealsStore(
        [
            {
                "_id": oid,
                "url": "https://full.example/",
                "tenant_id": "t-acme",
                "user_id": "alice",
                "status": "pending",
                "wildcard_pattern": "*.full.example",
                "reason": "x",
                "created_at": datetime.now(timezone.utc),
            }
        ]
    )
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "appeals_collection", appeals)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 1)
    # Fill global capacity with an existing active session document.
    rbi_env.docs.append(
        {
            "kasm_id": "already-active",
            "status": "active",
            "purpose": "admin",
            "created_at": datetime.now(timezone.utc),
        }
    )

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="t-acme", sub="reviewer")
    with TestClient(app_main.app) as client:
        r = client.post(
            f"/admin/appeals/{oid}/inspect",
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 429
