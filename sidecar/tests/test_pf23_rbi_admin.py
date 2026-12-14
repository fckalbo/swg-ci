"""W-4 pf23-rbi-admin: admin create matches staff other-host end; honest per-user busy text."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import BackgroundTasks, HTTPException

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rbi_service
from sidecar.app.policy import service as policy_service
from sidecar.app.policy.models import PolicyOutcome
from sidecar.app.rbi import engine as rbi_engine
from sidecar.app.rbi import goblin_hop as hop
from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore
from sidecar.tests.test_admin_routes_coverage import PolicyRedis


def _active_doc(
    *,
    sid: str,
    requester: str = "alice",
    target_url: str = "https://host-a.example/",
    purpose: str = "admin",
) -> dict:
    now = datetime.now(timezone.utc)
    return {
        "rbi_session_id": sid,
        "kasm_id": sid,
        "status": "active",
        "tenant_id": "global",
        "requester_user_id": requester,
        "created_by": requester,
        "target_url": target_url,
        "session_ip": "10.213.0.50",
        "expires_at": now + timedelta(minutes=30),
        "created_at": now - timedelta(minutes=5),
        "engine": "goblin",
        "purpose": purpose,
        "connect_url": f"https://hop.example/s/{sid}/?t=old",
    }


def _patch_goblin_list(monkeypatch: pytest.MonkeyPatch, rows: list[hop.Session]):
    async def _ok():
        return tuple(rows)

    monkeypatch.setattr(rbi_engine, "hop_client", lambda: SimpleNamespace(list_sessions=_ok))


@pytest.fixture
def admin_env(monkeypatch: pytest.MonkeyPatch):
    store = FakeRbiMongoStore()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 4)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS_PER_USER", 1)
    monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=True))
    monkeypatch.setattr(
        rbi_service,
        "list_rbi_images",
        AsyncMock(return_value=[{"image_id": "firefox", "friendly_name": "Firefox", "enabled": True}]),
    )
    return store


@pytest.mark.asyncio
async def test_admin_create_host_b_ends_host_a_same_requester(
    monkeypatch: pytest.MonkeyPatch, admin_env: FakeRbiMongoStore
) -> None:
    """F-048 / R39: admin path must end other-host sessions before the per-user cap (like staff)."""
    old = "gbl_adminhostaaaaaaa"
    admin_env.docs.append(_active_doc(sid=old, target_url="https://host-a.example/"))
    destroyed: list[str] = []

    async def _open(_tenant, _user, url, **_k):
        return {
            "rbi_session_id": "gbl_adminhostbbbbbbb",
            "kasm_id": "gbl_adminhostbbbbbbb",
            "connect_url": "https://hop.example/s/b/?t=new",
            "reused": False,
            "engine": "goblin",
            "user_key": "global:alice",
        }

    async def _destroy(sid: str) -> bool:
        destroyed.append(sid)
        return True

    monkeypatch.setattr(rbi_engine, "open_for_user", _open)
    monkeypatch.setattr(rbi_engine, "destroy", _destroy)
    monkeypatch.setattr(
        rbi_engine,
        "issue_fresh_ticket",
        AsyncMock(side_effect=AssertionError("must not reuse other-host")),
    )
    _patch_goblin_list(
        monkeypatch,
        [hop.Session(id=old, connect_url="", image_id="firefox", status="running")],
    )

    out = await rbi_service.create_tracked_rbi_session(
        url="https://host-b.example/",
        duration_minutes=15,
        purpose=rbi_service.PURPOSE_ADMIN,
        created_by="alice",
        tenant_id="global",
        requester_user_id="alice",
    )

    assert out["rbi_session_id"] == "gbl_adminhostbbbbbbb"
    assert "host-b.example" in (out.get("target_url") or out.get("url") or "")
    assert old in destroyed or any(
        d.get("rbi_session_id") == old and d.get("status") == "ended" for d in admin_env.docs
    )


@pytest.mark.asyncio
async def test_admin_same_host_still_reuses(
    monkeypatch: pytest.MonkeyPatch, admin_env: FakeRbiMongoStore
) -> None:
    sid = "gbl_adminsamehost0001"
    admin_env.docs.append(_active_doc(sid=sid, target_url="https://same.example/old"))
    monkeypatch.setattr(
        rbi_engine,
        "issue_fresh_ticket",
        AsyncMock(return_value="https://hop.example/s/same/?t=fresh"),
    )
    monkeypatch.setattr(
        rbi_engine,
        "open_for_user",
        AsyncMock(side_effect=AssertionError("must reuse same-host session")),
    )
    monkeypatch.setattr(
        rbi_engine,
        "destroy",
        AsyncMock(side_effect=AssertionError("must not destroy same-host")),
    )
    _patch_goblin_list(
        monkeypatch,
        [hop.Session(id=sid, connect_url="", image_id="firefox", status="running")],
    )

    out = await rbi_service.create_tracked_rbi_session(
        url="https://same.example/new",
        duration_minutes=15,
        purpose=rbi_service.PURPOSE_ADMIN,
        created_by="alice",
        tenant_id="global",
        requester_user_id="alice",
    )

    assert out.get("reused") is True
    assert out["rbi_session_id"] == sid
    assert "t=fresh" in (out.get("connect_url") or "")


@pytest.mark.asyncio
async def test_admin_other_requester_unaffected(
    monkeypatch: pytest.MonkeyPatch, admin_env: FakeRbiMongoStore
) -> None:
    bob_sid = "gbl_adminbob00000001"
    admin_env.docs.append(
        _active_doc(sid=bob_sid, requester="bob", target_url="https://host-a.example/")
    )
    destroyed: list[str] = []

    async def _open(_tenant, _user, url, **_k):
        return {
            "rbi_session_id": "gbl_adminalice000001",
            "kasm_id": "gbl_adminalice000001",
            "connect_url": "https://hop.example/s/a/?t=new",
            "reused": False,
            "engine": "goblin",
            "user_key": "global:alice",
        }

    async def _destroy(sid: str) -> bool:
        destroyed.append(sid)
        return True

    monkeypatch.setattr(rbi_engine, "open_for_user", _open)
    monkeypatch.setattr(rbi_engine, "destroy", _destroy)
    _patch_goblin_list(
        monkeypatch,
        [hop.Session(id=bob_sid, connect_url="", image_id="firefox", status="running")],
    )

    out = await rbi_service.create_tracked_rbi_session(
        url="https://host-b.example/",
        duration_minutes=15,
        purpose=rbi_service.PURPOSE_ADMIN,
        created_by="alice",
        tenant_id="global",
        requester_user_id="alice",
    )

    assert out["rbi_session_id"] == "gbl_adminalice000001"
    assert bob_sid not in destroyed
    bob_row = next(d for d in admin_env.docs if d["rbi_session_id"] == bob_sid)
    assert bob_row["status"] == "active"


@pytest.mark.asyncio
async def test_anon_ip_keyed_path_unchanged(
    monkeypatch: pytest.MonkeyPatch, admin_env: FakeRbiMongoStore
) -> None:
    """Anonymous IP-keyed SaaS path must not end another person's sessions via admin helper."""
    open_calls: list[str] = []
    destroyed: list[str] = []
    nat_ip = "203.0.113.44"

    async def _open(_tenant, user, url, **_k):
        open_calls.append(user)
        return {
            "rbi_session_id": f"gbl_anon{len(open_calls):012d}",
            "kasm_id": f"gbl_anon{len(open_calls):012d}",
            "connect_url": f"https://hop.example/s/{len(open_calls)}/?t=new",
            "reused": False,
            "engine": "goblin",
            "user_key": user,
            "session_ip": f"10.213.0.{len(open_calls)}",
        }

    monkeypatch.setattr(rbi_engine, "open_for_user", _open)
    monkeypatch.setattr(rbi_engine, "destroy", AsyncMock(side_effect=lambda sid: destroyed.append(sid) or True))
    monkeypatch.setattr(rbi_service, "enforce_anonymous_rbi_rate", AsyncMock(return_value=False))
    monkeypatch.setattr(
        rbi_service, "enforce_anonymous_rbi_per_ip_capacity", AsyncMock(return_value=False)
    )
    _patch_goblin_list(monkeypatch, [])

    h1 = await rbi_service.create_or_reuse_saas_rbi_session(
        url="https://example.com/",
        user_id="",
        tenant_id="global",
        client_ip=nat_ip,
    )
    h2 = await rbi_service.create_or_reuse_saas_rbi_session(
        url="https://example.com/",
        user_id="",
        tenant_id="global",
        client_ip=nat_ip,
    )
    assert h1.get("status") in ("ok", "preparing", "reuse") or h1.get("rbi_session_id")
    assert h2.get("status") in ("ok", "preparing", "reuse") or h2.get("rbi_session_id")
    assert len(open_calls) == 2
    assert open_calls[0] != open_calls[1]
    assert all(u.startswith(f"anon:{nat_ip}:") for u in open_calls)
    assert destroyed == []


def test_capacity_busy_html_per_user_is_not_seats_busy() -> None:
    html = rbi_service.capacity_busy_html(
        active=1,
        max_sessions=2,
        target_url="https://x.example/",
        reason="max_sessions_per_user",
    )
    low = html.lower()
    assert "you already have a safe-browser window open" in low
    assert "seats are busy" not in low
    assert "capacity limit" not in low


def test_capacity_busy_html_global_keeps_seats_busy() -> None:
    html = rbi_service.capacity_busy_html(
        active=2, max_sessions=2, target_url="https://x.example/", reason="max_sessions"
    )
    low = html.lower()
    assert "seats are busy" in low
    assert "capacity" in low
    assert "you already have a safe-browser window open" not in low


def test_capacity_busy_html_per_user_fr_ar() -> None:
    fr = rbi_service.capacity_busy_html(
        active=1, max_sessions=2, reason="max_sessions_per_user", locale="fr-FR"
    )
    ar = rbi_service.capacity_busy_html(
        active=1, max_sessions=2, reason="max_sessions_per_user", locale="ar-SA"
    )
    assert "fenêtre de navigateur sécurisé" in fr.lower() or "navigateur sécurisé" in fr.lower()
    assert "لديك بالفعل" in ar or "نافذة" in ar
    assert "seats are busy" not in fr.lower()
    assert "seats are busy" not in ar.lower()


@pytest.mark.asyncio
async def test_rbi_decision_uses_per_user_busy_page(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(policy_service.config, "RBI_OVERFLOW_ACTION", "busy_page")

    async def _handoff(**_kwargs):
        return {
            "status": "capacity_full",
            "active": 1,
            "max_sessions": 2,
            "reason": "max_sessions_per_user",
        }

    monkeypatch.setattr(rbi_service, "begin_saas_rbi_launch", _handoff)
    clf = MagicMock()
    clf.log_and_update_wildcard = MagicMock()
    clf._timing_emit = MagicMock()

    decision = await policy_service._rbi_decision(
        clf=clf,
        url="https://chatgpt.com/",
        method="GET",
        score=0.0,
        reason="saas_rbi_host",
        hit_type="saas_rbi_host",
        background_tasks=BackgroundTasks(),
        user_id="u1",
        peer_ip="10.0.0.1",
        ja3_hash="",
        channel="web",
        _timing=None,
    )
    assert decision.outcome == PolicyOutcome.BLOCK
    html = (decision.response.get("block_html") or "").lower()
    assert "you already have a safe-browser window open" in html
    assert "seats are busy" not in html
