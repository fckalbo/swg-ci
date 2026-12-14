"""W-4 pf21-rbi-leak: dead Goblin containers must stop counting toward RBI capacity."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rbi_service
from sidecar.app.policy import source_identity
from sidecar.app.rbi import engine as rbi_engine
from sidecar.app.rbi import goblin_hop as hop
from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore
from sidecar.tests.test_admin_routes_coverage import PolicyRedis


def _active_doc(
    *,
    sid: str,
    session_ip: str | None = "10.213.0.50",
    requester: str = "alice",
    tenant: str = "global",
    target_url: str = "https://risky.example/",
    purpose: str = "admin",
    created_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> dict:
    now = datetime.now(timezone.utc)
    return {
        "rbi_session_id": sid,
        "kasm_id": sid,
        "status": "active",
        "tenant_id": tenant,
        "requester_user_id": requester,
        "target_url": target_url,
        "session_ip": session_ip,
        "expires_at": expires_at if expires_at is not None else now + timedelta(minutes=30),
        "created_at": created_at if created_at is not None else now - timedelta(minutes=5),
        "engine": "goblin",
        "purpose": purpose,
        "connect_url": f"https://hop.example/s/{sid}/?t=old",
    }


@pytest.fixture
def leak_env(monkeypatch: pytest.MonkeyPatch):
    store = FakeRbiMongoStore()
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 1)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS_PER_USER", 1)
    monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=True))
    monkeypatch.setattr(
        rbi_service,
        "list_rbi_images",
        AsyncMock(return_value=[{"image_id": "firefox", "friendly_name": "Firefox", "enabled": True}]),
    )
    monkeypatch.setattr(rbi_service, "find_active_session_for_user", AsyncMock(return_value=None))
    return store, redis


def _patch_goblin_list(monkeypatch: pytest.MonkeyPatch, rows: list[hop.Session] | Exception):
    if isinstance(rows, Exception):

        async def _boom():
            raise rows

        list_fn = _boom
    else:

        async def _ok():
            return tuple(rows)

        list_fn = _ok

    client = SimpleNamespace(list_sessions=list_fn)
    monkeypatch.setattr(rbi_engine, "hop_client", lambda: client)


@pytest.mark.asyncio
async def test_reconcile_ends_missing_goblin_session_with_container_exited(
    monkeypatch: pytest.MonkeyPatch, leak_env
) -> None:
    store, redis = leak_env
    sid = "gbl_dead000000000001"
    store.docs.append(_active_doc(sid=sid, session_ip="10.213.0.77"))
    key = source_identity.rbi_session_by_ip_key("global", "10.213.0.77")
    redis.kv[key] = '{"session_id":"%s"}' % sid
    _patch_goblin_list(monkeypatch, [])  # Goblin reachable; session gone

    ended = await rbi_service.reconcile_active_sessions_with_goblin()

    assert ended == [sid]
    row = next(d for d in store.docs if d["rbi_session_id"] == sid)
    assert row["status"] == "ended"
    assert row["destroy_reason"] == "container_exited"
    assert key not in redis.kv
    assert await rbi_service.count_active_sessions() == 0


@pytest.mark.asyncio
async def test_reconcile_ends_goblin_reported_exited_status(
    monkeypatch: pytest.MonkeyPatch, leak_env
) -> None:
    store, _redis = leak_env
    sid = "gbl_exit000000000001"
    store.docs.append(_active_doc(sid=sid))
    _patch_goblin_list(
        monkeypatch,
        [
            hop.Session(
                id=sid,
                connect_url="",
                image_id="firefox",
                status="exited",
            )
        ],
    )

    ended = await rbi_service.reconcile_active_sessions_with_goblin()

    assert sid in ended
    row = next(d for d in store.docs if d["rbi_session_id"] == sid)
    assert row["status"] == "ended"
    assert row["destroy_reason"] == "container_exited"


@pytest.mark.asyncio
async def test_reconcile_keeps_counting_when_goblin_unreachable(
    monkeypatch: pytest.MonkeyPatch, leak_env
) -> None:
    store, redis = leak_env
    sid = "gbl_keep000000000001"
    store.docs.append(_active_doc(sid=sid, session_ip="10.213.0.88"))
    key = source_identity.rbi_session_by_ip_key("global", "10.213.0.88")
    redis.kv[key] = '{"session_id":"%s"}' % sid
    _patch_goblin_list(monkeypatch, hop.Unavailable("goblin down", status_code=503))

    ended = await rbi_service.reconcile_active_sessions_with_goblin()

    assert ended == []
    row = next(d for d in store.docs if d["rbi_session_id"] == sid)
    assert row["status"] == "active"
    assert key in redis.kv
    assert await rbi_service.count_active_sessions() == 1


@pytest.mark.asyncio
async def test_create_frees_capacity_after_container_gone(
    monkeypatch: pytest.MonkeyPatch, leak_env
) -> None:
    """Diag3 item 2: max_sessions counted dead Mongo rows → 429; reconcile before cap."""
    store, _redis = leak_env
    dead = "gbl_deadcap00000001"
    store.docs.append(_active_doc(sid=dead, requester="other"))
    _patch_goblin_list(monkeypatch, [])  # dead container not listed
    monkeypatch.setattr(
        rbi_engine,
        "open_for_user",
        AsyncMock(
            return_value={
                "rbi_session_id": "gbl_freshcap0000001",
                "kasm_id": "gbl_freshcap0000001",
                "connect_url": "https://hop.example/s/fresh/?t=new",
                "reused": False,
                "engine": "goblin",
                "user_key": "global:alice",
            }
        ),
    )

    # Without reconcile this would 429 (RBI_MAX_SESSIONS=1 and one active row).
    out = await rbi_service.create_tracked_rbi_session(
        url="https://new.example/",
        duration_minutes=15,
        purpose=rbi_service.PURPOSE_ADMIN,
        created_by="alice",
        tenant_id="global",
        requester_user_id="alice",
    )

    assert out["rbi_session_id"] == "gbl_freshcap0000001"
    dead_row = next(d for d in store.docs if d["rbi_session_id"] == dead)
    assert dead_row["status"] == "ended"
    assert dead_row["destroy_reason"] == "container_exited"


@pytest.mark.asyncio
async def test_create_still_429_when_goblin_unreachable_with_full_pool(
    monkeypatch: pytest.MonkeyPatch, leak_env
) -> None:
    store, _redis = leak_env
    store.docs.append(_active_doc(sid="gbl_full00000000001", requester="other"))
    _patch_goblin_list(monkeypatch, hop.Unavailable("timeout", status_code=503))
    monkeypatch.setattr(
        rbi_engine,
        "open_for_user",
        AsyncMock(side_effect=AssertionError("must not create when capacity unknown")),
    )

    with pytest.raises(HTTPException) as ei:
        await rbi_service.create_tracked_rbi_session(
            url="https://new.example/",
            duration_minutes=15,
            purpose=rbi_service.PURPOSE_ADMIN,
            created_by="alice",
            tenant_id="global",
            requester_user_id="alice",
        )

    assert ei.value.status_code == 429
    assert ei.value.detail["reason"] == "max_sessions"


@pytest.mark.asyncio
async def test_admin_list_reconciles_dead_sessions(
    monkeypatch: pytest.MonkeyPatch, leak_env
) -> None:
    from sidecar.app import admin_rbi

    store, _redis = leak_env
    keep = "gbl_listkeep0000001"
    gone = "gbl_listgone0000001"
    store.docs.append(_active_doc(sid=keep, session_ip="10.213.0.10"))
    store.docs.append(_active_doc(sid=gone, session_ip="10.213.0.11", requester="bob"))
    _patch_goblin_list(
        monkeypatch,
        [
            hop.Session(
                id=keep,
                connect_url="",
                image_id="firefox",
                status="running",
            )
        ],
    )
    principal = SimpleNamespace(user_id="admin", roles=["admin"], tenant_id="global")

    out = await admin_rbi.rbi_sessions_list(
        include_destroyed=False,
        purpose=None,
        principal=principal,  # type: ignore[arg-type]
    )

    ids = {s["rbi_session_id"] for s in out["sessions"]}
    assert keep in ids
    assert gone not in ids
    gone_row = next(d for d in store.docs if d["rbi_session_id"] == gone)
    assert gone_row["status"] == "ended"
    assert gone_row["destroy_reason"] == "container_exited"


# --- Round 2: TOCTOU, reuse-before-reconcile, expired active, SaaS/user paths ---


@pytest.mark.asyncio
async def test_reconcile_toctou_does_not_end_row_created_after_snapshot_start(
    monkeypatch: pytest.MonkeyPatch, leak_env
) -> None:
    """P1: a create landing between Goblin list and Mongo scan must stay active."""
    store, _redis = leak_env
    old = "gbl_oldsnap00000001"
    raced = "gbl_racesnap0000001"
    store.docs.append(_active_doc(sid=old, requester="other"))

    async def _list_then_inject():
        # Simulate a concurrent create after snapshot_started_at / during list.
        store.docs.append(
            _active_doc(
                sid=raced,
                requester="racer",
                created_at=datetime.now(timezone.utc),
            )
        )
        return ()

    client = SimpleNamespace(list_sessions=_list_then_inject)
    monkeypatch.setattr(rbi_engine, "hop_client", lambda: client)

    ended = await rbi_service.reconcile_active_sessions_with_goblin()

    assert old in ended
    assert raced not in ended
    raced_row = next(d for d in store.docs if d["rbi_session_id"] == raced)
    assert raced_row["status"] == "active"
    old_row = next(d for d in store.docs if d["rbi_session_id"] == old)
    assert old_row["status"] == "ended"
    assert old_row["destroy_reason"] == "container_exited"


@pytest.mark.asyncio
async def test_reconcile_ends_expired_active_rows_same_as_capacity_count(
    monkeypatch: pytest.MonkeyPatch, leak_env
) -> None:
    """P3: every status=active row (what count_active_sessions counts), expired or not."""
    store, _redis = leak_env
    now = datetime.now(timezone.utc)
    sid = "gbl_expiredact00001"
    store.docs.append(
        _active_doc(
            sid=sid,
            expires_at=now - timedelta(minutes=1),
            created_at=now - timedelta(hours=1),
        )
    )
    assert await rbi_service.count_active_sessions() == 1
    _patch_goblin_list(monkeypatch, [])

    ended = await rbi_service.reconcile_active_sessions_with_goblin()

    assert ended == [sid]
    row = next(d for d in store.docs if d["rbi_session_id"] == sid)
    assert row["status"] == "ended"
    assert row["destroy_reason"] == "container_exited"
    assert await rbi_service.count_active_sessions() == 0


@pytest.mark.asyncio
async def test_reconcile_keeps_destroying_until_goblin_drops_it(
    monkeypatch: pytest.MonkeyPatch, leak_env
) -> None:
    """P3b: destroying still counts until missing from Goblin's list (include_dead=False)."""
    store, _redis = leak_env
    sid = "gbl_destroying00001"
    store.docs.append(_active_doc(sid=sid))
    _patch_goblin_list(
        monkeypatch,
        [
            hop.Session(
                id=sid,
                connect_url="",
                image_id="firefox",
                status="destroying",
            )
        ],
    )

    ended = await rbi_service.reconcile_active_sessions_with_goblin()

    assert ended == []
    row = next(d for d in store.docs if d["rbi_session_id"] == sid)
    assert row["status"] == "active"
    assert await rbi_service.count_active_sessions() == 1


@pytest.fixture
def leak_env_live_find(monkeypatch: pytest.MonkeyPatch):
    """Like leak_env but keeps the real find_active_session_for_user (reuse tests)."""
    store = FakeRbiMongoStore()
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 2)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS_PER_USER", 2)
    monkeypatch.setattr(config_mod, "SAAS_RBI_MINUTES", 15)
    monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=True))
    monkeypatch.setattr(
        rbi_service,
        "list_rbi_images",
        AsyncMock(return_value=[{"image_id": "firefox", "friendly_name": "Firefox", "enabled": True}]),
    )
    return store, redis


def _fresh_open(sid: str = "gbl_freshreuse00001"):
    return AsyncMock(
        return_value={
            "rbi_session_id": sid,
            "kasm_id": sid,
            "connect_url": f"https://hop.example/s/{sid}/?t=new",
            "reused": False,
            "engine": "goblin",
            "user_key": "global:alice",
        }
    )


def _wrap_order(monkeypatch: pytest.MonkeyPatch, order: list[str]) -> None:
    real_reconcile = rbi_service.reconcile_active_sessions_with_goblin
    real_find = rbi_service.find_active_session_for_user

    async def _reconcile(*args, **kwargs):
        order.append("reconcile")
        return await real_reconcile(*args, **kwargs)

    async def _find(*args, **kwargs):
        order.append("find")
        return await real_find(*args, **kwargs)

    monkeypatch.setattr(rbi_service, "reconcile_active_sessions_with_goblin", _reconcile)
    monkeypatch.setattr(rbi_service, "find_active_session_for_user", _find)


@pytest.mark.asyncio
async def test_tracked_create_never_reuses_session_missing_from_goblin(
    monkeypatch: pytest.MonkeyPatch, leak_env_live_find
) -> None:
    """P2 tracked: reconcile before find; missing from Goblin list is never reused."""
    store, _redis = leak_env_live_find
    dead = "gbl_trackedmiss0001"
    store.docs.append(
        _active_doc(
            sid=dead,
            requester="alice",
            target_url="https://same.example/old",
            purpose="admin",
        )
    )
    _patch_goblin_list(monkeypatch, [])
    # Ticket-alive alone must not win: without reconcile-first this would reuse.
    monkeypatch.setattr(rbi_service, "goblin_session_alive", AsyncMock(return_value=True))
    monkeypatch.setattr(
        rbi_engine,
        "issue_fresh_ticket",
        AsyncMock(side_effect=AssertionError("must not issue ticket for missing session")),
    )
    monkeypatch.setattr(rbi_engine, "open_for_user", _fresh_open("gbl_trackedfresh001"))
    order: list[str] = []
    _wrap_order(monkeypatch, order)

    out = await rbi_service.create_tracked_rbi_session(
        url="https://same.example/new",
        duration_minutes=15,
        purpose=rbi_service.PURPOSE_ADMIN,
        created_by="alice",
        tenant_id="global",
        requester_user_id="alice",
    )

    assert order.index("reconcile") < order.index("find")
    assert out.get("reused") is not True
    assert out["rbi_session_id"] == "gbl_trackedfresh001"
    dead_row = next(d for d in store.docs if d["rbi_session_id"] == dead)
    assert dead_row["status"] == "ended"
    assert dead_row["destroy_reason"] == "container_exited"


@pytest.mark.asyncio
async def test_saas_create_never_reuses_session_missing_from_goblin(
    monkeypatch: pytest.MonkeyPatch, leak_env_live_find
) -> None:
    """P2/P4 SaaS: reconcile before find; missing from Goblin list is never reused."""
    store, _redis = leak_env_live_find
    dead = "gbl_saasmiss0000001"
    store.docs.append(
        _active_doc(
            sid=dead,
            requester="alice",
            target_url="https://same.example/old",
            purpose="saas_rbi",
        )
    )
    _patch_goblin_list(monkeypatch, [])
    monkeypatch.setattr(rbi_service, "goblin_session_alive", AsyncMock(return_value=True))
    monkeypatch.setattr(
        rbi_engine,
        "issue_fresh_ticket",
        AsyncMock(side_effect=AssertionError("must not issue ticket for missing session")),
    )
    monkeypatch.setattr(rbi_engine, "open_for_user", _fresh_open("gbl_saasfresh000001"))
    order: list[str] = []
    _wrap_order(monkeypatch, order)

    handoff = await rbi_service.create_or_reuse_saas_rbi_session(
        url="https://same.example/new",
        user_id="alice",
        tenant_id="global",
        client_ip="10.0.0.5",
    )

    assert order.index("reconcile") < order.index("find")
    assert handoff.get("status") != "reuse"
    assert handoff.get("reused") is not True
    assert handoff.get("rbi_session_id") == "gbl_saasfresh000001"
    dead_row = next(d for d in store.docs if d["rbi_session_id"] == dead)
    assert dead_row["status"] == "ended"
    assert dead_row["destroy_reason"] == "container_exited"


@pytest.mark.asyncio
async def test_user_create_never_reuses_session_missing_from_goblin(
    monkeypatch: pytest.MonkeyPatch, leak_env_live_find
) -> None:
    """P2 user path: reconcile before find; missing from Goblin list is never reused."""
    from sidecar.app import user_rbi as user_rbi_mod

    store, _redis = leak_env_live_find
    dead = "gbl_usermiss0000001"
    store.docs.append(
        _active_doc(
            sid=dead,
            requester="alice",
            tenant="t-acme",
            target_url="https://same.example/old",
            purpose="user_block",
        )
    )
    _patch_goblin_list(monkeypatch, [])
    monkeypatch.setattr(rbi_service, "goblin_session_alive", AsyncMock(return_value=True))
    monkeypatch.setattr(
        rbi_engine,
        "issue_fresh_ticket",
        AsyncMock(side_effect=AssertionError("must not issue ticket for missing session")),
    )
    monkeypatch.setattr(rbi_engine, "open_for_user", _fresh_open("gbl_userfresh000001"))
    monkeypatch.setattr(config_mod, "RBI_USER_MAX_PER_USER", 2)
    monkeypatch.setattr(config_mod, "RBI_USER_RATE_PER_HOUR", 10)
    monkeypatch.setattr(user_rbi_mod, "redis_rate_limit_count", AsyncMock(return_value=1))

    order: list[str] = []
    real_reconcile = rbi_service.reconcile_active_sessions_with_goblin
    real_find = rbi_service.find_active_session_for_user

    async def _reconcile(*args, **kwargs):
        order.append("reconcile")
        return await real_reconcile(*args, **kwargs)

    async def _find(*args, **kwargs):
        order.append("find")
        return await real_find(*args, **kwargs)

    monkeypatch.setattr(rbi_service, "reconcile_active_sessions_with_goblin", _reconcile)
    monkeypatch.setattr(rbi_service, "find_active_session_for_user", _find)
    monkeypatch.setattr(user_rbi_mod, "reconcile_active_sessions_with_goblin", _reconcile)
    monkeypatch.setattr(user_rbi_mod, "find_active_session_for_user", _find)
    monkeypatch.setattr(user_rbi_mod, "create_tracked_rbi_session", rbi_service.create_tracked_rbi_session)

    # Drive the user create path without HTTP: authorise + same call order as the route.
    async def _authorise(_req, _request):
        return "t-acme", "alice"

    monkeypatch.setattr(user_rbi_mod, "_authorise", _authorise)
    monkeypatch.setattr(user_rbi_mod, "_wants_form", lambda _r: False)

    req = user_rbi_mod.UserRbiCreateRequest(
        url="https://same.example/new",
        appeal_token="x" * 32,
        csrf_token="y" * 16,
    )
    monkeypatch.setattr(user_rbi_mod, "_json_request", AsyncMock(return_value=req))

    class _Req:
        pass

    out = await user_rbi_mod.user_rbi_sessions_create(_Req())  # type: ignore[arg-type]
    body = out.body if hasattr(out, "body") else None
    import json

    payload = json.loads(body.decode() if isinstance(body, (bytes, bytearray)) else body)
    session = payload["session"]

    assert order[0] == "reconcile"
    assert "find" in order
    assert order.index("reconcile") < order.index("find")
    assert session.get("reused") is not True
    assert session["rbi_session_id"] == "gbl_userfresh000001"
    dead_row = next(d for d in store.docs if d["rbi_session_id"] == dead)
    assert dead_row["status"] == "ended"
    assert dead_row["destroy_reason"] == "container_exited"


@pytest.mark.asyncio
async def test_reuse_only_when_goblin_lists_running(
    monkeypatch: pytest.MonkeyPatch, leak_env_live_find
) -> None:
    """P2: a listed non-running status (e.g. destroying) is never handed back as reused."""
    store, _redis = leak_env_live_find
    sid = "gbl_notrunning00001"
    store.docs.append(
        _active_doc(
            sid=sid,
            requester="alice",
            target_url="https://same.example/old",
            purpose="saas_rbi",
        )
    )
    _patch_goblin_list(
        monkeypatch,
        [
            hop.Session(
                id=sid,
                connect_url="",
                image_id="firefox",
                status="destroying",
            )
        ],
    )
    monkeypatch.setattr(rbi_service, "goblin_session_alive", AsyncMock(return_value=True))
    monkeypatch.setattr(
        rbi_engine,
        "issue_fresh_ticket",
        AsyncMock(side_effect=AssertionError("must not reuse non-running session")),
    )
    monkeypatch.setattr(rbi_engine, "open_for_user", _fresh_open("gbl_afterdestroy0001"))

    handoff = await rbi_service.create_or_reuse_saas_rbi_session(
        url="https://same.example/new",
        user_id="alice",
        tenant_id="global",
        client_ip="10.0.0.5",
    )

    assert handoff.get("status") != "reuse"
    assert handoff.get("reused") is not True
    assert handoff.get("rbi_session_id") == "gbl_afterdestroy0001"


@pytest.mark.asyncio
async def test_saas_create_frees_capacity_after_container_gone(
    monkeypatch: pytest.MonkeyPatch, leak_env
) -> None:
    """P4 SaaS path: dead Mongo rows must not block create after reconcile."""
    store, _redis = leak_env
    dead = "gbl_saasdeadcap0001"
    store.docs.append(_active_doc(sid=dead, requester="other"))
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 1)
    _patch_goblin_list(monkeypatch, [])
    monkeypatch.setattr(rbi_engine, "open_for_user", _fresh_open("gbl_saasnewcap00001"))

    handoff = await rbi_service.create_or_reuse_saas_rbi_session(
        url="https://new.example/",
        user_id="alice",
        tenant_id="global",
        client_ip="10.0.0.5",
    )

    assert handoff.get("status") in ("ok", "reuse")
    assert handoff.get("rbi_session_id") == "gbl_saasnewcap00001"
    dead_row = next(d for d in store.docs if d["rbi_session_id"] == dead)
    assert dead_row["status"] == "ended"
    assert dead_row["destroy_reason"] == "container_exited"
