"""W3-R1 round 2: poll-token ticket binding, anonymous pending keys, C-1 status allowlist."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rbi_pending
from sidecar.app import rbi_service
from sidecar.app.data_plane_guard import data_plane_path_allowed
from sidecar.app.rbi import engine as rbi_engine
from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore
from sidecar.tests.test_admin_routes_coverage import PolicyRedis

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def rbi_async_env(monkeypatch: pytest.MonkeyPatch, jwt_key_paths):
    # R3 / P2: poll tokens need real key material (the committed RSA example PEM).
    store = FakeRbiMongoStore()
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", "http://10.0.0.79")
    monkeypatch.setattr(config_mod, "SAAS_RBI_MINUTES", 15)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 4)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS_PER_USER", 2)
    monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=True))
    return store, redis


def _fast_open(sid: str = "gbl_poll0000000001"):
    async def _open(*_a, **_k):
        await asyncio.sleep(0.01)
        return {
            "rbi_session_id": sid,
            "kasm_id": sid,
            "connect_url": f"https://hop.example/s/{sid}/?t=ticket-{sid}",
            "reused": False,
            "engine": "goblin",
            "user_key": "global:alice",
        }

    return _open


@pytest.mark.asyncio
async def test_no_poll_token_never_returns_connect_url(
    monkeypatch: pytest.MonkeyPatch, rbi_async_env
) -> None:
    """P1: status without the signed poll token must not yield the Goblin ticket."""
    monkeypatch.setattr(rbi_engine, "open_for_user", _fast_open())
    monkeypatch.setattr(rbi_service, "find_active_session_for_user", AsyncMock(return_value=None))
    monkeypatch.setattr(rbi_service, "RBI_LAUNCH_IDLE_CANCEL_SEC", 30)

    handoff = await rbi_service.begin_saas_rbi_launch(
        url="https://risky.example/",
        user_id="alice",
        tenant_id="global",
        client_ip="10.0.0.8",
    )
    launch_id = handoff["launch_id"]
    token = handoff.get("poll_token")
    assert token, "begin_saas_rbi_launch must mint a poll_token"

    # Arm create with the real requester token, wait until ready.
    armed = await rbi_service.saas_rbi_launch_status(
        launch_id, poll_token=token, client_ip="10.0.0.8"
    )
    assert armed is not None
    for _ in range(50):
        st = await rbi_service.saas_rbi_launch_status(
            launch_id, poll_token=token, client_ip="10.0.0.8"
        )
        if st and st.get("status") == "ready":
            break
        await asyncio.sleep(0.02)
    # Force ready state in store if race: redeem must still require the token.
    raw = await rbi_service._launch_store_get(launch_id)
    assert raw is not None
    raw["status"] = "ready"
    raw["connect_url"] = "https://hop.example/s/forced/?t=secret-ticket"
    raw["ticket_redeemed"] = False
    await rbi_service._launch_store_set(launch_id, raw)

    bare = await rbi_service.saas_rbi_launch_status(launch_id)
    assert bare is not None
    assert not bare.get("connect_url"), "no token → no ticket"


@pytest.mark.asyncio
async def test_wrong_requester_poll_neither_arms_nor_returns_ticket(
    monkeypatch: pytest.MonkeyPatch, rbi_async_env
) -> None:
    """P1: another caller must not arm create or receive connect_url."""
    opened: list[str] = []

    async def _open(*_a, **_k):
        opened.append("opened")
        await asyncio.sleep(0.01)
        return {
            "rbi_session_id": "gbl_wrong000000001",
            "kasm_id": "gbl_wrong000000001",
            "connect_url": "https://hop.example/s/wrong/?t=ticket",
            "reused": False,
            "engine": "goblin",
            "user_key": "global:alice",
        }

    monkeypatch.setattr(rbi_engine, "open_for_user", _open)
    monkeypatch.setattr(rbi_service, "find_active_session_for_user", AsyncMock(return_value=None))
    monkeypatch.setattr(rbi_service, "RBI_LAUNCH_IDLE_CANCEL_SEC", 0.2)

    handoff = await rbi_service.begin_saas_rbi_launch(
        url="https://risky.example/",
        user_id="alice",
        tenant_id="global",
        client_ip="10.0.0.8",
    )
    launch_id = handoff["launch_id"]
    # Attacker uses no token / wrong IP — must not arm.
    bad = await rbi_service.saas_rbi_launch_status(
        launch_id, poll_token="not-a-real-token", client_ip="10.0.0.99"
    )
    assert bad is None or not bad.get("connect_url")
    store = await rbi_service._launch_store_get(launch_id)
    assert store is not None
    assert store.get("last_poll_at") is None, "wrong requester must not arm the create"

    await asyncio.sleep(0.35)
    store2 = await rbi_service._launch_store_get(launch_id)
    assert store2 is not None
    assert store2.get("status") == "cancelled"
    assert not opened, "create must not run when only a stranger polled"


@pytest.mark.asyncio
async def test_connect_url_redeem_once(
    monkeypatch: pytest.MonkeyPatch, rbi_async_env
) -> None:
    """P1: connect_url is returned once; a second redeem gets no ticket."""
    monkeypatch.setattr(rbi_engine, "open_for_user", _fast_open("gbl_once0000000001"))
    monkeypatch.setattr(rbi_service, "find_active_session_for_user", AsyncMock(return_value=None))
    monkeypatch.setattr(rbi_service, "RBI_LAUNCH_IDLE_CANCEL_SEC", 30)

    handoff = await rbi_service.begin_saas_rbi_launch(
        url="https://risky.example/",
        user_id="alice",
        tenant_id="global",
        client_ip="10.0.0.8",
    )
    launch_id = handoff["launch_id"]
    token = handoff["poll_token"]

    await rbi_service.saas_rbi_launch_status(
        launch_id, poll_token=token, client_ip="10.0.0.8"
    )
    ready = None
    for _ in range(80):
        ready = await rbi_service.saas_rbi_launch_status(
            launch_id, poll_token=token, client_ip="10.0.0.8"
        )
        if ready and ready.get("status") == "ready" and ready.get("connect_url"):
            break
        await asyncio.sleep(0.02)
    assert ready and ready.get("connect_url"), "first redeem must return the ticket"

    second = await rbi_service.saas_rbi_launch_status(
        launch_id, poll_token=token, client_ip="10.0.0.8"
    )
    assert second is not None
    assert second.get("status") == "ready"
    assert not second.get("connect_url"), "second redeem → no ticket"


@pytest.mark.asyncio
async def test_two_anonymous_users_same_ip_do_not_share_pending(
    monkeypatch: pytest.MonkeyPatch, rbi_async_env
) -> None:
    """P1 / F-049: never key anonymous requesters with a shared 'anonymous' suffix."""
    _store, _redis = rbi_async_env
    lid1 = await rbi_pending.remember_rbi_launch(
        connect_url="https://hop.example/s/1/?t=a",
        client_ip="10.0.0.50",
        dest_host="first.example",
        tenant_id="global",
        requester_user_id="anonymous",
        ephemeral_id="launch-aaa",
    )
    lid2 = await rbi_pending.remember_rbi_launch(
        connect_url="https://hop.example/s/2/?t=b",
        client_ip="10.0.0.50",
        dest_host="second.example",
        tenant_id="global",
        requester_user_id="",
        ephemeral_id="launch-bbb",
    )
    assert lid1 and lid2 and lid1 != lid2

    first = await rbi_pending.peek_rbi_launch(
        client_ip="10.0.0.50",
        requester_user_id="anonymous",
        ephemeral_id="launch-aaa",
    )
    second = await rbi_pending.peek_rbi_launch(
        client_ip="10.0.0.50",
        requester_user_id="anonymous",
        ephemeral_id="launch-bbb",
    )
    assert first is not None and first.get("url") == "https://hop.example/s/1/?t=a"
    assert second is not None and second.get("url") == "https://hop.example/s/2/?t=b"
    # Shared anonymous suffix must not be a Redis key.
    shared = await _redis.get("swg:rbi:pending:ipuser:10.0.0.50:anonymous")
    assert shared is None


def test_data_plane_allows_status_poll_pattern_only() -> None:
    """C-1 / P3: the exact browser paths on the data TLS listener only (r4 ruling f: port-aware;
    r4 ruling b: the Preparing page GET joins its status poll on that listener)."""
    tls = config_mod.SIDECAR_PILOT_TLS_PORT or 8002
    assert data_plane_path_allowed("POST", "/appeal", tls) is True
    assert data_plane_path_allowed("POST", "/appeal/rbi/sessions", tls) is True
    assert data_plane_path_allowed("GET", "/appeal/rbi/launch/abcdef0123456789/status", tls) is True
    assert data_plane_path_allowed("GET", "/appeal/rbi/launch/x/status", tls) is True
    assert data_plane_path_allowed("GET", "/appeal/rbi/launch/x", tls) is True
    assert data_plane_path_allowed("GET", "/appeal/rbi/launch/abcdef0123456789", tls) is True

    for port in (tls, None):
        assert data_plane_path_allowed("POST", "/rbi/sessions", port) is False
        assert data_plane_path_allowed("GET", "/appeal/rbi/sessions", port) is False
        assert data_plane_path_allowed("POST", "/appeal/rbi/launch/x/status", port) is False
        assert data_plane_path_allowed("GET", "/appeal/rbi/other", port) is False
        assert data_plane_path_allowed("GET", "/appeal/rbi/launch/x/status/extra", port) is False
    # Not on the enrolment listener, nor when the listener is not known.
    for port in (8001, None):
        assert data_plane_path_allowed("POST", "/appeal", port) is False
        assert data_plane_path_allowed("GET", "/appeal/rbi/launch/x/status", port) is False


def test_preparing_poll_uses_data_tls_when_present(monkeypatch: pytest.MonkeyPatch) -> None:
    """r4 ruling b: one origin per box. With the data TLS listener the Preparing page and its poll
    are both on https://<data>:8443; without it both on the plain appeal base."""
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "10.0.0.79")
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", "http://10.0.0.79")
    assert rbi_service.public_appeal_base_url(for_poll=True) == "https://10.0.0.79:8443"
    assert rbi_service.public_appeal_base_url(for_form=True) == "https://10.0.0.79:8443"
    # :80 fallback when TLS absent
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 0)
    assert rbi_service.public_appeal_base_url(for_poll=True) == "http://10.0.0.79"
    assert rbi_service.public_appeal_base_url(for_form=True) == "http://10.0.0.79"


def test_stack_prepare_and_sidecar_agree_on_loopback_bypass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P2 / F-170: bypass_host and _resolve_appeal_bypass_host match for explicit loopback."""
    import importlib.util

    helper_path = ROOT / "scripts" / "appliance" / "stack-prepare" / "appeal-base.py"
    spec = importlib.util.spec_from_file_location("appeal_base_helper_r2", helper_path)
    assert spec and spec.loader
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)

    data, mgmt = "10.0.0.79", "10.0.0.78"
    base = f"http://{data}"

    # Data IP set: both replace loopback with data.
    monkeypatch.setenv("SWG_DATA_IP", data)
    monkeypatch.setenv("SWG_MGMT_IP", mgmt)
    monkeypatch.setenv("APPEAL_BYPASS_HOST", "127.0.0.1")
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", base)
    sidecar = config_mod._resolve_appeal_bypass_host()
    stack = helper.bypass_host(base, "127.0.0.1", data, mgmt)
    assert sidecar == stack == data

    # Data IP unset, usable base still set: both fall through to the base host.
    monkeypatch.setenv("SWG_DATA_IP", "")
    sidecar_unset = config_mod._resolve_appeal_bypass_host()
    stack_unset = helper.bypass_host(base, "127.0.0.1", "", mgmt)
    assert sidecar_unset == stack_unset == data

    # Data IP unset and no usable base: both keep the default loopback host.
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", "")
    sidecar_default = config_mod._resolve_appeal_bypass_host()
    stack_default = helper.bypass_host("", "127.0.0.1", "", mgmt)
    assert sidecar_default == stack_default == "127.0.0.1"


def test_admin_rbi_comment_does_not_say_goblin() -> None:
    """P4: admin comment must not say Goblin."""
    text = (ROOT / "admin-ui" / "src" / "features" / "rbi" / "RbiSessions.jsx").read_text(
        encoding="utf-8"
    )
    assert "Goblin" not in text
