"""P1: per-user sessions and fresh tickets (no shared policy user)."""

from __future__ import annotations

import re
from unittest.mock import AsyncMock

import pytest

from sidecar.app import config, rbi_service
from sidecar.app.rbi import engine as rbi_engine
from sidecar.app.rbi import goblin_hop as hop

_ANON_KEY_RE = re.compile(r"^anon:[^:]+:[0-9a-f]{16}$")


def _anon_base_common_setup(monkeypatch: pytest.MonkeyPatch, *, nat_ip: str) -> list[str]:
  open_calls: list[str] = []
  session_seq = 0

  async def _open(tenant: str, user: str, url: str | None, **kwargs):  # noqa: ARG001
    nonlocal session_seq
    session_seq += 1
    open_calls.append(user)
    sid = f"gbl_{session_seq:016x}"
    return {
      "rbi_session_id": sid,
      "kasm_id": sid,
      "connect_url": f"https://hop/s/{sid}/?t=ticket-{session_seq}",
      "reused": False,
      "engine": "goblin",
    }

  reuse_calls: list[tuple[str, str]] = []

  async def _find(tenant: str, uid: str, *, target_url: str | None = None):  # noqa: ARG001
    reuse_calls.append((tenant, uid))
    return {
      "rbi_session_id": "gbl_existing",
      "kasm_id": "gbl_existing",
      "tenant_id": tenant,
      "requester_user_id": uid,
      "engine": "goblin",
      "target_url": target_url or "https://example.com",
    }

  monkeypatch.setattr(rbi_engine, "open_for_user", _open)
  monkeypatch.setattr(rbi_service, "find_active_session_for_user", _find)
  monkeypatch.setattr(rbi_service, "count_active_sessions", AsyncMock(return_value=0))
  monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=True))
  monkeypatch.setattr(rbi_service, "count_active_sessions_soft", AsyncMock(return_value=0))
  monkeypatch.setattr(rbi_service, "resolve_image", AsyncMock(return_value=("firefox", "firefox")))
  monkeypatch.setattr(rbi_service, "persist_rbi_session_doc", AsyncMock(return_value={}))
  monkeypatch.setattr(rbi_service, "enforce_anonymous_rbi_rate", AsyncMock(return_value=False))
  monkeypatch.setattr(
    rbi_service,
    "enforce_anonymous_rbi_per_ip_capacity",
    AsyncMock(return_value=False),
  )
  monkeypatch.setattr(config, "RBI_MAX_ANON_SESSIONS_PER_IP", 3)
  return open_calls


@pytest.mark.asyncio
async def test_two_users_get_distinct_hop_keys(monkeypatch: pytest.MonkeyPatch) -> None:
  calls: list[tuple[str, str]] = []

  async def _open(tenant: str, user: str, url: str | None, **kwargs):  # noqa: ARG001
    calls.append((tenant, user))
    return {
      "rbi_session_id": f"gbl_{user[:16].ljust(16, '0')}",
      "kasm_id": f"gbl_{user[:16].ljust(16, '0')}",
      "connect_url": f"https://hop/?t={user}",
      "reused": False,
      "engine": "goblin",
    }

  monkeypatch.setattr(rbi_engine, "open_for_user", _open)
  monkeypatch.setattr(rbi_service, "find_active_session_for_user", AsyncMock(return_value=None))
  monkeypatch.setattr(rbi_service, "count_active_sessions", AsyncMock(return_value=0))
  monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=True))
  monkeypatch.setattr(rbi_service, "count_active_sessions_soft", AsyncMock(return_value=0))
  monkeypatch.setattr(rbi_service, "resolve_image", AsyncMock(return_value=("firefox", "firefox")))
  monkeypatch.setattr(rbi_service, "persist_rbi_session_doc", AsyncMock(return_value={}))

  await rbi_service.create_or_reuse_saas_rbi_session(
    url="https://example.com",
    user_id="alice",
    tenant_id="acme",
    client_ip="10.0.0.1",
  )
  await rbi_service.create_or_reuse_saas_rbi_session(
    url="https://example.com",
    user_id="bob",
    tenant_id="acme",
    client_ip="10.0.0.2",
  )
  assert calls[0][1] == "alice"
  assert calls[1][1] == "bob"
  assert calls[0] != calls[1]


@pytest.mark.asyncio
async def test_same_user_reuse_mints_fresh_ticket(monkeypatch: pytest.MonkeyPatch) -> None:
  from types import SimpleNamespace

  monkeypatch.setattr(
    rbi_engine,
    "issue_fresh_ticket",
    AsyncMock(return_value="https://hop/s1/?t=fresh-one"),
  )
  monkeypatch.setattr(rbi_service, "count_active_sessions_soft", AsyncMock(return_value=1))
  doc = {
    "rbi_session_id": "gbl_0123456789abcdef",
    "kasm_id": "gbl_0123456789abcdef",
    "tenant_id": "acme",
    "requester_user_id": "alice",
    "engine": "goblin",
    "target_url": "https://example.com",
  }
  monkeypatch.setattr(rbi_service, "find_active_session_for_user", AsyncMock(return_value=doc))

  async def _list_running():
    return (
      hop.Session(
        id="gbl_0123456789abcdef",
        connect_url="",
        image_id="firefox",
        status="running",
      ),
    )

  monkeypatch.setattr(rbi_engine, "hop_client", lambda: SimpleNamespace(list_sessions=_list_running))
  handoff = await rbi_service.create_or_reuse_saas_rbi_session(
    url="https://example.com",
    user_id="alice",
    tenant_id="acme",
    client_ip="10.0.0.1",
  )
  assert handoff["status"] == "reuse"
  assert "t=fresh-one" in handoff["connect_url"]


@pytest.fixture
def mock_client(monkeypatch: pytest.MonkeyPatch) -> hop.GoblinHop:
    client = hop.GoblinHop("https://hop", "test-token-32charactersxxxxxx", forbidden_hosts=frozenset())
    monkeypatch.setattr(rbi_engine, "hop_client", lambda: client)
    return client


@pytest.mark.asyncio
async def test_engine_open_returns_ticket_in_connect_url(mock_client: hop.GoblinHop, monkeypatch: pytest.MonkeyPatch) -> None:
  monkeypatch.setattr(
    mock_client,
    "open_for_user",
    AsyncMock(
      return_value=hop.Session(
        id="gbl_0123456789abcdef",
        connect_url="https://hop/s/?t=ticket-raw",
        image_id="firefox",
      )
    ),
  )
  out = await rbi_engine.open_for_user("t1", "alice", "https://example.com")
  assert "t=ticket-raw" in out["connect_url"]


@pytest.mark.asyncio
async def test_same_ip_anonymous_ephemeral_hop_keys(monkeypatch: pytest.MonkeyPatch) -> None:
  nat_ip = "203.0.113.9"
  open_calls = _anon_base_common_setup(monkeypatch, nat_ip=nat_ip)
  handoff_mock = AsyncMock(side_effect=rbi_engine.RbiUnavailableError("skip reuse"))
  monkeypatch.setattr(rbi_engine, "issue_fresh_ticket", handoff_mock)

  h1 = await rbi_service.create_or_reuse_saas_rbi_session(
    url="https://example.com",
    user_id="",
    tenant_id="global",
    client_ip=nat_ip,
  )
  h2 = await rbi_service.create_or_reuse_saas_rbi_session(
    url="https://example.com",
    user_id="",
    tenant_id="global",
    client_ip=nat_ip,
  )
  assert len(open_calls) == 2
  assert all(_ANON_KEY_RE.match(u) for u in open_calls)
  assert open_calls[0].startswith(f"anon:{nat_ip}:")
  assert open_calls[1].startswith(f"anon:{nat_ip}:")
  assert open_calls[0] != open_calls[1]
  assert open_calls[0] not in open_calls[1]
  assert h1.get("status") != "reuse"
  assert h2.get("status") != "reuse"
  assert h1.get("reason") != "max_sessions_per_user"
  assert h2.get("reason") != "max_sessions_per_user"
  handoff_mock.assert_not_called()


@pytest.mark.asyncio
async def test_anonymous_per_ip_concurrent_cap(monkeypatch: pytest.MonkeyPatch) -> None:
  nat_ip = "203.0.113.9"
  _anon_base_common_setup(monkeypatch, nat_ip=nat_ip)
  monkeypatch.setattr(
    rbi_service,
    "enforce_anonymous_rbi_per_ip_capacity",
    AsyncMock(side_effect=[False, False, False, True]),
  )

  for _ in range(3):
    out = await rbi_service.create_or_reuse_saas_rbi_session(
      url="https://example.com",
      user_id="",
      tenant_id="global",
      client_ip=nat_ip,
    )
    assert out.get("reason") != "max_anon_sessions_per_ip"

  blocked = await rbi_service.create_or_reuse_saas_rbi_session(
    url="https://example.com",
    user_id="",
    tenant_id="global",
    client_ip=nat_ip,
  )
  assert blocked.get("status") == "capacity_full"
  assert blocked.get("reason") == "max_anon_sessions_per_ip"


@pytest.mark.asyncio
async def test_anonymous_rate_limit_still_applies(monkeypatch: pytest.MonkeyPatch) -> None:
  monkeypatch.setattr(rbi_service, "enforce_anonymous_rbi_rate", AsyncMock(return_value=True))
  handoff = await rbi_service.create_or_reuse_saas_rbi_session(
    url="https://example.com",
    user_id="",
    tenant_id="global",
    client_ip="203.0.113.9",
  )
  assert handoff.get("status") == "create_failed"
  assert handoff.get("reason") == "rate_limited"


@pytest.mark.asyncio
async def test_anonymous_without_ip_rate_limited(monkeypatch: pytest.MonkeyPatch) -> None:
  monkeypatch.setattr(rbi_service, "enforce_anonymous_rbi_rate", AsyncMock(return_value=True))
  handoff = await rbi_service.create_or_reuse_saas_rbi_session(
    url="https://example.com",
    user_id="anonymous",
    tenant_id="global",
    client_ip=None,
  )
  assert handoff.get("status") == "create_failed"
  assert handoff.get("reason") in ("rate_limited", "identity_required")