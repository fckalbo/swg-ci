from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from sidecar.app.rbi import engine as rbi_engine
from sidecar.app.rbi import goblin_hop as hop


@pytest.fixture
def mock_client(monkeypatch: pytest.MonkeyPatch) -> hop.GoblinHop:
    client = hop.GoblinHop("https://hop", "test-token-32charactersxxxxxx", forbidden_hosts=frozenset())
    monkeypatch.setattr(rbi_engine, "hop_client", lambda: client)
    return client


@pytest.mark.asyncio
async def test_open_for_user_reuse(mock_client: hop.GoblinHop, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mock_client,
        "open_for_user",
        AsyncMock(
            return_value=hop.Session(
                id="gbl_0123456789abcdef",
                connect_url="https://hop/s1/?t=ticket",
                image_id="firefox",
                ticket_expires_at="2099-01-01T00:00:00Z",
            )
        ),
    )
    out = await rbi_engine.open_for_user("t1", "alice", "https://example.com")
    assert out["reused"] is True
    assert out["engine"] == "goblin"
    assert "t=" in out["connect_url"]


@pytest.mark.asyncio
async def test_open_for_user_fresh_ticket(mock_client: hop.GoblinHop, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mock_client,
        "open_for_user",
        AsyncMock(
            return_value=hop.Session(
                id="gbl_aabbccddeeff0011",
                connect_url="https://hop/s2/?t=fresh",
                image_id="firefox",
                ticket_expires_at=None,
            )
        ),
    )
    out = await rbi_engine.open_for_user("t1", "alice", "https://example.com")
    assert out["reused"] is False
    assert out["rbi_session_id"] == "gbl_aabbccddeeff0011"


@pytest.mark.asyncio
async def test_anonymous_rate_limit_capacity(mock_client: hop.GoblinHop, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mock_client,
        "open_for_user",
        AsyncMock(
            side_effect=hop.CapacityFull(
                "max",
                capacity_reason="max_sessions",
                retry_after=None,
                active=2,
                max_sessions=2,
            )
        ),
    )
    with pytest.raises(rbi_engine.RbiCapacityError):
        await rbi_engine.open_for_user("global", "anonymous", "https://example.com")