"""Tests for policy_set_scan SSCAN helpers."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import policy_set_scan


@pytest.mark.asyncio
async def test_scan_set_members_uses_sscan(monkeypatch: pytest.MonkeyPatch) -> None:
    r = MagicMock()
    calls = {"n": 0}

    async def fake_sscan(key, cursor=0, count=1000):
        calls["n"] += 1
        if cursor == 0:
            return (0, {"Example.COM", "b.org"})
        return (0, [])

    r.sscan = AsyncMock(side_effect=fake_sscan)
    monkeypatch.setattr(policy_set_scan.database, "redis_client", r)

    out = await policy_set_scan.scan_set_members("swg:whitelist:global")
    assert out == frozenset({"example.com", "b.org"})
    assert calls["n"] == 1
