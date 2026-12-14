"""whitelist_feed worker: Tranco auto-refresh scheduler."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.workers import whitelist_feed as wf


@pytest.mark.asyncio
async def test_run_tranco_refresh_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """No-op when WHITELIST_TRANCO_AUTO_REFRESH is false."""
    monkeypatch.setattr(config_mod, "WHITELIST_TRANCO_AUTO_REFRESH", False)
    assert await wf.run_tranco_whitelist_refresh_once() == 0


@pytest.mark.asyncio
async def test_run_tranco_refresh_merges_and_fanout(monkeypatch: pytest.MonkeyPatch) -> None:
    """Refresh downloads, merges, refreshes local cache, and updates gauge."""
    monkeypatch.setattr(config_mod, "WHITELIST_TRANCO_AUTO_REFRESH", True)
    monkeypatch.setattr(config_mod, "WHITELIST_TRANCO_URL", "https://example.com/list.zip")
    monkeypatch.setattr(config_mod, "WHITELIST_TRANCO_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "WHITELIST_TRANCO_HTTP_TIMEOUT_SECONDS", 30.0)
    monkeypatch.setattr(
        "sidecar.app.workers.whitelist_feed.whitelist_manager.run_tranco_refresh_to_redis",
        AsyncMock(return_value=42),
    )
    monkeypatch.setattr(
        "sidecar.app.workers.whitelist_feed.whitelist_local.refresh_tenant_from_redis",
        AsyncMock(),
    )
    monkeypatch.setattr(
        "sidecar.app.workers.whitelist_feed.whitelist_local.publish_reload",
        AsyncMock(),
    )
    monkeypatch.setattr(wf, "update_whitelist_domains_gauge", AsyncMock())
    assert await wf.run_tranco_whitelist_refresh_once("global") == 42


@pytest.mark.asyncio
async def test_update_whitelist_domains_gauge(monkeypatch: pytest.MonkeyPatch) -> None:
    """Gauge reflects Redis SCARD."""
    r = MagicMock()
    r.scard = AsyncMock(return_value=12345)
    monkeypatch.setattr(database_mod, "redis_client", r)
    await wf.update_whitelist_domains_gauge("global")
    assert wf.swg_whitelist_domains_total._value.get() == 12345


@pytest.mark.asyncio
async def test_whitelist_feed_task_exits_without_leader(monkeypatch: pytest.MonkeyPatch) -> None:
    """Task exits immediately when not background leader."""
    monkeypatch.setattr(database_mod, "background_leader", False)
    await wf.whitelist_feed_task()


@pytest.mark.asyncio
async def test_whitelist_feed_task_sleep_loses_leader(monkeypatch: pytest.MonkeyPatch) -> None:
    """Task exits when leadership is lost during sleep."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(config_mod, "WHITELIST_TRANCO_INTERVAL_SECONDS", 1)
    monkeypatch.setattr(wf, "run_tranco_whitelist_refresh_once", AsyncMock(return_value=0))

    async def lose_leader(_t):
        database_mod.background_leader = False
        return False

    monkeypatch.setattr(database_mod, "sleep_with_leader_check", lose_leader)
    await wf.whitelist_feed_task()
