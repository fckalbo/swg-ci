"""domain_blocklist_feed worker: hosts-style blocklist ingestion."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.workers import domain_blocklist_feed as dbl


def test_parse_hosts_line_variants() -> None:
    """Hosts-style lines normalize to domains."""
    from sidecar.app.whitelist_manager import parse_hosts_line

    assert parse_hosts_line("0.0.0.0 evil.com") == "evil.com"
    assert parse_hosts_line("127.0.0.1 localhost") is None
    assert parse_hosts_line("# comment") is None
    assert parse_hosts_line("0.0.0.0 ads.example.com # inline") == "ads.example.com"


@pytest.mark.asyncio
async def test_fetch_domain_blocklist_domains_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    """Parse hosts file body into domains."""
    body = b"0.0.0.0 bad.test\n# skip\nplain.example\n"

    class Resp:
        status_code = 200

        def raise_for_status(self):
            return None

        async def aiter_bytes(self):
            yield body

    class StreamCtx:
        async def __aenter__(self):
            return Resp()

        async def __aexit__(self, *_args):
            return None

    client = MagicMock()
    client.stream = MagicMock(return_value=StreamCtx())
    monkeypatch.setattr("sidecar.app.workers.domain_blocklist_feed.classifier.http_client", client)
    domains, errs = await dbl.fetch_domain_blocklist_domains("src", "http://feed")
    assert "bad.test" in domains and "plain.example" in domains
    assert not errs


@pytest.mark.asyncio
async def test_run_domain_blocklist_feed_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """No-op when DOMAIN_BLOCKLIST_FEED_ENABLED is false."""
    monkeypatch.setattr(config_mod, "DOMAIN_BLOCKLIST_FEED_ENABLED", False)
    assert await dbl.run_domain_blocklist_feed_once() == 0


@pytest.mark.asyncio
async def test_run_domain_blocklist_feed_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ingestion merges domains and fan-out local cache."""
    monkeypatch.setattr(config_mod, "DOMAIN_BLOCKLIST_FEED_ENABLED", True)
    monkeypatch.setattr(config_mod, "DOMAIN_BLOCKLIST_FEED_MAX_DOMAINS", 10)
    monkeypatch.setattr(config_mod, "DOMAIN_BLOCKLIST_FEED_SOURCES", {"s": "http://x"})

    async def fetch_domains(source, url):
        return ["evil.test", "evil.test", "other.test"], []

    monkeypatch.setattr(dbl, "fetch_domain_blocklist_domains", fetch_domains)
    monkeypatch.setattr(
        "sidecar.app.workers.domain_blocklist_feed.whitelist_manager.merge_domains_into_blocklist_redis",
        AsyncMock(return_value=2),
    )
    monkeypatch.setattr(
        "sidecar.app.workers.domain_blocklist_feed.blocklist_local.refresh_tenant_from_redis",
        AsyncMock(),
    )
    monkeypatch.setattr(
        "sidecar.app.workers.domain_blocklist_feed.blocklist_local.publish_reload",
        AsyncMock(),
    )
    monkeypatch.setattr(dbl, "update_blocklist_domains_gauge", AsyncMock())
    assert await dbl.run_domain_blocklist_feed_once("global") == 2


@pytest.mark.asyncio
async def test_update_blocklist_domains_gauge(monkeypatch: pytest.MonkeyPatch) -> None:
    """Gauge reflects Redis SCARD."""
    r = MagicMock()
    r.scard = AsyncMock(return_value=999)
    monkeypatch.setattr(database_mod, "redis_client", r)
    await dbl.update_blocklist_domains_gauge("global")
    assert dbl.swg_blocklist_domains_total._value.get() == 999


@pytest.mark.asyncio
async def test_domain_blocklist_feed_task_exits_without_leader(monkeypatch: pytest.MonkeyPatch) -> None:
    """Task exits immediately when not background leader."""
    monkeypatch.setattr(database_mod, "background_leader", False)
    await dbl.domain_blocklist_feed_task()
