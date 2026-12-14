"""threat_feed worker helpers and ingestion."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.workers import threat_feed as tf


def test_normalize_and_hash() -> None:
    """Verify normalize and hash."""
    assert tf.normalize_threat_feed_url("  x  ") == "x"
    assert len(tf.threat_feed_hash("https://a.com")) == 64


@pytest.mark.asyncio
async def test_fetch_threat_feed_urls_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify fetch threat feed urls ok."""
    body = b"#c\nhttps://a.com\nhttps://b.com\nnoturl\n"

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
    monkeypatch.setattr("sidecar.app.workers.threat_feed.classifier.http_client", client)
    urls, errs = await tf.fetch_threat_feed_urls("src", "http://feed")
    assert "https://a.com" in urls and "https://b.com" in urls
    assert not errs


@pytest.mark.asyncio
async def test_fetch_threat_feed_urls_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify fetch threat feed urls http error."""
    client = MagicMock()
    client.get = AsyncMock(side_effect=RuntimeError("net"))
    monkeypatch.setattr("sidecar.app.workers.threat_feed.classifier.http_client", client)
    urls, errs = await tf.fetch_threat_feed_urls("src", "http://feed")
    assert urls == [] and errs


@pytest.mark.asyncio
async def test_cleanup_index_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify cleanup index empty."""
    r = MagicMock()
    r.smembers = AsyncMock(return_value=set())
    monkeypatch.setattr(database_mod, "redis_client", r)
    await tf.cleanup_threat_feed_index_and_update_gauge()


@pytest.mark.asyncio
async def test_cleanup_index_prunes_stale(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify cleanup index prunes stale."""
    r = MagicMock()
    r.smembers = AsyncMock(return_value={"h1", "h2"})
    r.exists = AsyncMock(side_effect=[1, 0])
    r.srem = AsyncMock()
    monkeypatch.setattr(database_mod, "redis_client", r)
    await tf.cleanup_threat_feed_index_and_update_gauge()
    r.srem.assert_called()


@pytest.mark.asyncio
async def test_run_threat_feed_ingestion_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify run threat feed ingestion disabled."""
    monkeypatch.setattr(config_mod, "THREAT_FEED_ENABLED", False)
    await tf.run_threat_feed_ingestion_once()


@pytest.mark.asyncio
async def test_run_threat_feed_ingestion_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify run threat feed ingestion writes."""
    monkeypatch.setattr(config_mod, "THREAT_FEED_ENABLED", True)
    monkeypatch.setattr(config_mod, "THREAT_FEED_MAX_URLS", 10)
    monkeypatch.setattr(config_mod, "THREAT_FEED_SOURCES", {"s": "http://x"})

    async def fetch_urls(source, url):
        return ["https://evil.test"], []

    monkeypatch.setattr(tf, "fetch_threat_feed_urls", fetch_urls)
    r = MagicMock()
    r.setex = AsyncMock()
    r.sadd = AsyncMock()
    monkeypatch.setattr(database_mod, "redis_client", r)
    ins = AsyncMock()
    monkeypatch.setattr(
        database_mod,
        "mongo_collection",
        MagicMock(database={"threat_feed_ingestion": MagicMock(insert_one=ins)}),
    )
    monkeypatch.setattr(tf, "cleanup_threat_feed_index_and_update_gauge", AsyncMock())
    await tf.run_threat_feed_ingestion_once()
    r.setex.assert_called()


@pytest.mark.asyncio
async def test_threat_feed_task_exits_without_leader(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify threat feed task exits without leader."""
    monkeypatch.setattr(database_mod, "background_leader", False)
    await tf.threat_feed_ingestion_task()


@pytest.mark.asyncio
async def test_threat_feed_task_sleep_loses_leader(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify threat feed task sleep loses leader."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(config_mod, "THREAT_FEED_INTERVAL_SECONDS", 1)
    monkeypatch.setattr(tf, "run_threat_feed_ingestion_once", AsyncMock())

    async def lose_leader(_t):
        database_mod.background_leader = False
        return False

    monkeypatch.setattr(database_mod, "sleep_with_leader_check", lose_leader)
    await tf.threat_feed_ingestion_task()
