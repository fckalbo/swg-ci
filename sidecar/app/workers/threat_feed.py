"""Leader-only periodic ingestion of external threat-feed URLs into Redis."""

from datetime import datetime, timezone
import logging

from prometheus_client import Gauge

from .. import config, database
from ..auth import get_tenant_key
from .. import classifier
from ..classifier_utils import normalize_threat_feed_url, threat_feed_hash
from ..whitelist_manager import fetch_url_bytes_capped

logger = logging.getLogger(__name__)

swg_threat_feed_urls_total = Gauge("swg_threat_feed_urls_total", "Current number of active threat-feed URLs in Redis")


async def fetch_threat_feed_urls(source: str, feed_url: str) -> tuple[list[str], list[str]]:
    """Download and parse one threat-feed source into HTTP(S) URLs.

    Args:
        source: Logical feed name (for error messages).
        feed_url: Remote URL of a line-oriented feed file.

    Returns:
        A tuple of (parsed URLs, error strings). Comments and blank lines are skipped.
    """
    errors: list[str] = []
    urls: list[str] = []
    try:
        body = await fetch_url_bytes_capped(classifier.http_client, feed_url)
        text = body.decode("utf-8", errors="replace")
        for raw_line in text.splitlines():
            line = normalize_threat_feed_url(raw_line)
            if not line or line.startswith("#"):
                continue
            if line.startswith("http://") or line.startswith("https://"):
                urls.append(line)
    except Exception as e:
        errors.append(f"{source}: {e}")
    return urls, errors


async def cleanup_threat_feed_index_and_update_gauge():
    """Prune stale hashes from ``threat:index`` and set the URL count gauge."""
    tenant_id = "global"
    try:
        hashes = await database.redis_client.smembers(get_tenant_key("threat:index", tenant_id=tenant_id))
        if not hashes:
            swg_threat_feed_urls_total.set(0)
            return
        active_count = 0
        stale_hashes = []
        for url_hash in hashes:
            key = get_tenant_key(f"threat:{url_hash}", tenant_id=tenant_id)
            if await database.redis_client.exists(key):
                active_count += 1
            else:
                stale_hashes.append(url_hash)
        if stale_hashes:
            await database.redis_client.srem(get_tenant_key("threat:index", tenant_id=tenant_id), *stale_hashes)
        swg_threat_feed_urls_total.set(active_count)
    except Exception:
        logger.error("Threat feed index cleanup failed", exc_info=True)


async def run_threat_feed_ingestion_once():
    """Fetch all configured feeds, dedupe URLs, and write them to Redis with TTL.

    No-op when ``THREAT_FEED_ENABLED`` is false. Caps ingestion at
    ``THREAT_FEED_MAX_URLS`` and records per-source results in MongoDB.
    """
    tenant_id = "global"
    if not config.THREAT_FEED_ENABLED:
        return
    unique_urls: list[str] = []
    seen = set()
    source_added_counts: dict[str, int] = {}
    source_results = []
    for source, feed_url in config.THREAT_FEED_SOURCES.items():
        source_urls, source_errors = await fetch_threat_feed_urls(source, feed_url)
        if source_errors:
            logger.warning("Threat feed fetch warning (%s): %s", source, source_errors)
        source_added_counts[source] = 0
        source_results.append({"source": source, "urls": source_urls, "errors": source_errors})
        for url in source_urls:
            if url in seen:
                continue
            seen.add(url)
            unique_urls.append(url)
            source_added_counts[source] += 1
            if len(unique_urls) >= config.THREAT_FEED_MAX_URLS:
                break
        if len(unique_urls) >= config.THREAT_FEED_MAX_URLS:
            break
    try:
        for url in unique_urls:
            url_hash = threat_feed_hash(url)
            key = get_tenant_key(f"threat:{url_hash}", tenant_id=tenant_id)
            await database.redis_client.setex(key, config.THREAT_FEED_BLOCK_TTL_SECONDS, url)
            await database.redis_client.sadd(get_tenant_key("threat:index", tenant_id=tenant_id), url_hash)
    except Exception as e:
        logger.error("Threat feed Redis write failed: %s", e, exc_info=True)
    await cleanup_threat_feed_index_and_update_gauge()
    for result in source_results:
        try:
            await database.mongo_collection.database["threat_feed_ingestion"].insert_one(
                {
                    "timestamp": datetime.now(timezone.utc),
                    "tenant_id": tenant_id,
                    "source": result["source"],
                    "urls_added": source_added_counts.get(result["source"], 0),
                    "errors": result["errors"],
                }
            )
        except Exception:
            logger.error(
                "Threat feed ingestion log insert failed for source=%s",
                result["source"],
                exc_info=True,
            )


async def threat_feed_ingestion_task():
    """Periodic scheduler for :func:`run_threat_feed_ingestion_once`.

    Sleeps ``THREAT_FEED_INTERVAL_SECONDS`` between runs and exits when
    background leadership is lost.
    """
    logger.info("Threat feed ingestion task started")
    while True:
        if not database.background_leader:
            logger.info("Threat feed task exiting (leadership lost)")
            break
        try:
            await run_threat_feed_ingestion_once()
        except Exception as e:
            logger.error("Threat feed ingestion failed: %s", e, exc_info=True)
        if not await database.sleep_with_leader_check(config.THREAT_FEED_INTERVAL_SECONDS):
            logger.info("Threat feed task exiting during sleep (leadership lost)")
            break
