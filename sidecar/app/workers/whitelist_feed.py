"""Leader-only periodic Tranco whitelist refresh into Redis."""

from __future__ import annotations

import logging

import httpx
from prometheus_client import Gauge

from .. import classifier, config, database, whitelist_local, whitelist_manager
from ..auth import get_tenant_key

logger = logging.getLogger(__name__)

swg_whitelist_domains_total = Gauge(
    "swg_whitelist_domains_total",
    "Current number of domains in the global tenant whitelist Redis set",
)


async def update_whitelist_domains_gauge(tenant_id: str = "global") -> None:
    """Set ``swg_whitelist_domains_total`` from Redis ``SCARD``."""
    try:
        key = get_tenant_key("swg:whitelist", tenant_id=tenant_id)
        count = await database.redis_client.scard(key)
        swg_whitelist_domains_total.set(count)
    except Exception:
        logger.error("Whitelist domains gauge update failed", exc_info=True)


async def run_tranco_whitelist_refresh_once(tenant_id: str = "global") -> int:
    """Download Tranco list, merge into Redis, refresh local cache, update gauge.

    No-op when ``WHITELIST_TRANCO_AUTO_REFRESH`` is false or URL is unset.
    """
    if not config.WHITELIST_TRANCO_AUTO_REFRESH:
        return 0
    url = (config.WHITELIST_TRANCO_URL or "").strip()
    if not url:
        logger.warning("WHITELIST_TRANCO_URL not set; skipping auto refresh")
        return 0
    timeout = httpx.Timeout(config.WHITELIST_TRANCO_HTTP_TIMEOUT_SECONDS, connect=30.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        merged = await whitelist_manager.run_tranco_refresh_to_redis(
            tenant_id=tenant_id,
            url=url,
            max_domains=config.WHITELIST_TRANCO_MAX_DOMAINS,
            max_bytes=config.WHITELIST_TRANCO_MAX_BYTES,
            client=client,
        )
    await whitelist_local.refresh_tenant_from_redis(tenant_id)
    await whitelist_local.publish_reload(tenant_id)
    await update_whitelist_domains_gauge(tenant_id)
    return merged


async def whitelist_feed_task():
    """Periodic scheduler for :func:`run_tranco_whitelist_refresh_once`.

    Sleeps ``WHITELIST_TRANCO_INTERVAL_SECONDS`` between runs and exits when
    background leadership is lost.
    """
    logger.info("Whitelist Tranco feed task started")
    tenant_id = "global"
    while True:
        if not database.background_leader:
            logger.info("Whitelist feed task exiting (leadership lost)")
            break
        try:
            merged = await run_tranco_whitelist_refresh_once(tenant_id)
            if merged:
                logger.info("Tranco whitelist auto refresh merged %s domains", merged)
        except Exception as exc:
            logger.error("Tranco whitelist auto refresh failed: %s", exc, exc_info=True)
        if not await database.sleep_with_leader_check(config.WHITELIST_TRANCO_INTERVAL_SECONDS):
            logger.info("Whitelist feed task exiting during sleep (leadership lost)")
            break
