"""Leader-only periodic domain blocklist feed ingestion (hosts-style lists)."""

from __future__ import annotations

import logging

from prometheus_client import Gauge

from .. import blocklist_local, classifier, config, database, whitelist_manager
from ..auth import get_tenant_key
from ..whitelist_manager import parse_domain_line, parse_hosts_line

logger = logging.getLogger(__name__)

swg_blocklist_domains_total = Gauge(
    "swg_blocklist_domains_total",
    "Current number of domains in the global tenant blocklist Redis set",
)


async def fetch_domain_blocklist_domains(source: str, feed_url: str) -> tuple[list[str], list[str]]:
    """Download and parse one hosts-style feed into domain strings."""
    errors: list[str] = []
    domains: list[str] = []
    try:
        body = await whitelist_manager.fetch_url_bytes_capped(
            classifier.http_client,
            feed_url,
            max_bytes=config.DOMAIN_BLOCKLIST_FEED_MAX_BYTES,
        )
        text = body.decode("utf-8", errors="replace")
        for raw_line in text.splitlines():
            domain = parse_hosts_line(raw_line) or parse_domain_line(raw_line)
            if domain:
                domains.append(domain)
    except Exception as exc:
        errors.append(f"{source}: {exc}")
    return domains, errors


async def update_blocklist_domains_gauge(tenant_id: str = "global") -> None:
    """Set ``swg_blocklist_domains_total`` from Redis ``SCARD``."""
    try:
        key = get_tenant_key("swg:blocklist", tenant_id=tenant_id)
        count = await database.redis_client.scard(key)
        swg_blocklist_domains_total.set(count)
    except Exception:
        logger.error("Blocklist domains gauge update failed", exc_info=True)


async def run_domain_blocklist_feed_once(tenant_id: str = "global") -> int:
    """Fetch configured feeds, merge domains into Redis, refresh local cache.

    No-op when ``DOMAIN_BLOCKLIST_FEED_ENABLED`` is false.
    """
    if not config.DOMAIN_BLOCKLIST_FEED_ENABLED:
        return 0
    unique_domains: list[str] = []
    seen: set[str] = set()
    all_errors: list[str] = []
    for source, feed_url in config.DOMAIN_BLOCKLIST_FEED_SOURCES.items():
        source_domains, source_errors = await fetch_domain_blocklist_domains(source, feed_url)
        if source_errors:
            logger.warning("Domain blocklist feed warning (%s): %s", source, source_errors)
            all_errors.extend(f"{source}: {e}" for e in source_errors)
        for domain in source_domains:
            if domain in seen:
                continue
            seen.add(domain)
            unique_domains.append(domain)
            if len(unique_domains) >= config.DOMAIN_BLOCKLIST_FEED_MAX_DOMAINS:
                break
        if len(unique_domains) >= config.DOMAIN_BLOCKLIST_FEED_MAX_DOMAINS:
            break
    if not unique_domains:
        await update_blocklist_domains_gauge(tenant_id)
        return 0
    merged = await whitelist_manager.merge_domains_into_blocklist_redis(
        tenant_id,
        unique_domains,
        replace=False,
    )
    await blocklist_local.refresh_tenant_from_redis(tenant_id)
    await blocklist_local.publish_reload(tenant_id)
    await update_blocklist_domains_gauge(tenant_id)
    await _save_feed_status(tenant_id, downloaded=len(unique_domains), merged=merged, errors=all_errors)
    return merged


FEED_STATUS_KEY = "swg:blocklist:feed:status"


async def _save_feed_status(tenant_id: str, *, downloaded: int, merged: int, errors: list[str]) -> None:
    """Last run, shown in Admin UI › Allow & block lists (feed card)."""
    import json
    from datetime import UTC, datetime

    r = database.redis_client
    if r is None:
        return
    try:
        await r.set(f"{FEED_STATUS_KEY}:{tenant_id}", json.dumps({
            "last_run": datetime.now(UTC).isoformat(), "downloaded": downloaded,
            "added_or_kept": merged, "errors": errors[:5],
        }))
    except Exception:
        logger.warning("could not record block-list feed status", exc_info=True)


async def feed_status(tenant_id: str = "global") -> dict:
    import json

    r = database.redis_client
    raw = await r.get(f"{FEED_STATUS_KEY}:{tenant_id}") if r is not None else None
    return {
        "enabled": bool(config.DOMAIN_BLOCKLIST_FEED_ENABLED),
        "sources": dict(config.DOMAIN_BLOCKLIST_FEED_SOURCES),
        "interval_seconds": int(config.DOMAIN_BLOCKLIST_FEED_INTERVAL_SECONDS),
        "max_domains": int(config.DOMAIN_BLOCKLIST_FEED_MAX_DOMAINS),
        "last": json.loads(raw) if raw else None,
    }


async def domain_blocklist_feed_task():
    """Periodic scheduler for :func:`run_domain_blocklist_feed_once`.

    Sleeps ``DOMAIN_BLOCKLIST_FEED_INTERVAL_SECONDS`` between runs and exits when
    background leadership is lost.
    """
    logger.info("Domain blocklist feed task started")
    tenant_id = "global"
    while True:
        if not database.background_leader:
            logger.info("Domain blocklist feed task exiting (leadership lost)")
            break
        try:
            merged = await run_domain_blocklist_feed_once(tenant_id)
            if merged:
                logger.info("Domain blocklist feed merged %s domains", merged)
        except Exception as exc:
            logger.error("Domain blocklist feed failed: %s", exc, exc_info=True)
        if not await database.sleep_with_leader_check(config.DOMAIN_BLOCKLIST_FEED_INTERVAL_SECONDS):
            logger.info("Domain blocklist feed task exiting during sleep (leadership lost)")
            break
