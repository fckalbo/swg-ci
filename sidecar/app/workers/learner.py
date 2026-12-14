"""Leader-only background worker: promote high-confidence allow patterns into the whitelist."""

import logging
from datetime import timedelta
from urllib.parse import urlparse

from .. import tld as tldextract  # offline public-suffix list (D6)
from prometheus_client import Counter

from .. import config, database
from ..auth import get_tenant_key
from ..classifier import wildcard_base_from_pattern
from ..redis_call import redis_call
from ..util.timezone import parse_iso_utc, utc_now

logger = logging.getLogger(__name__)

LEARNER_MANUAL_TRIGGER_KEY = "swg:learner:manual_trigger"

swg_learner_candidates_total = Counter("swg_learner_candidates_total", "Total candidate wildcards identified")
swg_learner_auto_approvals_total = Counter("swg_learner_auto_approvals_total", "Total auto-approved wildcards")
swg_learner_janitor_removed_total = Counter("swg_learner_janitor_removed_total", "Total wildcards removed by janitor")


async def request_manual_learner_run() -> None:
    """Queue a one-off learner run for the background leader (Redis flag, 10 min TTL)."""
    if database.redis_client is None:
        raise RuntimeError("Redis client not initialized")
    await redis_call(database.redis_client.set, LEARNER_MANUAL_TRIGGER_KEY, "1", ex=600)


async def consume_manual_learner_trigger() -> bool:
    """Return True when a manual trigger was pending and clear the flag."""
    if database.redis_client is None:
        return False
    deleted = await redis_call(database.redis_client.delete, LEARNER_MANUAL_TRIGGER_KEY)
    return bool(deleted)


async def run_manual_learner_if_leader() -> bool:
    """Leader-only immediate run; clears the Redis flag to avoid double execution."""
    if not database.background_leader:
        return False
    await consume_manual_learner_trigger()
    await learner_task_run()
    return True


async def learner_task_run():
    """Scan recent blocked URLs and promote high-confidence eTLD+1 wildcards.

    Aggregates blocked request URLs in a rolling window, groups by eTLD+1,
    and when subdomain diversity exceeds ``LEARNER_THRESHOLD`` for a
    pre-approved TLD, either auto-activates or suggests a ``*.{etld}`` wildcard
    (depending on ``LEARNER_AUTO_MODE`` / ``LEARNER_DRY_RUN``). Skips domains
    on the blocklist or already in active wildcards. Logs actions to MongoDB.

    Runs under the background leader only; tenant is pinned to ``global``.
    """
    # Workers are single-leader today and intentionally pinned to tenant:global
    # until multi-tenant background scheduling is implemented.
    tenant_id = "global"
    try:
        logger.info("[Learner] Starting...")
        now = utc_now()
        window_start = now - timedelta(minutes=config.LEARNER_WINDOW_MINUTES)
        urls = await database.mongo_collection.distinct(
            "url", {"verdict": "block", "timestamp": {"$gt": window_start}, "tenant_id": tenant_id}
        )
        logger.info(
            "[Learner] Found %d distinct blocked URLs in last %d minutes",
            len(urls),
            config.LEARNER_WINDOW_MINUTES,
        )
        domain_counts = {}
        for url in urls:
            try:
                parsed = urlparse(url)
                domain = parsed.netloc
                if domain:
                    extracted = tldextract.extract(domain)
                    etld_plus_1 = f"{extracted.domain}.{extracted.suffix}"
                    if etld_plus_1 not in domain_counts:
                        domain_counts[etld_plus_1] = set()
                    domain_counts[etld_plus_1].add(domain)
            except Exception:
                continue
        logger.info("[Learner] Found %d unique eTLD+1 domains", len(domain_counts))
        candidates = []
        for etld, subdomains in domain_counts.items():
            logger.debug(
                "[Learner] Checking %s: %d subdomains (threshold: %d)",
                etld,
                len(subdomains),
                config.LEARNER_THRESHOLD,
            )
            if len(subdomains) >= config.LEARNER_THRESHOLD and etld in config.PRE_APPROVED_TLDS:
                wildcard = f"*.{etld}"
                if await database.redis_client.sismember(get_tenant_key("swg:blocklist", tenant_id=tenant_id), etld):
                    logger.info("[Learner] Skipped %s (in blocklist)", wildcard)
                    continue
                if await database.redis_client.sismember(get_tenant_key("swg:active_wildcards", tenant_id=tenant_id), wildcard):
                    logger.info("[Learner] Skipped %s (already active)", wildcard)
                    continue
                candidates.append(wildcard)
        logger.info("[Learner] Found %d candidates", len(candidates))

        for wildcard in candidates:
            swg_learner_candidates_total.inc()
            if config.LEARNER_AUTO_MODE and not config.LEARNER_DRY_RUN:
                await database.redis_client.sadd(get_tenant_key("swg:active_wildcards", tenant_id=tenant_id), wildcard)
                await database.redis_client.sadd(
                    get_tenant_key("swg:active_wildcard_bases", tenant_id=tenant_id), wildcard_base_from_pattern(wildcard)
                )
                await database.redis_client.hset(get_tenant_key("swg:wildcard_meta", tenant_id=tenant_id), wildcard, now.isoformat())
                from ..policy.cache_invalidation import invalidate_domain_cache_pattern

                await invalidate_domain_cache_pattern(tenant_id, wildcard)
                if config.EDGE_POLICY_ENABLED:
                    from ..edge_policy.hooks import schedule_edge_policy_rebuild

                    schedule_edge_policy_rebuild(tenant_id)
                swg_learner_auto_approvals_total.inc()
                logger.info("[Learner] Added %s to active wildcards (AUTO MODE)", wildcard)
            else:
                await database.redis_client.sadd(get_tenant_key("swg:suggested_wildcards", tenant_id=tenant_id), wildcard)
                logger.info("[Learner] Added %s to suggested wildcards (DRY RUN)", wildcard)

            await database.mongo_collection.database["learner_actions"].insert_one(
                {
                    "wildcard": wildcard,
                    "tenant_id": tenant_id,
                    "timestamp": now,
                    "action": "auto_approved" if config.LEARNER_AUTO_MODE and not config.LEARNER_DRY_RUN else "suggested",
                }
            )
        logger.info("[Learner] Completed successfully")
    except Exception:
        logger.exception("[Learner] Error")


async def learner_task():
    """Periodic scheduler for :func:`learner_task_run`.

    Sleeps ``LEARNER_SCHEDULE_SECONDS`` between runs and exits when this
    process loses the background leader lock.
    """
    while True:
        if not database.background_leader:
            logger.info("Learner task exiting (leadership lost)")
            break
        if await consume_manual_learner_trigger():
            logger.info("[Learner] Manual trigger consumed from Redis")
            await learner_task_run()
        if not await database.sleep_with_leader_check(config.LEARNER_SCHEDULE_SECONDS):
            logger.info("Learner task exiting during sleep (leadership lost)")
            break
        await learner_task_run()


async def janitor_task():
    """Weekly cleanup of stale active wildcards.

    Removes wildcards from Redis active sets when ``wildcard_meta`` last-seen
    is older than 60 days, archives them in MongoDB, and increments the janitor
    Prometheus counter. Exits when leadership is lost.

    Tenant is pinned to ``global``.
    """
    # Workers are single-leader today and intentionally pinned to tenant:global.
    tenant_id = "global"
    while True:
        if not database.background_leader:
            logger.info("Janitor task exiting (leadership lost)")
            break
        if not await database.sleep_with_leader_check(7 * 24 * 3600):
            logger.info("Janitor task exiting during sleep (leadership lost)")
            break
        try:
            now = utc_now()
            cutoff = now - timedelta(days=60)
            active_wildcards = await database.redis_client.smembers(get_tenant_key("swg:active_wildcards", tenant_id=tenant_id))
            for wildcard in active_wildcards:
                last_seen_str = await database.redis_client.hget(get_tenant_key("swg:wildcard_meta", tenant_id=tenant_id), wildcard)
                if last_seen_str:
                    last_seen = parse_iso_utc(last_seen_str)
                    if last_seen and last_seen < cutoff:
                        await database.redis_client.srem(get_tenant_key("swg:active_wildcards", tenant_id=tenant_id), wildcard)
                        await database.redis_client.srem(
                            get_tenant_key("swg:active_wildcard_bases", tenant_id=tenant_id), wildcard_base_from_pattern(wildcard)
                        )
                        await database.redis_client.hdel(get_tenant_key("swg:wildcard_meta", tenant_id=tenant_id), wildcard)
                        from ..policy.cache_invalidation import invalidate_domain_cache_pattern

                        await invalidate_domain_cache_pattern(tenant_id, wildcard)
                        if config.EDGE_POLICY_ENABLED:
                            from ..edge_policy.hooks import schedule_edge_policy_rebuild

                            schedule_edge_policy_rebuild(tenant_id)
                        await database.mongo_collection.database["archived_wildcards"].insert_one(
                            {"wildcard": wildcard, "tenant_id": tenant_id, "archived_at": now, "last_seen": last_seen}
                        )
                        swg_learner_janitor_removed_total.inc()
        except Exception:
            logger.exception("Janitor task error")
