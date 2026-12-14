"""Leader-only Redis stream consumer for deferred heavy-model classification."""

import logging
from datetime import datetime, timezone
from prometheus_client import Counter

from .. import config, database
from ..auth import get_tenant_key
from ..classifier import (
    fetch_page_text,
    call_triton,
    generate_embedding,
    milvus_search_async,
    TRITON_URL_HEAVY,
)

logger = logging.getLogger(__name__)

swg_offline_heavy_processed_total = Counter("swg_offline_heavy_processed_total", "Total offline heavy tasks processed")
swg_offline_heavy_blocked_total = Counter("swg_offline_heavy_blocked_total", "Total offline heavy tasks that resulted in block")
swg_offline_heavy_retries_total = Counter("swg_offline_heavy_retries_total", "Total offline heavy message retries")
swg_offline_heavy_dlq_total = Counter("swg_offline_heavy_dlq_total", "Total offline heavy messages moved to DLQ")


async def init_offline_heavy_stream_group():
    """Ensure the Redis consumer group exists for the offline heavy stream.

    Creates ``OFFLINE_HEAVY_STREAM_NAME`` / ``OFFLINE_HEAVY_CONSUMER_GROUP`` with
    ``mkstream=True``. Ignores ``BUSYGROUP`` if the group already exists.
    """
    try:
        await database.redis_client.xgroup_create(
            name=config.OFFLINE_HEAVY_STREAM_NAME,
            groupname=config.OFFLINE_HEAVY_CONSUMER_GROUP,
            id="0",
            mkstream=True,
        )
        logger.info("Offline heavy stream group created")
    except Exception as e:
        if "BUSYGROUP" not in str(e):
            logger.warning("Offline heavy stream init skipped: %s", e, exc_info=True)


async def offline_heavy_worker():
    """Consume deferred heavy-classification jobs from a Redis stream.

    For each message: fetches page text, runs the heavy Triton model, optional
    Milvus similarity, and may block the URL in Redis when the blended score
    exceeds threshold. Acknowledges successes; retries up to 3 times then moves
    to the DLQ stream. Exits when background leadership is lost.
    """
    logger.info("Offline heavy worker started")
    # Workers are single-leader today and intentionally pinned to tenant:global.
    tenant_id = "global"
    while True:
        if not database.background_leader:
            logger.info("Offline heavy worker exiting (leadership lost)")
            break
        try:
            records = await database.redis_client.xreadgroup(
                groupname=config.OFFLINE_HEAVY_CONSUMER_GROUP,
                consumername=config.OFFLINE_HEAVY_CONSUMER_NAME,
                streams={config.OFFLINE_HEAVY_STREAM_NAME: ">"},
                count=10,
                block=5000,
            )
            if not records:
                continue

            for _, messages in records:
                for message_id, payload in messages:
                    swg_offline_heavy_processed_total.inc()
                    try:
                        url = payload.get("url", "")
                        user_id = payload.get("user_id", "anonymous")
                        msg_tenant = str(payload.get("tenant_id") or tenant_id or "global")
                        edge_score = float(payload.get("edge_score", "0.0"))
                        action = "skipped"
                        heavy_score = None
                        milvus_sim = 0.0
                        final_score = edge_score
                        # D14: an untrained heavy_ai must not write offline blocks; drain the stream only.
                        page_text = await fetch_page_text(url) if config.HEAVY_AI_IN_DECISION else None
                        if page_text:
                            heavy_score = await call_triton(url, TRITON_URL_HEAVY, input_text=page_text)
                            embedding = await generate_embedding(page_text)
                            milvus_sim = await milvus_search_async(embedding, tenant_id=msg_tenant)
                            final_score = (edge_score + heavy_score) / 2
                            if milvus_sim > 0.8:
                                final_score = min(final_score + 0.3, 1.0)
                            if final_score >= config.EDGE_BLOCK_AT:
                                await database.redis_client.setex(
                                    get_tenant_key(f"swg:blocklist:offline:{url}", tenant_id=tenant_id),
                                    config.OFFLINE_HEAVY_BLOCK_TTL_SECONDS,
                                    1,
                                )
                                # D13: no automatic Milvus insert on offline AI block.
                                action = "blocked"
                                swg_offline_heavy_blocked_total.inc()

                        await database.mongo_collection.database["offline_heavy_actions"].insert_one(
                            {
                                "url": url,
                                "user_id": user_id,
                                "tenant_id": tenant_id,
                                "heavy_score": heavy_score,
                                "milvus_sim": milvus_sim,
                                "final_score": final_score,
                                "action": action,
                                "timestamp": datetime.now(timezone.utc),
                            }
                        )
                        await database.redis_client.xack(
                            config.OFFLINE_HEAVY_STREAM_NAME,
                            config.OFFLINE_HEAVY_CONSUMER_GROUP,
                            message_id,
                        )
                        await database.redis_client.hdel(config.OFFLINE_HEAVY_RETRY_HASH, message_id)
                    except Exception as e:
                        logger.error("Offline heavy task failed: %s", e, exc_info=True)
                        try:
                            retry_count = await database.redis_client.hincrby(
                                config.OFFLINE_HEAVY_RETRY_HASH, message_id, 1
                            )
                            await database.redis_client.expire(config.OFFLINE_HEAVY_RETRY_HASH, 24 * 3600)
                            if retry_count < 3:
                                await database.redis_client.xadd(
                                    config.OFFLINE_HEAVY_STREAM_NAME,
                                    payload,
                                    maxlen=config.OFFLINE_HEAVY_STREAM_MAXLEN,
                                    approximate=True,
                                )
                                swg_offline_heavy_retries_total.inc()
                                await database.redis_client.xack(
                                    config.OFFLINE_HEAVY_STREAM_NAME,
                                    config.OFFLINE_HEAVY_CONSUMER_GROUP,
                                    message_id,
                                )
                            else:
                                await database.redis_client.xadd(
                                    config.OFFLINE_HEAVY_DLQ_STREAM_NAME,
                                    payload,
                                    maxlen=config.OFFLINE_HEAVY_STREAM_MAXLEN,
                                    approximate=True,
                                )
                                swg_offline_heavy_dlq_total.inc()
                                await database.redis_client.xack(
                                    config.OFFLINE_HEAVY_STREAM_NAME,
                                    config.OFFLINE_HEAVY_CONSUMER_GROUP,
                                    message_id,
                                )
                                await database.redis_client.hdel(config.OFFLINE_HEAVY_RETRY_HASH, message_id)
                        except Exception:
                            logger.exception("Offline heavy retry handling failed for %s", message_id)
        except Exception as e:
            logger.error("Offline heavy worker loop error: %s", e, exc_info=True)
            await database.sleep_with_leader_check(2)
