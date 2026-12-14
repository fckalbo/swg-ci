"""Redis stream queue for email ingest jobs."""

from __future__ import annotations

import logging
from typing import Any

from redis.asyncio import Redis

from settings import (
    CONSUMER_GROUP,
    CONSUMER_NAME,
    STREAM_MAXLEN,
    STREAM_NAME,
    redis_connection_kwargs,
)

logger = logging.getLogger(__name__)


async def open_stream_redis() -> Redis:
    return Redis(**redis_connection_kwargs())


async def init_consumer_group(redis: Redis) -> None:
    try:
        await redis.xgroup_create(name=STREAM_NAME, groupname=CONSUMER_GROUP, id="0", mkstream=True)
        logger.info("Created stream group %s on %s", CONSUMER_GROUP, STREAM_NAME)
    except Exception as exc:
        if "BUSYGROUP" not in str(exc):
            logger.warning("Stream group init skipped: %s", exc)


async def enqueue_eml(
    redis: Redis,
    *,
    filename: str,
    dedupe_hash: str | None,
    message_id: str = "",
) -> str | None:
    fields: dict[str, str] = {"filename": filename}
    if dedupe_hash:
        fields["dedupe_hash"] = dedupe_hash
    if message_id:
        fields["message_id"] = message_id
    msg_id = await redis.xadd(
        STREAM_NAME,
        fields,
        maxlen=STREAM_MAXLEN,
        approximate=True,
    )
    return str(msg_id)


def parse_stream_payload(raw: dict[Any, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in raw.items():
        k = key.decode() if isinstance(key, bytes) else str(key)
        v = value.decode() if isinstance(value, bytes) else str(value)
        out[k] = v
    return out


async def read_jobs(redis: Redis, *, count: int = 5, block_ms: int | None = 5000) -> list[tuple[str, dict[str, str]]]:
    """Read new stream entries (>) for this consumer.

    Note: Redis BLOCK 0 means wait forever — block_ms=0 omits BLOCK (poll once).
    """
    kwargs: dict[str, object] = {
        "groupname": CONSUMER_GROUP,
        "consumername": CONSUMER_NAME,
        "streams": {STREAM_NAME: ">"},
        "count": count,
    }
    if block_ms is not None and block_ms > 0:
        kwargs["block"] = block_ms
    records = await redis.xreadgroup(**kwargs)
    return _parse_xreadgroup_records(records)


async def read_pending_jobs(redis: Redis, *, count: int = 5) -> list[tuple[str, dict[str, str]]]:
    """Read pending entries already assigned to this consumer (0)."""
    records = await redis.xreadgroup(
        groupname=CONSUMER_GROUP,
        consumername=CONSUMER_NAME,
        streams={STREAM_NAME: "0"},
        count=count,
    )
    return _parse_xreadgroup_records(records)


async def autoclaim_stale_jobs(
    redis: Redis,
    *,
    min_idle_ms: int = 60_000,
    count: int = 10,
) -> list[tuple[str, dict[str, str]]]:
    """Reclaim pending entries idle longer than min_idle_ms (crashed consumers)."""
    try:
        result = await redis.xautoclaim(
            name=STREAM_NAME,
            groupname=CONSUMER_GROUP,
            consumername=CONSUMER_NAME,
            min_idle_time=min_idle_ms,
            start_id="0-0",
            count=count,
        )
    except Exception as exc:
        logger.warning("XAUTOCLAIM failed: %s", exc)
        return []
    # (next_start_id, messages, deleted_ids) — redis-py 5.x
    messages = result[1] if isinstance(result, (list, tuple)) and len(result) >= 2 else []
    jobs: list[tuple[str, dict[str, str]]] = []
    for message_id, payload in messages or []:
        if payload:
            jobs.append((str(message_id), parse_stream_payload(payload)))
    return jobs


def _parse_xreadgroup_records(records: Any) -> list[tuple[str, dict[str, str]]]:
    jobs: list[tuple[str, dict[str, str]]] = []
    if not records:
        return jobs
    for _stream, messages in records:
        for message_id, payload in messages:
            jobs.append((str(message_id), parse_stream_payload(payload)))
    return jobs


async def recover_stuck_stream_cursor(redis: Redis) -> int:
    """Claim stream entries newer than last-delivered when group lag is stuck at 0."""
    try:
        groups = await redis.xinfo_groups(STREAM_NAME)
    except Exception as exc:
        logger.warning("Stream group info failed: %s", exc)
        return 0
    if not groups:
        return 0
    group = groups[0]
    last_id = str(group.get("last-delivered-id") or "0-0")
    lag = int(group.get("lag") or 0)
    newest = await redis.xrevrange(STREAM_NAME, count=1)
    if not newest:
        return 0
    newest_id = str(newest[0][0])
    if newest_id <= last_id:
        return 0
    entries = await redis.xrange(STREAM_NAME, min=f"({last_id}", max="+", count=100)
    claimed = 0
    for mid, _payload in entries:
        try:
            await redis.xclaim(
                STREAM_NAME,
                CONSUMER_GROUP,
                CONSUMER_NAME,
                min_idle_time=0,
                message_ids=[mid],
            )
            claimed += 1
        except Exception as exc:
            logger.debug("XCLAIM %s skipped: %s", mid, exc)
    if claimed:
        logger.warning(
            "Recovered %d stuck stream jobs (last-delivered=%s newest=%s lag=%s)",
            claimed,
            last_id,
            newest_id,
            lag,
        )
    return claimed


async def read_jobs_for_processing(
    redis: Redis,
    *,
    count: int = 5,
    block_ms: int = 5000,
) -> list[tuple[str, dict[str, str]]]:
    """Prefer new stream entries so fresh inbox files are not starved by stale pending."""
    jobs = await read_jobs(redis, count=count, block_ms=block_ms)
    if jobs:
        return jobs
    jobs = await autoclaim_stale_jobs(redis, count=count)
    if jobs:
        return jobs
    jobs = await read_pending_jobs(redis, count=count)
    if jobs:
        return jobs
    if block_ms <= 0:
        await recover_stuck_stream_cursor(redis)
        jobs = await read_pending_jobs(redis, count=count)
        if jobs:
            return jobs
        return await read_jobs(redis, count=count, block_ms=0)
    return jobs


async def ack_job(redis: Redis, message_id: str) -> None:
    await redis.xack(STREAM_NAME, CONSUMER_GROUP, message_id)
