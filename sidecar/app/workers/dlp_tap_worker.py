"""Background worker for Wasm DLP body tap chunks (``swg:dlp:tap:chunks``)."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from typing import Any, Literal

from fastapi.responses import JSONResponse
from prometheus_client import Counter

from .. import config, database
from ..auth import Identity
from ..dlp.tap_scan import scan_tap_chunk
from ..dlp.tap_stream import (
    init_dlp_tap_stream_group,
    parse_tap_payload,
    reclaim_stale_tap_chunks,
    tap_job_to_stream_fields,
)
from ..redis_call import redis_call

logger = logging.getLogger(__name__)

swg_dlp_tap_stream_processed_total = Counter(
    "swg_dlp_tap_stream_processed_total", "DLP tap stream chunks processed"
)
swg_dlp_tap_stream_blocked_total = Counter(
    "swg_dlp_tap_stream_blocked_total", "DLP tap stream chunks blocked"
)
swg_dlp_tap_stream_dlq_total = Counter(
    "swg_dlp_tap_stream_dlq_total", "DLP tap stream chunks moved to DLQ"
)
swg_dlp_tap_stream_duplicate_skip_total = Counter(
    "swg_dlp_tap_stream_duplicate_skip_total",
    "DLP tap stream chunks skipped (already processed — idempotent reclaim)",
)

TapOutcome = Literal["block", "allow", "validation_error"]


def tap_verdict_from_result(result: Any) -> TapOutcome:
    """Classify ``scan_tap_chunk`` output for metrics (not all JSONResponse values are blocks)."""
    if isinstance(result, JSONResponse):
        if result.status_code != 200:
            return "validation_error"
        try:
            body = result.body
            if isinstance(body, (bytes, bytearray)):
                payload = json.loads(body.decode("utf-8"))
            elif isinstance(body, memoryview):
                payload = json.loads(body.tobytes().decode("utf-8"))
            else:
                payload = json.loads(body)
        except (TypeError, ValueError, json.JSONDecodeError):
            return "validation_error"
        if str(payload.get("verdict") or "").lower() == "block":
            return "block"
        return "allow"
    if isinstance(result, dict):
        if str(result.get("verdict") or "allow").lower() == "block":
            return "block"
        return "allow"
    return "allow"


def _tap_done_key(msg_key: str) -> str:
    return f"{config.DLP_TAP_DONE_PREFIX}{msg_key}"


def _tap_claim_key(msg_key: str) -> str:
    return f"{config.DLP_TAP_CLAIM_PREFIX}{msg_key}"


async def _tap_is_done(msg_key: str) -> bool:
    if database.redis_client is None:
        return False
    val = await redis_call(database.redis_client.get, _tap_done_key(msg_key))
    return bool(val)


async def _mark_tap_done(msg_key: str) -> None:
    if database.redis_client is None:
        return
    ttl = max(60, int(config.DLP_TAP_DONE_TTL_SECONDS))
    await redis_call(
        database.redis_client.set,
        _tap_done_key(msg_key),
        "1",
        ex=ttl,
    )


async def _release_tap_claim(msg_key: str) -> None:
    if database.redis_client is None:
        return
    await redis_call(database.redis_client.delete, _tap_claim_key(msg_key))


async def _claim_tap_for_processing(msg_key: str) -> bool:
    """Return True when this worker should scan; False when duplicate or in-flight elsewhere."""
    if database.redis_client is None:
        return True
    if await _tap_is_done(msg_key):
        return False
    ttl = max(30, int(config.DLP_TAP_CLAIM_TTL_SECONDS))
    claimed = await redis_call(
        database.redis_client.set,
        _tap_claim_key(msg_key),
        "1",
        nx=True,
        ex=ttl,
    )
    if claimed:
        return True
    return not await _tap_is_done(msg_key)


async def _ack_tap_message(msg_key: str) -> None:
    if database.redis_client is None:
        return
    await redis_call(
        database.redis_client.xack,
        config.DLP_TAP_STREAM_NAME,
        config.DLP_TAP_CONSUMER_GROUP,
        msg_key,
    )


async def _move_tap_to_dlq(job: dict[str, Any]) -> None:
    if database.redis_client is None:
        return
    fields = tap_job_to_stream_fields(job)
    if job.get("job_id"):
        fields["job_id"] = str(job["job_id"])
    await redis_call(
        database.redis_client.xadd,
        config.DLP_TAP_DLQ_STREAM_NAME,
        fields,
        maxlen=config.DLP_TAP_STREAM_MAXLEN,
        approximate=True,
    )
    swg_dlp_tap_stream_dlq_total.inc()


def _stable_tap_job_id(job: dict[str, Any]) -> str:
    """Job id carried inside the payload (F-038); stream ids change on every re-enqueue."""
    existing = str(job.get("job_id") or "").strip()
    if existing:
        return existing
    job_id = str(uuid.uuid4())
    job["job_id"] = job_id
    return job_id


async def _retry_or_dlq_tap_message(msg_key: str, job: dict[str, Any]) -> None:
    """Re-enqueue transient failures; DLQ after ``DLP_TAP_MAX_RETRIES`` counted by job id."""
    if database.redis_client is None:
        return
    job_id = _stable_tap_job_id(job)
    retry_count = await redis_call(
        database.redis_client.hincrby,
        config.DLP_TAP_RETRY_HASH,
        job_id,
        1,
    )
    await redis_call(database.redis_client.expire, config.DLP_TAP_RETRY_HASH, 24 * 3600)
    fields = tap_job_to_stream_fields(job)
    fields["job_id"] = job_id
    if int(retry_count) < config.DLP_TAP_MAX_RETRIES:
        await redis_call(
            database.redis_client.xadd,
            config.DLP_TAP_STREAM_NAME,
            fields,
            maxlen=config.DLP_TAP_STREAM_MAXLEN,
            approximate=True,
        )
        logger.warning(
            "DLP tap job re-enqueued msg_id=%s job_id=%s retry=%s/%s",
            msg_key,
            job_id,
            retry_count,
            config.DLP_TAP_MAX_RETRIES,
        )
    else:
        await _move_tap_to_dlq({**job, "job_id": job_id})
        logger.error(
            "DLP tap job moved to DLQ msg_id=%s job_id=%s after %s retries",
            msg_key,
            job_id,
            retry_count,
        )
    await _ack_tap_message(msg_key)
    if int(retry_count) >= config.DLP_TAP_MAX_RETRIES:
        await redis_call(database.redis_client.hdel, config.DLP_TAP_RETRY_HASH, job_id)


async def process_tap_stream_message(msg_key: str, job: dict[str, Any]) -> None:
    """Scan one tap chunk, update metrics, ACK or retry/DLQ."""
    if not await _claim_tap_for_processing(msg_key):
        if await _tap_is_done(msg_key):
            swg_dlp_tap_stream_duplicate_skip_total.inc()
            await _ack_tap_message(msg_key)
            if database.redis_client is not None:
                retry_key = str(job.get("job_id") or "").strip() or msg_key
                await redis_call(database.redis_client.hdel, config.DLP_TAP_RETRY_HASH, retry_key)
        return

    tenant_id = str(job.get("tenant_id") or "global")
    identity = Identity(
        tenant_id=tenant_id,
        user_id=str(job.get("user_id") or "envoy-wasm"),
        claims={},
        roles=[],
    )
    try:
        result = await scan_tap_chunk(
            tenant_id=tenant_id,
            identity=identity,
            url=str(job.get("url") or ""),
            method=str(job.get("method") or "POST"),
            chunk_b64=str(job.get("chunk_b64") or ""),
            offset=int(job.get("offset") or 0),
            request=None,
            correlation_id=f"tap-{msg_key}",
            scan_path="tap_stream",
        )
        swg_dlp_tap_stream_processed_total.inc()
        outcome = tap_verdict_from_result(result)
        if outcome == "block":
            swg_dlp_tap_stream_blocked_total.inc()
        await _mark_tap_done(msg_key)
        await _ack_tap_message(msg_key)
        if database.redis_client is not None:
            retry_key = str(job.get("job_id") or "").strip() or msg_key
            await redis_call(database.redis_client.hdel, config.DLP_TAP_RETRY_HASH, retry_key)
    finally:
        await _release_tap_claim(msg_key)


async def _handle_tap_stream_message(msg_key: str, job: dict[str, Any]) -> None:
    try:
        await process_tap_stream_message(msg_key, job)
    except Exception:
        logger.exception("DLP tap stream job failed msg_id=%s", msg_key)
        await _retry_or_dlq_tap_message(msg_key, job)


async def _read_tap_stream_batch(*, stream_id: str) -> list[tuple[str, dict[str, Any]]]:
    if database.redis_client is None:
        return []
    block_ms = max(1000, config.DLP_TAP_BLOCK_MS)
    kwargs: dict[str, Any] = {
        "groupname": config.DLP_TAP_CONSUMER_GROUP,
        "consumername": config.DLP_TAP_CONSUMER_NAME,
        "streams": {config.DLP_TAP_STREAM_NAME: stream_id},
        "count": config.DLP_TAP_BATCH_SIZE,
    }
    if stream_id == ">":
        kwargs["block"] = block_ms
    rows = await database.redis_client.xreadgroup(**kwargs)
    if not rows:
        return []
    batch: list[tuple[str, dict[str, Any]]] = []
    for _stream_name, messages in rows:
        for msg_id, fields in messages:
            msg_key = msg_id.decode() if isinstance(msg_id, bytes) else str(msg_id)
            batch.append((msg_key, parse_tap_payload(fields)))
    return batch


async def start_dlp_tap_worker_background() -> None:
    await init_dlp_tap_stream_group()
    await reclaim_stale_tap_chunks()


async def dlp_tap_stream_worker() -> None:
    """Consume tap chunks from Redis; scan off the classify hot path."""
    if database.redis_client is None:
        return

    while True:
        if database.shutdown_event is not None and database.shutdown_event.is_set():
            return
        try:
            # Prefer this consumer's pending entries before blocking on new messages.
            pending = await _read_tap_stream_batch(stream_id="0")
            if not pending:
                pending = await reclaim_stale_tap_chunks(count=config.DLP_TAP_BATCH_SIZE)
            if pending:
                for msg_key, job in pending:
                    await _handle_tap_stream_message(msg_key, job)
                continue

            batch = await _read_tap_stream_batch(stream_id=">")
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("DLP tap stream read failed")
            await asyncio.sleep(1)
            continue

        if not batch:
            continue

        for msg_key, job in batch:
            await _handle_tap_stream_message(msg_key, job)
