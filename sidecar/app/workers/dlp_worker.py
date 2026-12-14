"""Background worker for async DLP scan jobs (``swg:dlp:jobs`` Redis stream)."""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections.abc import AsyncIterator

from prometheus_client import Counter

from .. import config, database
from ..dlp.edge_ai import edge_ai_scan_enabled, scan_spooled_file_via_edge_ai
from ..dlp.queue import cleanup_job_spool, init_dlp_jobs_stream_group, parse_job_payload, read_spool_bytes
from ..dlp.scanner import scan_stream_async
from ..dlp.verdict import masked_samples_from_match, settle_dlp_event

logger = logging.getLogger(__name__)

swg_dlp_jobs_processed_total = Counter("swg_dlp_jobs_processed_total", "Total DLP async jobs processed")
swg_dlp_jobs_blocked_total = Counter("swg_dlp_jobs_blocked_total", "Total DLP async jobs with BLOCK verdict")
swg_dlp_jobs_dlq_total = Counter("swg_dlp_jobs_dlq_total", "Total DLP jobs moved to DLQ")


async def _spool_byte_iterator(data: bytes, chunk_size: int = 65536) -> AsyncIterator[bytes]:
    offset = 0
    while offset < len(data):
        yield data[offset : offset + chunk_size]
        offset += chunk_size


async def _scan_job_payload(job: dict) -> dict:
    tenant_id = str(job.get("tenant_id") or "global")
    correlation_id = str(job.get("correlation_id") or "")
    channel = str(job.get("channel") or "web")
    content_length = int(job.get("content_length") or 0)
    filename = job.get("filename")
    dest_host = job.get("dest_host")
    spool_backend = str(job.get("spool_backend") or "redis")

    if spool_backend == "ai_tmpfs" or (edge_ai_scan_enabled() and job.get("spool_path")):
        spool_path = str(job.get("spool_path") or "")
        return await scan_spooled_file_via_edge_ai(
            spool_path,
            tenant_id=tenant_id,
            correlation_id=correlation_id,
            channel=channel,
            filename=str(filename) if filename else None,
            dest_host=str(dest_host) if dest_host else None,
            content_length=content_length,
        )

    spool_key = str(job.get("spool_key") or "")
    spool = await read_spool_bytes(spool_key)
    return await scan_stream_async(_spool_byte_iterator(spool), tenant_id, channel=channel)


async def _process_dlp_job(job: dict) -> None:
    tenant_id = str(job.get("tenant_id") or "global")
    correlation_id = str(job.get("correlation_id") or "")
    lic_id = str(job.get("lic_id") or "open-core")
    user_id = str(job.get("user_id") or "anonymous")
    channel = str(job.get("channel") or "web")
    content_length = int(job.get("content_length") or 0)
    filename = job.get("filename")
    dest_host = job.get("dest_host")

    t0 = time.perf_counter()
    result = await _scan_job_payload(job)
    scan_ms = int((time.perf_counter() - t0) * 1000)

    verdict = str(result.get("verdict") or "ALLOW")
    swg_dlp_jobs_processed_total.inc()
    if verdict == "BLOCK":
        swg_dlp_jobs_blocked_total.inc()

    match = result.get("match") or {}
    signature_id = result.get("signature_id") or match.get("signature_id")
    scan_path = str(result.get("scan_path") or "async")
    await settle_dlp_event(
        correlation_id=correlation_id,
        tenant_id=tenant_id,
        lic_id=lic_id,
        user_id=user_id,
        channel=channel,
        verdict=verdict,
        triggered_rule=str(signature_id) if signature_id else None,
        risk_action="block" if verdict == "BLOCK" else "log",
        filename_meta=str(filename) if filename else None,
        dest_host=str(dest_host) if dest_host else None,
        content_length=content_length,
        match_count=1 if verdict == "BLOCK" else 0,
        masked_samples=masked_samples_from_match(str(match.get("matched_text") or "")) if verdict == "BLOCK" else [],
        scan_duration_ms=scan_ms,
        scan_path=scan_path,
    )

    await cleanup_job_spool(job)


async def dlp_worker() -> None:
    """Consume ``swg:dlp:jobs`` and run decoupled streaming scans (leader-only)."""
    logger.info("DLP worker started")
    while True:
        if not database.background_leader:
            logger.info("DLP worker exiting (leadership lost)")
            break
        if database.redis_client is None:
            await database.sleep_with_leader_check(2)
            continue
        try:
            records = await database.redis_client.xreadgroup(
                groupname=config.DLP_JOBS_CONSUMER_GROUP,
                consumername=config.DLP_JOBS_CONSUMER_NAME,
                streams={config.DLP_JOBS_STREAM_NAME: ">"},
                count=config.DLP_WORKER_CONCURRENCY,
                block=5000,
            )
            if not records:
                continue

            for _stream_name, messages in records:
                for message_id, payload in messages:
                    job = parse_job_payload(payload)
                    try:
                        await asyncio.wait_for(
                            _process_dlp_job(job),
                            timeout=config.DLP_JOB_TIMEOUT_SEC,
                        )
                        await database.redis_client.xack(
                            config.DLP_JOBS_STREAM_NAME,
                            config.DLP_JOBS_CONSUMER_GROUP,
                            message_id,
                        )
                        success_job_id = str(job.get("job_id") or "").strip()
                        await database.redis_client.hdel(
                            config.DLP_JOBS_RETRY_HASH,
                            success_job_id or message_id,
                        )
                    except Exception as exc:
                        logger.error("DLP job failed id=%s: %s", message_id, exc, exc_info=True)
                        try:
                            job_id = str(job.get("job_id") or "").strip() or str(uuid.uuid4())
                            job["job_id"] = job_id
                            retry_count = await database.redis_client.hincrby(
                                config.DLP_JOBS_RETRY_HASH,
                                job_id,
                                1,
                            )
                            await database.redis_client.expire(config.DLP_JOBS_RETRY_HASH, 24 * 3600)
                            payload = {k: str(v) for k, v in job.items()}
                            payload["job_id"] = job_id
                            if retry_count < 3:
                                await database.redis_client.xadd(
                                    config.DLP_JOBS_STREAM_NAME,
                                    payload,
                                    maxlen=config.DLP_JOBS_STREAM_MAXLEN,
                                    approximate=True,
                                )
                                await database.redis_client.xack(
                                    config.DLP_JOBS_STREAM_NAME,
                                    config.DLP_JOBS_CONSUMER_GROUP,
                                    message_id,
                                )
                            else:
                                await database.redis_client.xadd(
                                    config.DLP_JOBS_DLQ_STREAM_NAME,
                                    payload,
                                    maxlen=config.DLP_JOBS_STREAM_MAXLEN,
                                    approximate=True,
                                )
                                swg_dlp_jobs_dlq_total.inc()
                                await database.redis_client.xack(
                                    config.DLP_JOBS_STREAM_NAME,
                                    config.DLP_JOBS_CONSUMER_GROUP,
                                    message_id,
                                )
                                await database.redis_client.hdel(config.DLP_JOBS_RETRY_HASH, job_id)
                        except Exception:
                            logger.exception("DLP retry handling failed for %s", message_id)
        except Exception as exc:
            logger.error("DLP worker loop error: %s", exc, exc_info=True)
            await database.sleep_with_leader_check(2)


async def start_dlp_worker_background() -> None:
    """Initialize stream group (idempotent) — worker task is started from ``main`` lifespan."""
    if not config.DLP_ENABLED:
        return
    await init_dlp_jobs_stream_group()
