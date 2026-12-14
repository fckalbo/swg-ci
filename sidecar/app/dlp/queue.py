"""DLP async job queue — Redis spool + ``swg:dlp:jobs`` stream."""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

from .. import config, database
from ..licensing.keys import get_licensed_tenant_key
from ..licensing.store import get_active_lic_id
from ..redis_call import redis_call, redis_call_or_none

logger = logging.getLogger(__name__)

MAX_FILE_SPOOL_SIZE = 50 * 1024 * 1024


class DlpSpoolTooLargeError(ValueError):
    """Raised when an async DLP upload exceeds the Redis spool byte limit."""


def new_correlation_id() -> str:
    return str(uuid.uuid4())


async def dlp_spool_key(*, tenant_id: str, correlation_id: str) -> str:
    lic_id = await get_active_lic_id() or "open-core"
    return get_licensed_tenant_key(
        "swg:dlp:spool",
        correlation_id,
        tenant_id=tenant_id,
        lic_id=lic_id,
    )


async def spool_stream_for_job(
    stream: AsyncIterator[bytes],
    *,
    tenant_id: str,
    correlation_id: str,
) -> tuple[str, int, str]:
    """Persist async DLP payload — tmpfs when Edge AI is on, else Redis spool key."""
    from .edge_ai import edge_ai_scan_enabled

    if edge_ai_scan_enabled():
        from .ai_spool import spool_stream_to_ai_tmpfs

        file_path, total = await spool_stream_to_ai_tmpfs(
            stream,
            tenant_id=tenant_id,
            correlation_id=correlation_id,
        )
        return file_path, total, "ai_tmpfs"
    spool_key, total = await spool_stream_to_redis(
        stream,
        tenant_id=tenant_id,
        correlation_id=correlation_id,
    )
    return spool_key, total, "redis"


async def spool_stream_to_redis(
    stream: AsyncIterator[bytes],
    *,
    tenant_id: str,
    correlation_id: str,
) -> tuple[str, int]:
    """Append stream bytes to a tenant-scoped Redis spool key (bounded chunk reads)."""
    if database.redis_client is None:
        raise RuntimeError("Redis unavailable")

    key = await dlp_spool_key(tenant_id=tenant_id, correlation_id=correlation_id)
    total = 0
    async for chunk in stream:
        if not chunk:
            continue
        total += len(chunk)
        if total > MAX_FILE_SPOOL_SIZE:
            try:
                await redis_call(database.redis_client.delete, key)
            except Exception:
                logger.warning("DLP spool cleanup failed for key %s", key, exc_info=True)
            raise DlpSpoolTooLargeError(
                f"DLP spool exceeds limit of {MAX_FILE_SPOOL_SIZE} bytes"
            )
        await redis_call(database.redis_client.append, key, chunk)
    await redis_call(database.redis_client.expire, key, config.DLP_SPOOL_TTL_SECONDS)
    return key, total


async def enqueue_dlp_job(
    *,
    tenant_id: str,
    correlation_id: str,
    spool_key: str = "",
    spool_path: str = "",
    spool_backend: str = "redis",
    content_length: int,
    user_id: str,
    channel: str = "web",
    filename: str | None = None,
    dest_host: str | None = None,
) -> str:
    """XADD job envelope to ``swg:dlp:jobs``."""
    if database.redis_client is None:
        raise RuntimeError("Redis unavailable")

    lic_id = await get_active_lic_id() or "open-core"
    payload: dict[str, str] = {
        "correlation_id": correlation_id,
        "tenant_id": tenant_id,
        "lic_id": lic_id,
        "channel": channel,
        "content_length": str(content_length),
        "user_id": user_id,
        "enqueued_at": datetime.now(UTC).isoformat(),
        "spool_backend": spool_backend,
        # F-038: stable retry key set at first enqueue (stream ids change on re-xadd).
        "job_id": str(uuid.uuid4()),
    }
    if spool_key:
        payload["spool_key"] = spool_key
    if spool_path:
        payload["spool_path"] = spool_path
    if filename:
        payload["filename"] = filename
    if dest_host:
        payload["dest_host"] = dest_host

    msg_id = await redis_call(
        database.redis_client.xadd,
        config.DLP_JOBS_STREAM_NAME,
        payload,
        maxlen=config.DLP_JOBS_STREAM_MAXLEN,
        approximate=True,
    )
    logger.info(
        "DLP job enqueued tenant=%s correlation_id=%s bytes=%s msg_id=%s",
        tenant_id,
        correlation_id,
        content_length,
        msg_id,
    )
    return str(msg_id)


async def cleanup_job_spool(job: dict[str, Any]) -> None:
    backend = str(job.get("spool_backend") or "redis")
    if backend == "ai_tmpfs":
        from .ai_spool import remove_ai_spool_file

        await remove_ai_spool_file(str(job.get("spool_path") or ""))
        return
    spool_key = str(job.get("spool_key") or "")
    if database.redis_client is not None and spool_key:
        await redis_call(database.redis_client.delete, spool_key)


async def read_spool_bytes(spool_key: str) -> bytes:
    if database.redis_client is None:
        raise RuntimeError("Redis unavailable")
    raw = await redis_call_or_none(database.redis_client.get, spool_key)
    if raw is None:
        return b""
    if isinstance(raw, bytes):
        return raw
    return str(raw).encode("latin-1", errors="surrogateescape")


async def init_dlp_jobs_stream_group() -> None:
    """Ensure Redis consumer group exists for ``swg:dlp:jobs``."""
    if database.redis_client is None:
        return
    try:
        await database.redis_client.xgroup_create(
            name=config.DLP_JOBS_STREAM_NAME,
            groupname=config.DLP_JOBS_CONSUMER_GROUP,
            id="0",
            mkstream=True,
        )
        logger.info("DLP jobs stream group created")
    except Exception as exc:
        if "BUSYGROUP" not in str(exc):
            logger.warning("DLP jobs stream init skipped: %s", exc, exc_info=True)


def parse_job_payload(raw: dict[Any, Any]) -> dict[str, Any]:
    """Normalize Redis stream field map to typed job dict."""
    out: dict[str, Any] = {}
    for k, v in raw.items():
        key = k.decode() if isinstance(k, bytes) else str(k)
        val = v.decode() if isinstance(v, bytes) else str(v)
        out[key] = val
    if "content_length" in out:
        try:
            out["content_length"] = int(out["content_length"])
        except (TypeError, ValueError):
            out["content_length"] = 0
    return out
