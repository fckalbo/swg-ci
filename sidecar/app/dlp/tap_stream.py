"""Redis stream queue for Wasm DLP body tap (off hot HTTP path)."""

from __future__ import annotations

import logging
import uuid
from typing import Any

from .. import config, database
from ..redis_call import redis_call

logger = logging.getLogger(__name__)


async def init_dlp_tap_stream_group() -> None:
    if database.redis_client is None:
        return
    try:
        await database.redis_client.xgroup_create(
            name=config.DLP_TAP_STREAM_NAME,
            groupname=config.DLP_TAP_CONSUMER_GROUP,
            id="0",
            mkstream=True,
        )
        logger.info("DLP tap stream group created: %s", config.DLP_TAP_STREAM_NAME)
    except Exception as exc:
        if "BUSYGROUP" not in str(exc):
            logger.warning("DLP tap stream init skipped: %s", exc, exc_info=True)


async def enqueue_tap_chunk(
    *,
    tenant_id: str,
    user_id: str,
    url: str,
    method: str,
    chunk_b64: str,
    offset: int,
    eof: bool,
) -> str:
    if database.redis_client is None:
        raise RuntimeError("Redis unavailable")
    payload = {
        "tenant_id": tenant_id,
        "user_id": user_id,
        "url": url,
        "method": method,
        "chunk_b64": chunk_b64,
        "offset": str(offset),
        "eof": "1" if eof else "0",
        # F-038: stable retry key set at first enqueue (stream ids change on re-xadd).
        "job_id": str(uuid.uuid4()),
    }
    msg_id = await redis_call(
        database.redis_client.xadd,
        config.DLP_TAP_STREAM_NAME,
        payload,
        maxlen=config.DLP_TAP_STREAM_MAXLEN,
        approximate=True,
    )
    return str(msg_id)


def tap_job_to_stream_fields(job: dict[str, Any]) -> dict[str, str]:
    """Serialize a parsed tap job for ``XADD`` (string field values)."""
    fields = {
        "tenant_id": str(job.get("tenant_id") or "global"),
        "user_id": str(job.get("user_id") or "envoy-wasm"),
        "url": str(job.get("url") or ""),
        "method": str(job.get("method") or "POST"),
        "chunk_b64": str(job.get("chunk_b64") or ""),
        "offset": str(int(job.get("offset") or 0)),
        "eof": "1" if job.get("eof") else "0",
    }
    job_id = str(job.get("job_id") or "").strip()
    if job_id:
        fields["job_id"] = job_id
    return fields


async def reclaim_stale_tap_chunks(*, min_idle_ms: int | None = None, count: int | None = None) -> list[tuple[str, dict[str, Any]]]:
    """Reclaim idle pending tap chunks from dead consumers (``XAUTOCLAIM``)."""
    if database.redis_client is None:
        return []
    idle = max(1000, min_idle_ms if min_idle_ms is not None else config.DLP_TAP_RECLAIM_MIN_IDLE_MS)
    batch = max(1, count if count is not None else config.DLP_TAP_BATCH_SIZE)
    try:
        result = await database.redis_client.xautoclaim(
            name=config.DLP_TAP_STREAM_NAME,
            groupname=config.DLP_TAP_CONSUMER_GROUP,
            consumername=config.DLP_TAP_CONSUMER_NAME,
            min_idle_time=idle,
            start_id="0-0",
            count=batch,
        )
    except Exception as exc:
        logger.warning("DLP tap XAUTOCLAIM failed: %s", exc)
        return []
    messages = result[1] if isinstance(result, (list, tuple)) and len(result) >= 2 else []
    reclaimed: list[tuple[str, dict[str, Any]]] = []
    for message_id, payload in messages or []:
        if not payload:
            continue
        msg_key = message_id.decode() if isinstance(message_id, bytes) else str(message_id)
        reclaimed.append((msg_key, parse_tap_payload(payload)))
    if reclaimed:
        logger.info("DLP tap reclaimed %d stale stream entries", len(reclaimed))
    return reclaimed


def parse_tap_payload(raw: dict[Any, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in raw.items():
        key = k.decode() if isinstance(k, bytes) else str(k)
        val = v.decode() if isinstance(v, bytes) else str(v)
        out[key] = val
    if "offset" in out:
        try:
            out["offset"] = int(out["offset"])
        except (TypeError, ValueError):
            out["offset"] = 0
    out["eof"] = str(out.get("eof", "0")).lower() in ("1", "true", "yes")
    return out
