"""Prometheus instrumentation for the DLP scanning pipeline."""

from __future__ import annotations

import logging

from prometheus_client import Counter, Gauge, Histogram

from .. import config, database
from ..redis_call import redis_call_or_none

logger = logging.getLogger(__name__)

swg_dlp_scan_duration_seconds = Histogram(
    "swg_dlp_scan_duration_seconds",
    "DLP scan wall-clock duration in seconds",
    labelnames=("tenant_id", "channel"),
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0),
)

swg_dlp_active_queue_backpressure = Gauge(
    "swg_dlp_active_queue_backpressure",
    "Live depth of the async DLP jobs Redis stream (swg:dlp:jobs)",
)

swg_dlp_bytes_processed_total = Counter(
    "swg_dlp_bytes_processed_total",
    "Aggregate bytes scanned by the DLP pipeline",
    labelnames=("tenant_id", "channel"),
)

swg_dlp_signature_blocks_total = Counter(
    "swg_dlp_signature_blocks_total",
    "DLP BLOCK verdicts by signature identifier",
    labelnames=("tenant_id", "channel", "signature_id"),
)


async def refresh_queue_backpressure_gauge() -> None:
    """Sample Redis stream depth for queue backpressure reporting."""
    if database.redis_client is None:
        swg_dlp_active_queue_backpressure.set(0)
        return
    try:
        depth = await redis_call_or_none(database.redis_client.xlen, config.DLP_JOBS_STREAM_NAME)
        swg_dlp_active_queue_backpressure.set(int(depth or 0))
    except Exception as exc:
        logger.debug("DLP queue depth gauge update skipped: %s", exc)


def observe_scan(
    *,
    tenant_id: str,
    channel: str,
    duration_seconds: float,
    bytes_processed: int,
    verdict: str | None = None,
    signature_id: str | None = None,
) -> None:
    tid = (tenant_id or "global").strip() or "global"
    ch = (channel or "web").strip().lower() or "web"
    swg_dlp_scan_duration_seconds.labels(tenant_id=tid, channel=ch).observe(max(0.0, duration_seconds))
    if bytes_processed > 0:
        swg_dlp_bytes_processed_total.labels(tenant_id=tid, channel=ch).inc(bytes_processed)
    if verdict == "BLOCK" and signature_id:
        swg_dlp_signature_blocks_total.labels(
            tenant_id=tid,
            channel=ch,
            signature_id=str(signature_id),
        ).inc()
