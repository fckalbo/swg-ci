"""Edge AI DLP pipeline — tmpfs spool + UDS infer + fail-open/closed degradation."""

from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator
from typing import Any

from .. import config
from .ai_classifier_client import AiClassifierFault, AiScanRequest, request_ai_scan
from .ai_spool import remove_ai_spool_file, spool_stream_to_ai_tmpfs
from .metrics import observe_scan
from .scanner import DlpLicenseFault, scan_stream_async, _require_dlp_license

logger = logging.getLogger(__name__)


def edge_ai_scan_enabled() -> bool:
    return bool(config.SWG_AI_CLASSIFIER_ENABLED)


def _build_ai_block_result(
    *,
    tenant_id: str,
    bytes_scanned: int,
    ai_response: Any,
    signature_id: str,
    scan_path: str,
) -> dict[str, Any]:
    score = getattr(ai_response, "score", None)
    return {
        "verdict": "BLOCK",
        "tenant_id": tenant_id,
        "bytes_scanned": bytes_scanned,
        "chunks_scanned": 1,
        "truncated": False,
        "max_window_bytes": bytes_scanned,
        "signature_id": signature_id,
        "scan_path": scan_path,
        "ai_score": score,
        "match": {
            "signature_id": signature_id,
            "matched_text": "",
            "start": 0,
            "end": 0,
        },
    }


def _build_ai_allow_result(
    *,
    tenant_id: str,
    bytes_scanned: int,
    ai_response: Any,
    scan_path: str,
) -> dict[str, Any]:
    return {
        "verdict": "ALLOW",
        "tenant_id": tenant_id,
        "bytes_scanned": bytes_scanned,
        "chunks_scanned": 1,
        "truncated": False,
        "max_window_bytes": bytes_scanned,
        "scan_path": scan_path,
        "ai_score": getattr(ai_response, "score", None),
        "match": None,
    }


def _degraded_result(
    *,
    tenant_id: str,
    bytes_scanned: int,
    fault: AiClassifierFault,
) -> dict[str, Any]:
    if config.SWG_AI_FAIL_OPEN:
        logger.warning(
            "Edge AI degraded (fail-open) tenant=%s code=%s: %s",
            tenant_id,
            fault.code,
            fault.message,
        )
        return {
            "verdict": "ALLOW",
            "tenant_id": tenant_id,
            "bytes_scanned": bytes_scanned,
            "chunks_scanned": 0,
            "truncated": False,
            "max_window_bytes": bytes_scanned,
            "scan_path": "edge_ai_fail_open",
            "degraded": True,
            "degrade_reason": fault.code,
            "match": None,
        }

    logger.error(
        "Edge AI degraded (fail-closed) tenant=%s code=%s: %s",
        tenant_id,
        fault.code,
        fault.message,
    )
    return _build_ai_block_result(
        tenant_id=tenant_id,
        bytes_scanned=bytes_scanned,
        ai_response=None,
        signature_id="EDGE_AI_UNAVAILABLE",
        scan_path="edge_ai_fail_closed",
    )


def _map_ai_response(
    *,
    tenant_id: str,
    bytes_scanned: int,
    response: Any,
) -> dict[str, Any]:
    if response.blocked:
        sig = (response.reason or "dlp_violation").upper()
        return _build_ai_block_result(
            tenant_id=tenant_id,
            bytes_scanned=bytes_scanned,
            ai_response=response,
            signature_id=sig,
            scan_path="edge_ai",
        )
    return _build_ai_allow_result(
        tenant_id=tenant_id,
        bytes_scanned=bytes_scanned,
        ai_response=response,
        scan_path="edge_ai",
    )


async def scan_spooled_file_via_edge_ai(
    file_path: str,
    *,
    tenant_id: str,
    correlation_id: str,
    channel: str = "web",
    filename: str | None = None,
    dest_host: str | None = None,
    content_length: int | None = None,
) -> dict[str, Any]:
    """Run UDS infer against an existing tmpfs spool file."""
    await _require_dlp_license()
    tid = (tenant_id or "global").strip() or "global"
    bytes_scanned = content_length or 0
    t0 = time.perf_counter()

    req = AiScanRequest(
        file_path=file_path,
        tenant_id=tid,
        correlation_id=correlation_id,
        channel=channel,
        filename=filename,
        dest_host=dest_host,
        content_length=content_length,
    )
    try:
        response = await request_ai_scan(req)
        result = _map_ai_response(tenant_id=tid, bytes_scanned=bytes_scanned, response=response)
    except AiClassifierFault as exc:
        result = _degraded_result(tenant_id=tid, bytes_scanned=bytes_scanned, fault=exc)

    observe_scan(
        tenant_id=tid,
        channel=channel,
        duration_seconds=time.perf_counter() - t0,
        bytes_processed=bytes_scanned,
        verdict=result.get("verdict"),
        signature_id=result.get("signature_id"),
    )
    return result


async def scan_stream_via_edge_ai(
    stream_iterator: AsyncIterator[bytes],
    tenant_id: str,
    *,
    channel: str = "web",
    correlation_id: str,
    filename: str | None = None,
    dest_host: str | None = None,
) -> dict[str, Any]:
    """Spool stream to tmpfs, invoke Edge AI UDS scan, then remove spool file."""
    file_path: str | None = None
    try:
        file_path, total = await spool_stream_to_ai_tmpfs(
            stream_iterator,
            tenant_id=tenant_id,
            correlation_id=correlation_id,
        )
        return await scan_spooled_file_via_edge_ai(
            file_path,
            tenant_id=tenant_id,
            correlation_id=correlation_id,
            channel=channel,
            filename=filename,
            dest_host=dest_host,
            content_length=total,
        )
    finally:
        await remove_ai_spool_file(file_path)


async def scan_stream_for_dlp(
    stream_iterator: AsyncIterator[bytes],
    tenant_id: str,
    *,
    channel: str = "web",
    correlation_id: str | None = None,
    filename: str | None = None,
    dest_host: str | None = None,
) -> dict[str, Any]:
    """Unified DLP scan entry — Edge AI tmpfs path or in-process regex scanner."""
    if edge_ai_scan_enabled():
        if not correlation_id:
            from .queue import new_correlation_id

            correlation_id = new_correlation_id()
        return await scan_stream_via_edge_ai(
            stream_iterator,
            tenant_id,
            channel=channel,
            correlation_id=correlation_id,
            filename=filename,
            dest_host=dest_host,
        )
    return await scan_stream_async(stream_iterator, tenant_id, channel=channel)
