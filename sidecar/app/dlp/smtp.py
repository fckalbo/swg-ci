"""SMTP ingress DLP hooks — attachment scan + 550 block enforcement."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

from .edge_ai import scan_stream_for_dlp

logger = logging.getLogger(__name__)

SMTP_DLP_BLOCK_CODE = "550"
SMTP_DLP_BLOCK_MESSAGE = "550 5.7.1 Delivery Denied: Security Policy Violation"


@dataclass(frozen=True)
class SmtpDlpVerdict:
    """Result of scanning one MIME attachment stream."""

    verdict: str
    signature_id: str | None = None
    correlation_id: str | None = None
    detail: dict[str, Any] | None = None


async def scan_smtp_attachment_stream(
    stream: AsyncIterator[bytes],
    *,
    tenant_id: str,
    correlation_id: str,
) -> SmtpDlpVerdict:
    """Hook: scan inbound/outbound MIME attachment bytes via the streaming DLP engine."""
    result = await scan_stream_for_dlp(stream, tenant_id, correlation_id=correlation_id)
    if result.get("verdict") == "BLOCK":
        return SmtpDlpVerdict(
            verdict="BLOCK",
            signature_id=result.get("signature_id"),
            correlation_id=correlation_id,
            detail=result,
        )
    return SmtpDlpVerdict(verdict="ALLOW", correlation_id=correlation_id, detail=result)


def format_smtp_block_response(*, signature_id: str | None, correlation_id: str | None) -> str:
    """Standard SMTP 550 response when DLP blocks an attachment or message body."""
    sig = signature_id or "DLP_POLICY"
    cid = correlation_id or "unknown"
    return f"{SMTP_DLP_BLOCK_MESSAGE} ({sig}) [cid={cid}]"


async def apply_smtp_dlp_block(writer: Any, *, signature_id: str | None, correlation_id: str | None) -> None:
    """Terminate SMTP DATA transit and emit the standardized 550 policy violation."""
    line = format_smtp_block_response(signature_id=signature_id, correlation_id=correlation_id)
    if hasattr(writer, "write"):
        writer.write(f"{line}\r\n".encode())
        if hasattr(writer, "drain"):
            await writer.drain()
    logger.warning("SMTP DLP block emitted signature=%s correlation_id=%s", signature_id, correlation_id)
