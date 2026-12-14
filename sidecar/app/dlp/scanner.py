"""Memory-safe async DLP streaming scanner with sliding-window overlap."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from typing import Any

from .. import config
from ..licensing.schema import Feature, LicenseContext, LicenseStatus
from ..licensing.store import resolve_license_context
from .custom_rules import compile_tenant_custom_rules
from .metrics import observe_scan, refresh_queue_backpressure_gauge
from .patterns import DlpMatch, DlpPattern, scan_text

CHUNK_SIZE = 64 * 1024
OVERLAP_SIZE = 4096

_BLOCKING_SIGNATURE_IDS = frozenset(
    {
        "PCI_PAN_LUHN",
        "US_SSN",
        "OPENSSH_PRIVATE_KEY",
        "GENERIC_PRIVATE_KEY_PEM",
        "AWS_SECRET_KEY_PAIR",
        "IBAN_MOD97",
        "FR_NIR",
    }
)


class DlpLicenseFault(Exception):
    """Raised when DLP scanning is requested without a valid ``dlp_scanning`` entitlement."""

    def __init__(
        self,
        *,
        status_code: int,
        code: str,
        message: str,
        required_feature: str = Feature.DLP_SCANNING.value,
    ) -> None:
        self.status_code = status_code
        self.code = code
        self.message = message
        self.required_feature = required_feature
        super().__init__(message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "required_feature": self.required_feature,
            "status_code": self.status_code,
        }


def _chunk_size() -> int:
    size = int(getattr(config, "DLP_CHUNK_SIZE", CHUNK_SIZE))
    return max(1024, size)


def _overlap_size() -> int:
    size = int(getattr(config, "DLP_OVERLAP_SIZE", OVERLAP_SIZE))
    return max(512, size)


def _is_blocking_hit(match: DlpMatch) -> bool:
    if match.signature_id in _BLOCKING_SIGNATURE_IDS:
        return True
    if match.signature_id.startswith("CUSTOM_"):
        return True
    return False


def _match_to_dict(match: DlpMatch) -> dict[str, Any]:
    return {
        "signature_id": match.signature_id,
        "matched_text": match.matched_text,
        "start": match.start,
        "end": match.end,
    }


def _build_result(
    *,
    verdict: str,
    tenant_id: str,
    chunks_scanned: int,
    bytes_scanned: int,
    truncated: bool,
    match: DlpMatch | None,
    max_window_bytes: int,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "verdict": verdict,
        "tenant_id": tenant_id,
        "chunks_scanned": chunks_scanned,
        "bytes_scanned": bytes_scanned,
        "truncated": truncated,
        "max_window_bytes": max_window_bytes,
        "match": _match_to_dict(match) if match else None,
    }
    if match is not None:
        payload["signature_id"] = match.signature_id
    return payload


async def _require_dlp_license() -> LicenseContext:
    """Fail closed when ``Feature.DLP_SCANNING`` is missing, expired, or invalid."""
    ctx = await resolve_license_context()
    feature = Feature.DLP_SCANNING

    if config.SWG_LICENSE_ENFORCE:
        if ctx.status == LicenseStatus.MISSING:
            raise DlpLicenseFault(
                status_code=402,
                code=ctx.status.value,
                message=ctx.message or "No active license in Redis",
                required_feature=feature.value,
            )
        if ctx.status == LicenseStatus.EXPIRED:
            raise DlpLicenseFault(
                status_code=402,
                code=ctx.status.value,
                message=ctx.message or "License expired",
                required_feature=feature.value,
            )
        if ctx.status == LicenseStatus.INVALID:
            raise DlpLicenseFault(
                status_code=403,
                code=ctx.status.value,
                message=ctx.message or "License invalid",
                required_feature=feature.value,
            )
        if not ctx.is_valid:
            raise DlpLicenseFault(
                status_code=402,
                code=ctx.status.value,
                message=ctx.message or "License not valid",
                required_feature=feature.value,
            )
        if not ctx.has_feature(feature):
            raise DlpLicenseFault(
                status_code=403,
                code="FEATURE_DISABLED",
                message=f"Feature not licensed: {feature.value}",
                required_feature=feature.value,
            )
        return ctx

    if not ctx.has_feature(feature):
        raise DlpLicenseFault(
            status_code=403,
            code="FEATURE_DISABLED",
            message=f"Feature not licensed: {feature.value}",
            required_feature=feature.value,
        )
    return ctx


async def _iter_fixed_chunks(stream_iterator: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
    """Normalize arbitrary stream pieces into fixed-size reads (≤64 KiB per yield)."""
    chunk_size = _chunk_size()
    pending = b""
    async for piece in stream_iterator:
        if not piece:
            continue
        pending += piece
        while len(pending) >= chunk_size:
            yield pending[:chunk_size]
            pending = pending[chunk_size:]
    if pending:
        yield pending


def _scan_window_sync(
    text: str,
    *,
    tenant_id: str,
    custom_patterns: list[DlpPattern] | None = None,
) -> list[DlpMatch]:
    return scan_text(text, tenant_id=tenant_id, custom_patterns=custom_patterns, max_matches=10)


def _select_blocking_hit(hits: list[DlpMatch]) -> DlpMatch | None:
    for hit in hits:
        if _is_blocking_hit(hit):
            return hit
    return None


async def scan_stream_async(
    stream_iterator: AsyncIterator[bytes],
    tenant_id: str,
    *,
    channel: str = "web",
) -> dict[str, Any]:
    """Scan an async byte stream with 64 KiB chunks and 4 KiB overlap carry.

    Reads sequentially with bounded memory (~68 KiB scan window). Short-circuits
    on the first blocking signature hit (verified PAN, SSN, private key, etc.).
    """
    await _require_dlp_license()

    tid = (tenant_id or "global").strip() or "global"
    overlap = _overlap_size()
    carry = b""
    chunks_scanned = 0
    bytes_scanned = 0
    max_window_bytes = 0
    t0 = time.perf_counter()
    custom_patterns = await compile_tenant_custom_rules(tid)

    try:
        async for chunk in _iter_fixed_chunks(stream_iterator):
            chunks_scanned += 1
            bytes_scanned += len(chunk)

            window = carry + chunk
            max_window_bytes = max(max_window_bytes, len(window))

            text = window.decode("utf-8", errors="ignore")
            hits = await asyncio.to_thread(
                _scan_window_sync,
                text,
                tenant_id=tid,
                custom_patterns=custom_patterns,
            )
            blocking = _select_blocking_hit(hits)
            if blocking is not None:
                result = _build_result(
                    verdict="BLOCK",
                    tenant_id=tid,
                    chunks_scanned=chunks_scanned,
                    bytes_scanned=bytes_scanned,
                    truncated=True,
                    match=blocking,
                    max_window_bytes=max_window_bytes,
                )
                observe_scan(
                    tenant_id=tid,
                    channel=channel,
                    duration_seconds=time.perf_counter() - t0,
                    bytes_processed=bytes_scanned,
                    verdict="BLOCK",
                    signature_id=blocking.signature_id,
                )
                return result

            carry = chunk[-overlap:] if len(chunk) > overlap else chunk

        result = _build_result(
            verdict="ALLOW",
            tenant_id=tid,
            chunks_scanned=chunks_scanned,
            bytes_scanned=bytes_scanned,
            truncated=False,
            match=None,
            max_window_bytes=max_window_bytes,
        )
        observe_scan(
            tenant_id=tid,
            channel=channel,
            duration_seconds=time.perf_counter() - t0,
            bytes_processed=bytes_scanned,
            verdict="ALLOW",
        )
        return result
    finally:
        await refresh_queue_backpressure_gauge()
