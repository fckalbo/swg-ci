"""Data Loss Prevention (V3) — pattern registry, streaming scanner."""

from __future__ import annotations

from .patterns import (
    BUILTIN_PATTERNS,
    DlpMatch,
    DlpPattern,
    compile_tenant_custom_indicators,
    find_cloud_secret_matches,
    find_pci_pan_matches,
    find_ssn_matches,
    luhn_check,
    scan_text,
)
from .edge_ai import edge_ai_scan_enabled, scan_stream_for_dlp
from .scanner import DlpLicenseFault, scan_stream_async
from .smtp import (
    SmtpDlpVerdict,
    apply_smtp_dlp_block,
    format_smtp_block_response,
    scan_smtp_attachment_stream,
)

__all__ = [
    "BUILTIN_PATTERNS",
    "DlpLicenseFault",
    "DlpMatch",
    "DlpPattern",
    "SmtpDlpVerdict",
    "apply_smtp_dlp_block",
    "compile_tenant_custom_indicators",
    "find_cloud_secret_matches",
    "find_pci_pan_matches",
    "find_ssn_matches",
    "edge_ai_scan_enabled",
    "format_smtp_block_response",
    "luhn_check",
    "scan_smtp_attachment_stream",
    "scan_stream_async",
    "scan_stream_for_dlp",
    "scan_text",
]
