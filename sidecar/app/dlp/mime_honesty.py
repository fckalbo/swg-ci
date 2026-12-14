"""Wave 3 / E1: honest MIME / multipart / archive / oversized skip accounting."""

from __future__ import annotations

from collections import Counter as PyCounter
from typing import Any, Literal

from prometheus_client import Counter

from .. import config

swg_dlp_mime_skip_total = Counter(
    "swg_dlp_mime_skip_total",
    "DLP body samples skipped or partially scanned by MIME class",
    ["reason"],
)

# Grafana panels must only group by this low-cardinality set (plus legacy labels still incremented).
SKIP_PANEL_REASONS = frozenset({"multipart", "image", "archive", "oversized"})

# 107: process-local coverage ledger (scanned vs skipped) — not a claim of prevent.
_COVERAGE: PyCounter[str] = PyCounter()

MimeDisposition = Literal[
    "scan",
    "skip_multipart",
    "skip_image",
    "skip_archive",
    "skip_oversized",
    "scan_mail_like",
    "scan_unknown",
]

_ARCHIVE_CTS = frozenset(
    {
        "application/zip",
        "application/x-zip-compressed",
        "application/gzip",
        "application/x-gzip",
        "application/x-tar",
        "application/x-7z-compressed",
        "application/x-rar-compressed",
        "application/vnd.rar",
        "application/x-bzip2",
        "application/x-xz",
    }
)


def classify_content_type(content_type: str | None) -> MimeDisposition:
    ct = (content_type or "").split(";")[0].strip().lower()
    if not ct:
        return "scan_unknown"
    if ct.startswith("multipart/"):
        return "skip_multipart"
    if ct.startswith("image/"):
        return "skip_image"
    if ct in _ARCHIVE_CTS or ct.endswith("+zip"):
        return "skip_archive"
    if ct in (
        "message/rfc822",
        "application/mbox",
        "text/plain",
        "text/html",
        "application/json",
        "application/xml",
        "text/xml",
        "application/x-www-form-urlencoded",
    ) or ct.startswith("text/"):
        return "scan_mail_like" if ct.startswith("message/") or "mbox" in ct else "scan"
    if ct in (
        "application/pdf",
        "application/msword",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ):
        # Office/PDF: still "scan" for shallow patterns; deep extract is E5 (not Wasm peek).
        return "scan"
    return "scan_unknown"


def note_mime_disposition(disposition: MimeDisposition) -> None:
    if disposition == "skip_multipart":
        swg_dlp_mime_skip_total.labels(reason="multipart").inc()
        _COVERAGE["skipped_multipart"] += 1
    elif disposition == "skip_image":
        swg_dlp_mime_skip_total.labels(reason="image").inc()
        _COVERAGE["skipped_image"] += 1
    elif disposition == "skip_archive":
        swg_dlp_mime_skip_total.labels(reason="archive").inc()
        _COVERAGE["skipped_archive"] += 1
    elif disposition == "skip_oversized":
        swg_dlp_mime_skip_total.labels(reason="oversized").inc()
        _COVERAGE["skipped_oversized"] += 1
    elif disposition == "scan_unknown":
        swg_dlp_mime_skip_total.labels(reason="unknown_passthrough").inc()
        _COVERAGE["scanned_unknown"] += 1
    elif disposition == "scan_mail_like":
        swg_dlp_mime_skip_total.labels(reason="mail_like_scanned").inc()
        _COVERAGE["scanned_mail_like"] += 1
    elif disposition == "scan":
        _COVERAGE["scanned"] += 1


def coverage_ledger() -> dict[str, Any]:
    """107: scanned vs skipped counts — detect-path honesty, never 'prevented'."""
    scanned = (
        int(_COVERAGE.get("scanned", 0))
        + int(_COVERAGE.get("scanned_mail_like", 0))
        + int(_COVERAGE.get("scanned_unknown", 0))
    )
    skipped = (
        int(_COVERAGE.get("skipped_multipart", 0))
        + int(_COVERAGE.get("skipped_image", 0))
        + int(_COVERAGE.get("skipped_archive", 0))
        + int(_COVERAGE.get("skipped_oversized", 0))
    )
    total = scanned + skipped
    return {
        "scanned": scanned,
        "skipped": skipped,
        "total_seen": total,
        "by_reason": dict(_COVERAGE),
        "honesty": (
            "Coverage ledger = MIME disposition counts this process. "
            "Skipped ≠ prevented. tap_stream remains detect-and-alert."
        ),
    }


def should_skip_body_scan(
    content_type: str | None,
    *,
    content_length: int | None = None,
) -> tuple[bool, MimeDisposition, str]:
    """Return (skip, disposition, reason). Multipart/images/archives/oversized are explicit skips."""
    limit = int(getattr(config, "DLP_TAP_SKIP_OVERSIZED_BYTES", 0) or 0)
    if limit > 0 and content_length is not None and int(content_length) > limit:
        note_mime_disposition("skip_oversized")
        return True, "skip_oversized", "oversized_not_tapped"
    d = classify_content_type(content_type)
    note_mime_disposition(d)
    if d == "skip_multipart":
        return True, d, "multipart_not_tapped"
    if d == "skip_image":
        return True, d, "image_not_scanned"
    if d == "skip_archive":
        return True, d, "archive_not_extracted"
    return False, d, ""
