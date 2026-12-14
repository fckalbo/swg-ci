"""Async-safe text extraction for upload bodies (PDF / Office / plain).

Used on the DLP tap/worker path only — never on ``/classify/fast``.
Heavy parsers are optional; fallbacks extract printable strings so company
markers and regex packs still see letterhead text inside binary blobs.
"""

from __future__ import annotations

import logging
import re
import zipfile
from io import BytesIO

logger = logging.getLogger(__name__)

_MAX_EXTRACT_CHARS = 256 * 1024
_PRINTABLE_RE = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]{8,}")


def _cap(text: str) -> str:
    if len(text) <= _MAX_EXTRACT_CHARS:
        return text
    return text[:_MAX_EXTRACT_CHARS]


def _printable_strings(blob: bytes) -> str:
    parts: list[str] = []
    total = 0
    for m in _PRINTABLE_RE.finditer(blob or b""):
        chunk = m.group(0).decode("ascii", errors="ignore")
        parts.append(chunk)
        total += len(chunk)
        if total >= _MAX_EXTRACT_CHARS:
            break
    return _cap("\n".join(parts))


def _extract_pdf_text(blob: bytes) -> str:
    """Best-effort PDF text: optional pypdf, else printable strings + literal streams."""
    try:
        from pypdf import PdfReader  # type: ignore[import-not-found]

        reader = PdfReader(BytesIO(blob))
        pages: list[str] = []
        for page in reader.pages[:50]:
            try:
                pages.append(page.extract_text() or "")
            except Exception:
                continue
        joined = "\n".join(pages).strip()
        if joined:
            return _cap(joined)
    except Exception:
        logger.debug("pypdf unavailable or failed; falling back to strings", exc_info=True)

    # Lightweight PDF literal string extractor: (Hello World)
    literals = re.findall(rb"\((?:\\.|[^\\)]){3,512}\)", blob or b"")
    decoded: list[str] = []
    for lit in literals[:2000]:
        inner = lit[1:-1]
        try:
            text = (
                inner.replace(b"\\n", b"\n")
                .replace(b"\\r", b"\r")
                .replace(b"\\t", b"\t")
                .replace(b"\\(", b"(")
                .replace(b"\\)", b")")
                .replace(b"\\\\", b"\\")
                .decode("latin-1", errors="ignore")
            )
        except Exception:
            continue
        if text.strip():
            decoded.append(text)
    if decoded:
        return _cap("\n".join(decoded))
    return _printable_strings(blob)


def _extract_office_xml(blob: bytes) -> str:
    """Extract text nodes from OOXML (docx/xlsx/pptx) zip packages."""
    try:
        with zipfile.ZipFile(BytesIO(blob)) as zf:
            texts: list[str] = []
            for name in zf.namelist():
                if not name.endswith(".xml"):
                    continue
                if not any(
                    part in name
                    for part in (
                        "word/document",
                        "xl/sharedStrings",
                        "xl/worksheets/sheet",
                        "ppt/slides/slide",
                    )
                ):
                    continue
                raw = zf.read(name)
                # Strip tags cheaply — good enough for DLP regex/marker matching.
                stripped = re.sub(rb"<[^>]+>", b" ", raw)
                texts.append(stripped.decode("utf-8", errors="ignore"))
                if sum(len(t) for t in texts) >= _MAX_EXTRACT_CHARS:
                    break
            return _cap("\n".join(texts))
    except zipfile.BadZipFile:
        return _printable_strings(blob)
    except Exception:
        logger.debug("office xml extract failed", exc_info=True)
        return _printable_strings(blob)


def sniff_kind(blob: bytes, filename: str | None = None, content_type: str | None = None) -> str:
    """Return a coarse content kind: pdf | office | text | mail | binary."""
    name = (filename or "").lower()
    ct = (content_type or "").split(";")[0].strip().lower()
    head = blob[:8] if blob else b""
    if head.startswith(b"%PDF") or name.endswith(".pdf") or ct == "application/pdf":
        return "pdf"
    if head.startswith(b"PK") or name.endswith((".docx", ".xlsx", ".pptx", ".odt")):
        return "office"
    if ct.startswith("message/") or name.endswith((".eml", ".mbox")):
        return "mail"
    try:
        blob[:4096].decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


def extract_text_from_bytes(
    blob: bytes, *, filename: str | None = None, content_type: str | None = None
) -> str:
    """Extract scannable text from an upload body chunk or spooled object.

    Wave 3 D1: mail-like MIME (message/rfc822) is scanned as text; images/multipart
    are skipped upstream via ``mime_honesty.should_skip_body_scan``.
    """
    if not blob:
        return ""
    kind = sniff_kind(blob, filename, content_type)
    if kind == "pdf":
        return _extract_pdf_text(blob)
    if kind == "office":
        return _extract_office_xml(blob)
    if kind in ("text", "mail"):
        return _cap(blob.decode("utf-8", errors="ignore"))
    # Binary: still surface printable runs so markers/secrets can match.
    utf_try = blob.decode("utf-8", errors="ignore")
    if len(utf_try.strip()) >= 8:
        return _cap(utf_try)
    return _printable_strings(blob)


async def extract_text_for_scan(
    blob: bytes, *, filename: str | None = None, content_type: str | None = None
) -> str:
    """Async wrapper — extraction is CPU-bound but bounded; call from workers."""
    import asyncio

    return await asyncio.to_thread(
        extract_text_from_bytes, blob, filename=filename, content_type=content_type
    )
