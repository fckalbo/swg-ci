"""PDF/Office text extract helpers for async DLP path."""

from __future__ import annotations

from sidecar.app.dlp.extract import extract_text_from_bytes, sniff_kind


def test_sniff_pdf_magic() -> None:
    assert sniff_kind(b"%PDF-1.4\n...") == "pdf"


def test_extract_plain_utf8() -> None:
    text = extract_text_from_bytes(b"CONFIDENTIAL - ACME INTERNAL\nhello")
    assert "CONFIDENTIAL" in text


def test_extract_pdf_literals() -> None:
    # Minimal PDF-ish payload with a literal string operator.
    blob = b"%PDF-1.4\n1 0 obj<<>>stream\nBT (CONFIDENTIAL LETTERHEAD) Tj ET\nendstream\n"
    text = extract_text_from_bytes(blob, filename="memo.pdf")
    assert "CONFIDENTIAL" in text
