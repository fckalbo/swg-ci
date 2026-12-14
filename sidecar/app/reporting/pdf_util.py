"""Minimal PDF writer (stdlib only) for canned report tables.

Honesty: operational summary layout — not HSM-signed auditor evidence.
"""

from __future__ import annotations

from typing import Any


def _pdf_escape(text: str) -> str:
    return (
        str(text)
        .replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
        .replace("\r", " ")
        .replace("\n", " ")
    )


# Map common Unicode punctuation Helvetica cannot draw so dashes are not "?" (P-m).
_LATIN1_SAFE = str.maketrans(
    {
        "\u2014": "-",  # em dash
        "\u2013": "-",  # en dash
        "\u2212": "-",  # minus
        "\u2010": "-",  # hyphen
        "\u2011": "-",  # non-breaking hyphen
        "\u00ad": "-",  # soft hyphen
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
    }
)


def _latin1(text: str) -> str:
    """Helvetica Type1 is Latin-1; map common glyphs, then drop the rest."""
    return (
        str(text)
        .replace("\u2026", "...")
        .translate(_LATIN1_SAFE)
        .encode("latin-1", errors="replace")
        .decode("latin-1")
    )


def build_simple_pdf(
    *,
    title: str,
    sections: list[tuple[str, list[str], list[list[Any]]]],
    footer: str,
) -> bytes:
    """Build a multi-page-ish single content stream PDF (letter size)."""
    lines: list[str] = []
    lines.append(f"BT /F1 14 Tf 50 750 Td ({_pdf_escape(_latin1(title))}) Tj ET")
    y = 730
    for section_title, headers, rows in sections:
        if y < 80:
            # Simple new page marker via text only (single page stream — clamp)
            y = 80
        lines.append(f"BT /F1 11 Tf 50 {y} Td ({_pdf_escape(_latin1(section_title))}) Tj ET")
        y -= 16
        header_line = " | ".join(str(h) for h in headers)
        lines.append(f"BT /F1 8 Tf 50 {y} Td ({_pdf_escape(_latin1(header_line)[:110])}) Tj ET")
        y -= 12
        if not rows:
            lines.append(f"BT /F1 8 Tf 50 {y} Td ({_pdf_escape('0 events in window')}) Tj ET")
            y -= 12
        for row in rows[:80]:
            if y < 60:
                break
            cell = " | ".join(str(c) for c in row)
            lines.append(f"BT /F1 8 Tf 50 {y} Td ({_pdf_escape(_latin1(cell)[:110])}) Tj ET")
            y -= 11
        y -= 8
    # Footer (wrap roughly)
    foot = _latin1(footer)
    chunk = 95
    for i in range(0, min(len(foot), 400), chunk):
        if y < 40:
            break
        part = foot[i : i + chunk]
        lines.append(f"BT /F1 7 Tf 50 {y} Td ({_pdf_escape(part)}) Tj ET")
        y -= 10
    lines.append(
        f"BT /F1 7 Tf 50 {max(28, y - 4)} Td "
        f"({_pdf_escape(_latin1('Amastan Reports PDF — operational summary, not auditor ZIP / not HSM.'))}) Tj ET"
    )

    content = "\n".join(lines).encode("latin-1", errors="replace")
    objects: list[bytes] = []
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    objects.append(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n")
    objects.append(
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n"
    )
    objects.append(
        f"4 0 obj\n<< /Length {len(content)} >>\nstream\n".encode()
        + content
        + b"\nendstream\nendobj\n"
    )
    objects.append(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode())
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode())
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n".encode()
    )
    return bytes(out)
