"""W-3.1 P-m: PDF em/en dash must render as a readable glyph, not '?'."""

from __future__ import annotations

from sidecar.app.reporting.pdf_util import build_simple_pdf


def test_pdf_em_dash_not_question_mark():
    """Helvetica Latin-1 replace turned U+2014 into '?'; map dashes to a readable ASCII form."""
    title = "Ops — summary"  # em dash
    section = "Blocked – allowed"  # en dash
    blob = build_simple_pdf(
        title=title,
        sections=[(section, ["k", "v"], [["a—b", "1"]])],
        footer="range — last 24h",
    )
    assert blob.startswith(b"%PDF-1.4")
    # Content stream is latin-1; a replaced dash must not appear as '?'.
    text = blob.decode("latin-1", errors="replace")
    assert "Ops ?" not in text
    assert "Blocked ?" not in text
    assert "a?b" not in text
    assert "range ?" not in text
    # Readable stand-in present (ASCII hyphen or latin-1 dash).
    assert ("Ops -" in text) or ("Ops \u00ad" in text) or ("Ops –" in text) or ("Ops —" in text)
