"""W2-D fix round 3: CSV formula escape after stripping leading whitespace."""

from __future__ import annotations

from sidecar.app import metrics_api


def test_csv_escape_neutralizes_after_leading_whitespace():
    # Reviewer values: ASCII/Unicode spaces and zero-width, then a formula starter.
    cases = [
        (" =1+1", "=1+1"),
        ("  @SUM(A1)", "@SUM(A1)"),
        ("\xa0=1+1", "=1+1"),
        ("\u2007=1+1", "=1+1"),
        ("\u200b=cmd|'/c calc'!A0", "=cmd|"),
        ("\t+1+1", "+1+1"),
    ]
    for raw, needle in cases:
        out = metrics_api._csv_escape(raw)
        # Single-quote neutralization applied to the whole cell.
        assert "'" in out[:3] or out.startswith("\"'"), f"{raw!r} → {out!r}"
        assert needle in out, f"{raw!r} → {out!r}"
        # Must not be a bare spreadsheet formula after Excel's trim of leading spaces.
        assert not out.lstrip('"').startswith(("=", "+", "-", "@")), f"{raw!r} → {out!r}"
