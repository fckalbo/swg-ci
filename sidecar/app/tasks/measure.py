"""Honest progress percentages: only from real measure.total (§2.4 / §7.2)."""

from __future__ import annotations

from typing import Any


def progress_pct(measure: dict[str, Any] | None, *, state: str) -> int | None:
    """Return floor(done*100/total), capped at 99 unless state is done; None without total."""
    if not isinstance(measure, dict):
        return None
    total = measure.get("total")
    if total is None:
        return None
    try:
        total_f = float(total)
        done_f = float(measure.get("done") or 0)
    except (TypeError, ValueError):
        return None
    if total_f <= 0:
        return None
    pct = int((done_f * 100.0) // total_f)
    if pct > 100:
        pct = 100
    if state != "done" and pct >= 100:
        pct = 99
    if state == "done" and pct > 100:
        pct = 100
    return pct
