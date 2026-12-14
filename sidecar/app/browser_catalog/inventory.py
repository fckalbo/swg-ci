"""Normalize installed-browser telemetry from the Windows agent."""

from __future__ import annotations

from typing import Any

from .catalog import ALLOWED_BROWSER_IDS


def normalize_installed(raw: Any) -> list[dict[str, str]]:
    """Return unique allowlisted `{id, version}` rows. Drops Opera and unknowns."""
    if not isinstance(raw, list):
        return []
    seen: set[str] = set()
    out: list[dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        bid = str(item.get("id") or "").strip().lower()
        if bid not in ALLOWED_BROWSER_IDS or bid in seen:
            continue
        seen.add(bid)
        version = str(item.get("version") or "").strip()[:64]
        out.append({"id": bid, "version": version})
    return out


def fleet_summary(rows: list[dict[str, Any]]) -> dict[str, int]:
    counts = {bid: 0 for bid in sorted(ALLOWED_BROWSER_IDS)}
    for row in rows:
        installed = row.get("installed_browsers") or []
        if not isinstance(installed, list):
            continue
        have = {str(x.get("id") or "") for x in installed if isinstance(x, dict)}
        for bid in have:
            if bid in counts:
                counts[bid] += 1
    return counts
