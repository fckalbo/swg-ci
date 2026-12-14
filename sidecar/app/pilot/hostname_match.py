"""Hostname normalization for matching AD computers to enrolled pilot agents."""

from __future__ import annotations

from typing import Any


def normalize_hostname(value: str) -> str:
    """Return a short lowercase host key (strip DNS domain suffix)."""
    s = (value or "").strip().lower()
    if not s:
        return ""
    if "." in s:
        s = s.split(".", 1)[0]
    return s


def index_endpoints_by_hostname(endpoints: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Map normalized hostname → first matching endpoint document."""
    out: dict[str, dict[str, Any]] = {}
    for ep in endpoints:
        key = normalize_hostname(str(ep.get("hostname") or ""))
        if key and key not in out:
            out[key] = ep
    return out
