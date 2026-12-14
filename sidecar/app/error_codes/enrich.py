"""Enrich Loki log lines with catalog text when an AMS code is present."""

from __future__ import annotations

import json
from typing import Any

from .catalog import ERROR_CATALOG, get_code_entry


def extract_ams_code(line: str) -> str | None:
    """Trust only structured operator_error JSON with ``ams_code`` (not bare text in log bodies)."""
    raw = (line or "").strip()
    if not raw.startswith("{"):
        return None
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict) or obj.get("msg") != "operator_error":
        return None
    val = obj.get("ams_code")
    if isinstance(val, str) and val.upper().startswith("AMS-"):
        return val.upper()
    return None


def enrich_log_row(row: dict[str, Any]) -> dict[str, Any]:
    """Add ``ams_code`` and ``operator`` fields without removing the raw ``line``."""
    line = str(row.get("line") or "")
    code = extract_ams_code(line)
    if not code:
        return row
    if code not in ERROR_CATALOG:
        return {**row, "ams_code": code}
    entry = get_code_entry(code)
    return {
        **row,
        "ams_code": code,
        "operator": entry.operator_view(),
    }


def enrich_log_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [enrich_log_row(r) for r in rows]
