"""Structured operator logs with ams_code (JSON line, non-breaking for Promtail/Loki)."""

from __future__ import annotations

import json
import logging
from typing import Any

from .catalog import code_for_notification, get_code_entry

_LEVEL = {
    "info": logging.INFO,
    "warning": logging.WARNING,
    "critical": logging.ERROR,
}


def log_operator_error(
    logger: logging.Logger,
    code: str,
    *,
    detail: str = "",
    level: int | None = None,
    **extra: Any,
) -> None:
    """Emit one JSON log line with ``ams_code`` for Loki + Logs UI enrichment."""
    entry = get_code_entry(code)
    if level is None:
        level = _LEVEL.get(entry.severity, logging.WARNING)
    payload: dict[str, Any] = {
        "msg": "operator_error",
        "ams_code": entry.code,
        "area": entry.area,
        "severity": entry.severity,
        "detail": (detail or "")[:500],
    }
    for k, v in extra.items():
        if k not in payload and v is not None:
            payload[k] = v
    logger.log(level, "%s", json.dumps(payload, ensure_ascii=False, separators=(",", ":")))


def maybe_log_notification(event_id: str, *, detail: str, severity: str) -> None:
    """When a notification event becomes active, mirror it to structured logs."""
    code = code_for_notification(event_id)
    if not code:
        return
    log_operator_error(logging.getLogger("sidecar.notifications"), code, detail=detail, level=_LEVEL.get(severity))
