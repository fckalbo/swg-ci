"""Structured API denials (503/429) with warning logs."""

from __future__ import annotations

import logging

from fastapi import HTTPException


def api_deny(
    status: int,
    *,
    error: str,
    reason: str,
    session_id: str | None = None,
    log: logging.Logger | None = None,
    **extra: object,
) -> HTTPException:
    lg = log or logging.getLogger("goblin.control")
    if session_id:
        lg.warning(
            "api deny status=%s session_id=%s error=%s reason=%s",
            status,
            session_id,
            error,
            reason,
        )
    else:
        lg.warning("api deny status=%s error=%s reason=%s", status, error, reason)
    # Ensure deny lines appear even if a prior dictConfig dropped non-uvicorn loggers.
    logging.getLogger().warning(
        "api deny status=%s error=%s reason=%s",
        status,
        error,
        reason,
    )
    detail: dict[str, object] = {"error": error, "reason": reason, **extra}
    return HTTPException(status_code=status, detail=detail)