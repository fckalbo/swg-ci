"""Internal mesh auth for dlp-engine (not device JWT)."""

from __future__ import annotations

import hmac

from fastapi import Header, HTTPException, status

from .. import config

MIN_INTERNAL_TOKEN_LENGTH = 32
_PLACEHOLDERS = frozenset({"change-me", "changeme", "replace-me", "lab-dlp-engine-token"})


def validate_internal_token(value: str | None) -> str:
    token = (value or "").strip()
    if not token:
        raise ValueError("DLP_ENGINE_INTERNAL_TOKEN is required")
    if token.lower() in _PLACEHOLDERS or token.startswith("__"):
        raise ValueError("DLP_ENGINE_INTERNAL_TOKEN must be replaced with a generated secret")
    if len(token) < MIN_INTERNAL_TOKEN_LENGTH:
        raise ValueError(
            f"DLP_ENGINE_INTERNAL_TOKEN must be at least {MIN_INTERNAL_TOKEN_LENGTH} characters"
        )
    return token


def expected_internal_token() -> str:
    try:
        return validate_internal_token(getattr(config, "DLP_ENGINE_INTERNAL_TOKEN", None))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc


async def require_internal_token(
    x_swg_internal_token: str | None = Header(default=None, alias="X-SWG-Internal-Token"),
) -> None:
    expected = expected_internal_token()
    provided = (x_swg_internal_token or "").strip()
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid internal token")
