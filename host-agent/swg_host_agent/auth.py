"""Host-agent UDS bearer token (shared secret with sidecar)."""

from __future__ import annotations

import os
import secrets

TOKEN_HEADER = "X-SWG-Host-Agent-Token"


def configured_token() -> str:
    """Non-empty when UDS authentication is required."""
    return (os.getenv("SWG_HOST_AGENT_TOKEN") or "").strip()


def _env_name() -> str:
    return (os.getenv("ENVIRONMENT") or os.getenv("SWG_ENVIRONMENT") or "").strip().lower()


def token_required() -> bool:
    """Fail-closed in production (or when explicitly required)."""
    if configured_token():
        return True
    if (os.getenv("SWG_HOST_AGENT_REQUIRE_TOKEN") or "").strip().lower() in ("1", "true", "yes"):
        return True
    if _env_name() in ("production", "prod"):
        return True
    return False


def verify_host_agent_token(header_value: str | None) -> bool:
    """Return True when header matches configured token.

    Production / require-token: deny when token unset or missing/wrong header.
    Lab/dev without token: allow (auth disabled).
    """
    expected = configured_token()
    if not expected:
        if token_required():
            return False
        return True
    if not header_value:
        return False
    return secrets.compare_digest(header_value, expected)
