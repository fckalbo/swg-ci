"""Short-lived classify JWTs for Envoy Wasm. Never persist a year-long static token in git."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import jwt

from . import config
from .jwt_tokens import issue_classify_service_token

logger = logging.getLogger(__name__)

CLASSIFY_JWT_PLACEHOLDERS = frozenset({"", "redacted", "replace_at_deploy", "changeme", "todo"})
ENVOY_WASM_SERVICE_SUB = "envoy-wasm"

# Envoy keeps a replaced filter config in use while it drains the old filter chain
# (--drain-time-s, 600 s by default; the appliance does not change it).
ENVOY_DRAIN_SECONDS = 600


def runtime_token_min_remaining_seconds() -> int:
    """How long the token written into ``listeners.yaml`` must still be valid to be kept.

    The leader looks at it every ``EDGE_POLICY_SNAPSHOT_SECONDS``. A token it keeps now must
    last until the next look, and then for as long as Envoy still uses the filter config that
    look replaces (the drain time); an Envoy that restarts in between starts from that file.
    """
    skew = max(0, int(config.CLASSIFY_SERVICE_TOKEN_REFRESH_SKEW_SECONDS))
    return max(0, int(config.EDGE_POLICY_SNAPSHOT_SECONDS)) + ENVOY_DRAIN_SECONDS + skew


def runtime_token_ttl_seconds() -> int:
    """Lifetime of a newly minted runtime token: the configured one, but never so short that
    the token is due again at the next look (then every loop would rewrite ``listeners.yaml``
    and the replaced filter config would run out while Envoy still drains it)."""
    return max(int(config.CLASSIFY_SERVICE_TOKEN_TTL_SECONDS), 2 * runtime_token_min_remaining_seconds())


def is_placeholder_classify_jwt(token: str | None) -> bool:
    """True when the value is missing or a repo/deploy placeholder (not a JWT)."""
    raw = (token or "").strip()
    if not raw:
        return True
    return raw.lower() in CLASSIFY_JWT_PLACEHOLDERS


def peek_classify_token_claims(token: str) -> dict:
    """Parse claims without verifying the signature (expiry / aud inspection only)."""
    return jwt.decode(token, options={"verify_signature": False, "verify_exp": False, "verify_aud": False})


def classify_token_usable(
    token: str | None, *, now: datetime | None = None, min_remaining: int | None = None
) -> bool:
    """False for missing, placeholder, wrong aud, or expiring within ``min_remaining`` seconds
    (default: the refresh skew)."""
    if is_placeholder_classify_jwt(token):
        return False
    assert token is not None
    try:
        claims = peek_classify_token_claims(token.strip())
    except (jwt.InvalidTokenError, ValueError, KeyError):
        return False
    aud = claims.get("aud")
    expected = config.JWT_AUDIENCE_CLASSIFY
    if isinstance(aud, str):
        if aud != expected:
            return False
    elif isinstance(aud, (list, tuple, set)):
        if expected not in aud:
            return False
    else:
        return False
    exp = claims.get("exp")
    if exp is None:
        return False
    moment = now or datetime.now(timezone.utc)
    remaining = int(exp) - int(moment.timestamp())
    if min_remaining is None:
        min_remaining = max(0, int(config.CLASSIFY_SERVICE_TOKEN_REFRESH_SKEW_SECONDS))
    return remaining > min_remaining


def resolve_classify_service_token(existing: str | None = "", *, now: datetime | None = None) -> str:
    """Keep a runtime token that lasts until it can be renewed in time (see
    ``runtime_token_min_remaining_seconds``); otherwise mint a new one. Empty on mint failure."""
    if classify_token_usable(existing, now=now, min_remaining=runtime_token_min_remaining_seconds()):
        return str(existing).strip()
    try:
        return issue_classify_service_token(expires_seconds=runtime_token_ttl_seconds())
    except Exception:
        logger.warning("Could not mint classify service JWT; leaving empty", exc_info=True)
        return ""


def sanitize_repo_classify_jwt(payload: dict) -> dict:
    """Tracked wasm_plugin_config.json must never contain a live classify JWT."""
    out = dict(payload)
    out["classify_jwt"] = ""
    return out
