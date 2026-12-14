"""JWT audience constants — separate tokens for admin API vs classify (B7)."""

from __future__ import annotations

from . import config

# Route-class audiences (override via env in config.py).
AUDIENCE_ADMIN = config.JWT_AUDIENCE_ADMIN
AUDIENCE_CLASSIFY = config.JWT_AUDIENCE_CLASSIFY


def audience_for_admin() -> str:
    """Audience claim required for admin console / BFF Bearer tokens."""
    return AUDIENCE_ADMIN


def audience_for_classify() -> str:
    """Audience claim required for POST /classify ``jwt_token``."""
    return AUDIENCE_CLASSIFY
