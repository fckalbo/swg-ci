"""Derive RBI pool cap from SKU env and signed licence feature_limits."""

from __future__ import annotations

from .. import config
from .schema import LicenseContext, LicenseStatus
from .store import peek_license_context

_LICENCE_RBI_LIMIT_KEYS = ("rbi_max_sessions", "rbi_sessions_max")


def _limit_from_payload(ctx: LicenseContext | None) -> int | None:
    if ctx is None or not ctx.is_valid or ctx.payload is None:
        return None
    limits = ctx.payload.feature_limits or {}
    for key in _LICENCE_RBI_LIMIT_KEYS:
        raw = limits.get(key)
        if raw is None:
            continue
        try:
            return max(1, int(raw))
        except (TypeError, ValueError):
            continue
    return None


def effective_rbi_max_sessions() -> int:
    """Pool cap: SKU ``RBI_MAX_SESSIONS``, optional JWT ``feature_limits``, hop ops hint.

    Signed licences today have no standard RBI seat field; vendors should set
    ``feature_limits.rbi_sessions_max`` (alias ``rbi_max_sessions``) when seat counts
    are licence-bound. Until then, ``config/sku/*.env`` ``RBI_MAX_SESSIONS`` is the SKU source of truth.
    """
    sku_cap = max(1, int(getattr(config, "RBI_MAX_SESSIONS", 2) or 2))
    hop_hint = max(1, int(getattr(config, "GOBLIN_LICENCE_MAX_SESSIONS", 2) or 2))
    lic_cap = _limit_from_payload(peek_license_context())
    caps = [sku_cap, hop_hint]
    if lic_cap is not None:
        caps.append(lic_cap)
    return max(1, min(caps))