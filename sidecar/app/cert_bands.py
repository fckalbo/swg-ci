"""Certificate expiry honesty bands (W2-J).

Auto-renewed certificates (inspection leaf, Admin UI when the rotator issues them)
warn only once renewal is overdue — not merely because a share of the lifetime
has elapsed. Certificates nothing renews automatically (appliance CA, operator-
imported Admin UI leaf) keep a share-of-lifetime rule.
"""

from __future__ import annotations

import os
from typing import Any

# Matches scripts/runtime/cert_rotation_daemon.py / docker-compose defaults.
_DEFAULT_ROTATE_BEFORE_DAYS = 7.0
_DEFAULT_CHECK_INTERVAL_SECONDS = 1800.0
_CRITICAL_DAYS_AUTO = 3.0
_LIFETIME_WARN_SHARE = 0.30
_LIFETIME_CRITICAL_SHARE = 0.10

# Historic LEAF_WARN_DAYS=21 is replaced by the auto-renew overdue floor below.
# ca_store.leaf_warn_days() still reads LEAF_WARN_DAYS for rotator-local status;
# Admin API / inbox / Prometheus / console use this module as the single source.


def rotate_before_days() -> float:
    raw = (os.getenv("ROTATE_BEFORE_DAYS") or "").strip()
    if raw:
        try:
            value = float(raw)
            if value > 0:
                return value
        except ValueError:
            pass
    return _DEFAULT_ROTATE_BEFORE_DAYS


def check_interval_seconds() -> float:
    raw = (os.getenv("CHECK_INTERVAL_SECONDS") or "").strip()
    if raw:
        try:
            value = float(raw)
            if value >= 0:
                return value
        except ValueError:
            pass
    return _DEFAULT_CHECK_INTERVAL_SECONDS


def auto_renew_warn_below_days() -> float:
    """Warn when ``days_left`` is strictly below this (renewal overdue after one check lag)."""
    return rotate_before_days() - (check_interval_seconds() / 86400.0)


def auto_renew_critical_days() -> float:
    return _CRITICAL_DAYS_AUTO


def lifetime_band_thresholds(lifetime_days: float) -> tuple[float, float]:
    """Return (warn_days, critical_days) as 30% / 10% of lifetime (non-auto certs)."""
    life = float(lifetime_days)
    if life <= 0:
        raise ValueError("lifetime_days must be positive")
    return life * _LIFETIME_WARN_SHARE, life * _LIFETIME_CRITICAL_SHARE


def cert_expiry_band(
    days_left: float,
    *,
    lifetime_days: float | None = None,
    auto_renewed: bool = True,
) -> str:
    """Classify remaining days. Returns ``ok``, ``warn``, or ``critical``."""
    left = float(days_left)
    if auto_renewed:
        if left <= auto_renew_critical_days():
            return "critical"
        if left < auto_renew_warn_below_days():
            return "warn"
        return "ok"
    if lifetime_days is None or float(lifetime_days) <= 0:
        raise ValueError("lifetime_days required when auto_renewed is false")
    warn, critical = lifetime_band_thresholds(float(lifetime_days))
    if left <= critical:
        return "critical"
    if left <= warn:
        return "warn"
    return "ok"


def enrich_cert_component(
    component: dict[str, Any] | None,
    *,
    lifetime_days: float,
    auto_renewed: bool,
) -> dict[str, Any]:
    """Attach lifetime / auto_renewed / band fields used by the Admin UI helper."""
    out = dict(component or {})
    out["lifetime_days"] = float(lifetime_days)
    out["auto_renewed"] = bool(auto_renewed)
    days = out.get("days_left")
    if days is not None:
        try:
            out["expiry_band"] = cert_expiry_band(
                float(days), lifetime_days=lifetime_days, auto_renewed=auto_renewed
            )
        except (TypeError, ValueError):
            out["expiry_band"] = "unknown"
    return out
