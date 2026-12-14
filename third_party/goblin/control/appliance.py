"""Appliance-mode helpers: mode detection, owner hashing, effective caps."""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .settings import Settings

_APPLIANCE_PRODUCT_MAX = 10


def is_appliance_env() -> bool:
    raw = (os.environ.get("GOBLIN_APPLIANCE") or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def product_ceiling(settings: Settings) -> int:
    if settings.goblin_appliance:
        return _APPLIANCE_PRODUCT_MAX
    from .settings import _PRODUCT_MAX

    return _PRODUCT_MAX


def owner_hash(owner: str, *, key: str) -> str:
    """Opaque owner fingerprint for reuse; never log `owner` in clear."""
    raw = (owner or "").strip()
    if not raw:
        return ""
    return hmac.new(key.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()


def owner_pepper(settings: Settings) -> str:
    key = (getattr(settings, "goblin_owner_key", None) or "").strip()
    if settings.goblin_appliance:
        if len(key) < 32:
            raise ValueError("GOBLIN_OWNER_KEY required in appliance mode")
        return key
    return key or (settings.goblin_operator_token or "").strip()


def effective_max_sessions(
    *,
    configured: int,
    product_max: int,
    licence_cap: int | None,
    mem_total_mib: int | None,
    gateway_reserve_mib: int,
    goblin_reserve_mib: int,
    per_session_mib: int,
    appliance: bool = False,
) -> int:
    """RAM-derived seat cap (Firefox class), then min() with configured and licence."""
    if appliance and mem_total_mib is None:
        return 0
    cfg_cap = min(int(product_max), int(configured))
    caps: list[int] = [cfg_cap]
    if licence_cap is not None and int(licence_cap) >= 0:
        caps.append(int(licence_cap))
    if mem_total_mib is not None:
        budget = int(mem_total_mib) - int(gateway_reserve_mib) - int(goblin_reserve_mib)
        if per_session_mib > 0:
            seats = budget // int(per_session_mib) if budget > 0 else 0
            caps.append(max(0, seats))
        elif appliance:
            caps.append(0)
    return max(0, min(caps))