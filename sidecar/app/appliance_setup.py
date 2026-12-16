"""Appliance setup gate — block data-plane until network is CONFIGURED."""

from __future__ import annotations

import logging
import time

from fastapi import HTTPException, status

from . import config
from .host_agent_client import fetch_network_status

logger = logging.getLogger(__name__)

_CACHE_TTL_SEC = float(__import__("os").getenv("SWG_APPLIANCE_SETUP_CACHE_SEC", "5"))
_cache_setup_required: bool | None = None
_cache_at: float = 0.0


async def is_setup_required() -> bool:
    """True when appliance mode is on and host-agent state is not CONFIGURED."""
    global _cache_setup_required, _cache_at
    if not config.SWG_APPLIANCE_MODE:
        return False
    if not (config.SWG_HOST_AGENT_PRESENT and config.SWG_HOST_AGENT_NETWORK):
        # Setup owns the network (appliance image): the stack runs only after Setup applied
        # it, so there is no agent network state to wait for (rc13).
        return False
    now = time.monotonic()
    if _cache_setup_required is not None and (now - _cache_at) < _CACHE_TTL_SEC:
        return _cache_setup_required
    status_body = await fetch_network_status()
    required = status_body.setup_required
    if not status_body.agent_reachable and config.SWG_APPLIANCE_SETUP_GATE_STRICT:
        required = True
    _cache_setup_required = required
    _cache_at = now
    return required


def invalidate_setup_cache() -> None:
    global _cache_setup_required, _cache_at
    _cache_setup_required = None
    _cache_at = 0.0


async def enforce_appliance_configured() -> None:
    """Raise 403 when proxy/data-plane must stay offline until network setup."""
    if not config.SWG_APPLIANCE_SETUP_GATE:
        return
    if await is_setup_required():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Appliance network setup required before proxy traffic",
            headers={"X-Appliance-State": "SETUP_REQUIRED"},
        )
