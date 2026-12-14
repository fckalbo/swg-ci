"""Probe Pomerium without affecting sidecar /ready."""

from __future__ import annotations

import logging

import httpx

from .. import config
from .metrics import set_pomerium_up

logger = logging.getLogger(__name__)


async def ping_pomerium(*, timeout: float | None = None) -> bool:
    """Return True if Pomerium answers HTTP on the configured probe URL."""
    url = (config.POMERIUM_HEALTH_URL or "").strip()
    if not url:
        set_pomerium_up(False)
        return False
    to = float(timeout if timeout is not None else config.POMERIUM_HEALTH_TIMEOUT_SECONDS)
    try:
        # Lab uses self-signed cert — verify=False for health only (never gates /ready).
        async with httpx.AsyncClient(
            timeout=to, follow_redirects=False, verify=False  # nosec B501
        ) as client:
            r = await client.get(url)
        # Authenticate redirect (3xx) or 200 both mean the process is up.
        ok = r.status_code < 500
        set_pomerium_up(ok)
        return ok
    except Exception as exc:
        logger.debug("pomerium ping failed: %s", exc)
        set_pomerium_up(False)
        return False
