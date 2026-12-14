"""HTTP client for Blocky REST API (compose-internal)."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from .. import config
from .metrics import set_blocky_up

logger = logging.getLogger(__name__)


def _base_url() -> str:
    return (config.BLOCKY_API_URL or "http://blocky:4000").rstrip("/")


def _headers() -> dict[str, str]:
    token = (config.BLOCKY_API_TOKEN or "").strip()
    if not token and config.BLOCKY_API_TOKEN_FILE:
        try:
            token = open(config.BLOCKY_API_TOKEN_FILE, encoding="utf-8").read().strip()
        except OSError as exc:
            logger.debug("BLOCKY_API_TOKEN_FILE read skip: %s", exc)
    if not token:
        return {}
    return {"Authorization": f"Bearer {token}"}


async def ping_blocky(*, timeout: float = 2.0) -> bool:
    """Probe Blocky HTTP API. Updates ``amastan_blocky_up``."""
    url = f"{_base_url()}/api/blocking/status"
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(url, headers=_headers())
            ok = resp.status_code < 500
            set_blocky_up(ok)
            return ok
    except Exception as exc:
        logger.debug("blocky ping failed: %s", exc)
        set_blocky_up(False)
        return False


async def refresh_lists(*, timeout: float = 10.0) -> dict[str, Any]:
    """POST /api/lists/refresh after denylist file change."""
    url = f"{_base_url()}/api/lists/refresh"
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(url, headers=_headers())
        set_blocky_up(resp.status_code < 500)
        if resp.status_code >= 400:
            raise RuntimeError(f"blocky refresh failed: {resp.status_code} {resp.text[:200]}")
        return {"ok": True, "status": resp.status_code}


async def query_domain(domain: str, *, timeout: float = 5.0) -> dict[str, Any]:
    """POST /api/query — lab/debug helper."""
    url = f"{_base_url()}/api/query"
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(
            url,
            headers={**_headers(), "Content-Type": "application/json"},
            json={"query": domain, "type": "A"},
        )
        set_blocky_up(resp.status_code < 500)
        body: Any
        try:
            body = resp.json()
        except Exception:
            body = {"raw": resp.text[:500]}
        return {"status": resp.status_code, "body": body}
