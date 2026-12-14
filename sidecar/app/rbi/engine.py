"""Goblin hop RBI engine (sole backend for remote browser isolation)."""

from __future__ import annotations

import logging
import os
import stat
from typing import Any

from .. import config
from . import goblin_hop as hop

logger = logging.getLogger(__name__)


class RbiError(Exception):
    pass


class RbiCapacityError(RbiError):
    def __init__(self, message: str, *, reason: str = "max_sessions") -> None:
        super().__init__(message)
        self.reason = reason


class RbiUnavailableError(RbiError):
    pass


class RbiForbiddenError(RbiError):
    pass


def rbi_max_sessions() -> int:
    from ..licensing.rbi_capacity import effective_rbi_max_sessions

    return effective_rbi_max_sessions()


def rbi_max_sessions_per_user() -> int:
    raw = getattr(config, "RBI_MAX_SESSIONS_PER_USER", None)
    try:
        return max(1, int(raw if raw is not None else 1))
    except (TypeError, ValueError):
        return 1


def _forbidden_hosts() -> frozenset[str] | None:
    if getattr(config, "SWG_APPLIANCE_MODE", False):
        mgmt = (getattr(config, "SWG_MGMT_IP", None) or "").strip()
        data = (getattr(config, "SWG_DATA_IP", None) or "").strip()
        if not mgmt or not data:
            logger.warning(
                "Goblin hop disabled: SWG_APPLIANCE_MODE without SWG_MGMT_IP and SWG_DATA_IP"
            )
            return None
    hosts = set(hop._DEFAULT_FORBIDDEN_HOSTS)
    mgmt = (getattr(config, "SWG_MGMT_IP", None) or "").strip()
    data = (getattr(config, "SWG_DATA_IP", None) or "").strip()
    if mgmt:
        hosts.add(mgmt)
    if data:
        hosts.add(data)
    return frozenset(hosts)


def _read_hop_token() -> str:
    path = (getattr(config, "GOBLIN_HOP_TOKEN_FILE", None) or "").strip()
    if not path:
        return ""
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
        if mode not in (0o600, 0o400):
            logger.warning("Goblin hop token file mode is %o, expected 0600 or 0400", mode)
            return ""
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        logger.warning("Goblin hop token file unreadable", exc_info=True)
        return ""


def hop_client() -> hop.GoblinHop | None:
    """Build :class:`GoblinHop` from sidecar config (no ``RBI_ENGINE`` / ``from_env``)."""
    url = (getattr(config, "GOBLIN_HOP_URL", None) or "").strip()
    token = _read_hop_token()
    if not url or not token:
        return None
    ca = (getattr(config, "GOBLIN_HOP_CA_FILE", None) or "").strip() or None
    allow_local = bool(getattr(config, "GOBLIN_HOP_ALLOW_LOCAL", False))
    from urllib.parse import urlparse

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    loopback_http = allow_local and host in ("localhost", "127.0.0.1", "::1")
    hosts = _forbidden_hosts()
    if hosts is None:
        return None
    try:
        return hop.GoblinHop(
            url,
            token,
            ca_file=ca,
            allow_http=loopback_http,
            allow_local=False,
            forbidden_hosts=hosts,
        )
    except ValueError as exc:
        logger.warning("Goblin hop client not configured: %s", exc)
        return None


async def available() -> bool:
    client = hop_client()
    if client is None:
        return False
    return await client.available()


async def list_images() -> list[dict[str, Any]]:
    client = hop_client()
    if client is None:
        return []
    try:
        result = await client.list_images()
    except (hop.Unavailable, hop.Unauthorized, hop.GoblinHopError):
        return []
    return [
        {
            "image_id": img.image_id,
            "friendly_name": img.friendly_name,
            "name": img.name,
            "enabled": img.enabled,
            "digest": img.digest,
            "pulled": img.pulled,
        }
        for img in result.images
    ]


async def open_for_user(
    tenant: str,
    user: str,
    target_url: str | None,
    *,
    image_id: str = "firefox",
    ttl_minutes: int | None = None,
) -> dict[str, Any]:
    client = hop_client()
    if client is None:
        raise RbiUnavailableError("goblin hop not configured")
    user_key = hop.normalize_user_key(f"{tenant}:{user}")
    url = target_url or ""
    try:
        session = await client.open_for_user(user_key, url, image_id, ttl_minutes=ttl_minutes)
    except hop.CapacityFull as exc:
        raise RbiCapacityError(str(exc), reason=getattr(exc, "reason", "max_sessions")) from exc
    except hop.Unauthorized as exc:
        raise RbiForbiddenError(str(exc)) from exc
    except (hop.Unavailable, hop.GoblinHopError) as exc:
        raise RbiUnavailableError(str(exc)) from exc
    reused = session.ticket_expires_at is not None
    out = {
        "rbi_session_id": session.id,
        "kasm_id": session.id,
        "connect_url": session.connect_url,
        "image_id": session.image_id or image_id,
        "expires_at": session.expires_at,
        "reused": reused,
        "engine": "goblin",
        "user_key": user_key,
    }
    if getattr(session, "session_ip", None):
        out["session_ip"] = session.session_ip
    return out


async def issue_fresh_ticket(session_id: str) -> str:
    """Mint a new one-time connect URL (includes ``t=``) for an existing hop session."""
    client = hop_client()
    if client is None:
        raise RbiUnavailableError("goblin hop not configured")
    try:
        ticket = await client.ticket(session_id)
    except hop.CapacityFull as exc:
        raise RbiCapacityError(str(exc), reason=getattr(exc, "reason", "max_sessions")) from exc
    except hop.Unauthorized as exc:
        raise RbiForbiddenError(str(exc)) from exc
    except (hop.Unavailable, hop.GoblinHopError) as exc:
        raise RbiUnavailableError(str(exc)) from exc
    return ticket.connect_url


async def destroy(session_id: str) -> bool:
    client = hop_client()
    if client is None:
        return False
    try:
        return await client.destroy(session_id)
    except (hop.GoblinHopError, ValueError):
        return False


async def session_alive(session_id: str, *, timeout_sec: float = 2.0) -> bool:
    """One Goblin call (≤``timeout_sec``): True when the session still accepts a ticket (F-107)."""
    sid = (session_id or "").strip()
    if not sid:
        return False
    client = hop_client()
    if client is None:
        return False
    import asyncio

    try:
        await asyncio.wait_for(client.ticket(sid), timeout=max(0.1, float(timeout_sec)))
        return True
    except hop.Unavailable as exc:
        if getattr(exc, "status_code", None) == 404:
            return False
        return False
    except (hop.GoblinHopError, ValueError, asyncio.TimeoutError):
        return False


async def list_live_session_ids() -> frozenset[str]:
    """Session ids Goblin currently lists as running (sidecar start reconcile, F-107)."""
    client = hop_client()
    if client is None:
        return frozenset()
    try:
        rows = await client.list_sessions()
    except (hop.Unavailable, hop.Unauthorized, hop.GoblinHopError):
        return frozenset()
    return frozenset(str(r.id) for r in rows if r.id)


def _filtered_claim() -> bool:
    """Honesty gate: True only when proof-VM acceptance has flipped the proven flag."""
    from .. import config

    return bool(getattr(config, "RBI_GATEWAY_POLICY_PROVEN", False))


async def overview() -> dict[str, Any]:
    client = hop_client()
    if client is None:
        return {
            "engine": "goblin",
            "filtered": _filtered_claim(),
            "available": False,
            "max_sessions": rbi_max_sessions(),
            "active": 0,
            "remaining": rbi_max_sessions(),
        }
    try:
        ov = await client.overview()
    except hop.Unauthorized as exc:
        raise RbiForbiddenError(str(exc)) from exc
    except (hop.Unavailable, hop.GoblinHopError) as exc:
        raise RbiUnavailableError(str(exc)) from exc
    merged: dict[str, Any] = {
        "engine": "goblin",
        # W3-R2: keep filtered=False until RBI_GATEWAY_POLICY_PROVEN (proof VM).
        "filtered": _filtered_claim(),
    }
    max_s = rbi_max_sessions()
    active = int(ov.active or 0)
    remaining = max(0, max_s - active)
    merged["hop_active"] = active
    merged["hop_max_sessions"] = int(ov.max_sessions or 0)
    merged["max_sessions"] = max_s
    merged["active"] = active
    merged["remaining"] = remaining
    merged["available"] = bool(ov.available)
    return merged