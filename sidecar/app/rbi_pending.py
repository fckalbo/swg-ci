"""Pending SaaS RBI launch URLs for endpoint agents (pilot UX).

Browsers do not render CONNECT 403 HTML, so the agent/tray must open Goblin hop.
Keys are short-TTL Redis entries keyed by enrolled device_id, else by source address
plus requester identity (F-049). TTL matches Goblin's ticket lifetime (120 s).

Anonymous requesters never share a key suffix: each launch gets an ephemeral id
(or the one-time poll secret) so two users behind one NAT cannot overwrite each other.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from . import database

logger = logging.getLogger(__name__)

# Goblin hop ticket lifetime (review 4b); keep the store no longer than the ticket.
_TTL_SEC = 120
_PREFIX_IP_USER = "swg:rbi:pending:ipuser:"
_PREFIX_DEV = "swg:rbi:pending:device:"


def _redis():
    return getattr(database, "redis_client", None)


def _ip_user_key(
    client_ip: str,
    requester_user_id: str | None,
    *,
    ephemeral_id: str | None = None,
) -> str:
    ip = (client_ip or "").strip()
    who = (requester_user_id or "").strip()
    if not who or who.lower() == "anonymous":
        # F-049: never key anonymous as a shared "anonymous" suffix (NAT collision).
        eph = (ephemeral_id or "").strip() or uuid.uuid4().hex
        who = f"eph:{eph}"
    return f"{_PREFIX_IP_USER}{ip}:{who}"


async def remember_rbi_launch(
    *,
    connect_url: str,
    client_ip: str | None,
    device_id: str | None = None,
    dest_host: str = "",
    tenant_id: str | None = None,
    requester_user_id: str | None = None,
    ephemeral_id: str | None = None,
) -> str:
    """Store a one-shot Goblin hop launch URL. Returns launch_id (empty on no-op)."""
    url = (connect_url or "").strip()
    if not url.startswith("http"):
        return ""
    r = _redis()
    if r is None:
        return ""
    launch_id = uuid.uuid4().hex[:16]
    who = (requester_user_id or "").strip()
    eph = (ephemeral_id or "").strip()
    if (not who or who.lower() == "anonymous") and not eph:
        eph = launch_id
    payload = {
        "id": launch_id,
        "url": url,
        "dest_host": (dest_host or "")[:256],
        "requester_user_id": who or None,
        "ephemeral_id": eph or None,
    }
    try:
        device_ids: set[str] = set()
        did = (device_id or "").strip()
        if did:
            device_ids.add(did)
        ip = (client_ip or "").strip()
        # Map CONNECT client IP → enrolled device so desired-state peek by device_id works
        # even when heartbeat last_ip briefly lags the classify XFF.
        if ip and ip not in ("127.0.0.1", "::1"):
            try:
                from .policy.source_identity import resolve_source

                binding = await resolve_source(tenant_id or "global", ip)
                if binding and (binding.device_id or "").strip():
                    device_ids.add(binding.device_id.strip())
            except Exception:  # noqa: BLE001
                logger.debug("rbi_pending source_by_ip lookup skipped", exc_info=True)

        if device_ids:
            for d in device_ids:
                await r.setex(f"{_PREFIX_DEV}{d}", _TTL_SEC, _encode(payload))
        elif ip and ip not in ("127.0.0.1", "::1"):
            await r.setex(
                _ip_user_key(ip, requester_user_id, ephemeral_id=eph),
                _TTL_SEC,
                _encode(payload),
            )
        return launch_id
    except Exception:  # noqa: BLE001
        logger.debug("rbi_pending remember failed", exc_info=True)
        return ""


async def peek_rbi_launch(
    *,
    client_ip: str | None = None,
    device_id: str | None = None,
    requester_user_id: str | None = None,
    ephemeral_id: str | None = None,
) -> dict[str, Any] | None:
    r = _redis()
    if r is None:
        return None
    try:
        did = (device_id or "").strip()
        if did:
            raw = await r.get(f"{_PREFIX_DEV}{did}")
            if raw:
                return _decode(raw)
        ip = (client_ip or "").strip()
        if ip:
            who = (requester_user_id or "").strip()
            # Anonymous without an ephemeral id must not hit a shared key.
            if (not who or who.lower() == "anonymous") and not (ephemeral_id or "").strip():
                return None
            raw = await r.get(
                _ip_user_key(ip, requester_user_id, ephemeral_id=ephemeral_id)
            )
            if raw:
                return _decode(raw)
    except Exception:  # noqa: BLE001
        logger.debug("rbi_pending peek failed", exc_info=True)
    return None


async def clear_rbi_launch(
    *,
    launch_id: str,
    client_ip: str | None = None,
    device_id: str | None = None,
    requester_user_id: str | None = None,
    ephemeral_id: str | None = None,
) -> None:
    r = _redis()
    if r is None or not (launch_id or "").strip():
        return
    try:
        keys = [
            f"{_PREFIX_DEV}{(device_id or '').strip()}",
        ]
        ip = (client_ip or "").strip()
        if ip:
            who = (requester_user_id or "").strip()
            if who and who.lower() != "anonymous":
                keys.append(_ip_user_key(ip, requester_user_id))
            elif (ephemeral_id or "").strip():
                keys.append(
                    _ip_user_key(ip, requester_user_id, ephemeral_id=ephemeral_id)
                )
        for key in keys:
            if not key or key.endswith(":"):
                continue
            raw = await r.get(key)
            if not raw:
                continue
            doc = _decode(raw)
            if doc and doc.get("id") == launch_id:
                await r.delete(key)
    except Exception:  # noqa: BLE001
        logger.debug("rbi_pending clear failed", exc_info=True)


def _encode(payload: dict[str, Any]) -> str:
    import json

    return json.dumps(payload, separators=(",", ":"))


def _decode(raw: Any) -> dict[str, Any] | None:
    import json

    try:
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", "replace")
        doc = json.loads(raw)
        if isinstance(doc, dict) and doc.get("url"):
            return doc
    except Exception:  # noqa: BLE001
        return None
    return None
