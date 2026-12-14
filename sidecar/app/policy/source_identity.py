"""Resolve proxy traffic to an enrolled PC (hostname, IP, interactive user).

Classify JWTs are service tokens (``envoy-wasm``, probe ``sub``s). They must never
appear as the operator User/Source column. v1 maps last heartbeat IP → device.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field

from ..auth import get_tenant_key
from .. import database

logger = logging.getLogger(__name__)

UNATTRIBUTED = "unattributed"
SOURCE_BY_IP_TTL_SECONDS = 15 * 60
TX_TRIES = 4       # WATCH conflicts retried before the address is written as shared
SERVICE_SUBS = frozenset({"envoy-wasm", "anonymous", UNATTRIBUTED})
_SERVICE_SUFFIXES = ("-cls", "-probe", "-classify", "-classifier")


@dataclass
class SourceBinding:
    """Enrolled device identity bound to a client IP at heartbeat time."""

    device_id: str = ""
    hostname: str = ""
    os_user: str = ""
    client_ip: str | None = None
    ts: float = field(default=0.0)


def source_by_ip_key(tenant_id: str, ip: str) -> str:
    """Redis key ``tenant:{id}:swg:source_by_ip:{ip}``."""
    return get_tenant_key("swg:source_by_ip", (ip or "").strip(), tenant_id=tenant_id or "global")


def rbi_session_by_ip_key(tenant_id: str, ip: str) -> str:
    """Redis key for a live remote-browser session container address → requester."""
    return get_tenant_key("swg:rbi_session_by_ip", (ip or "").strip(), tenant_id=tenant_id or "global")


def is_service_classifier_sub(sub: str | None) -> bool:
    """True when ``sub`` is a classify/probe token, not a person at a keyboard."""
    raw = (sub or "").strip()
    if not raw:
        return True
    if "\\" in raw:
        return False
    low = raw.lower()
    if low in SERVICE_SUBS:
        return True
    if low.endswith(_SERVICE_SUFFIXES):
        return True
    if "probe" in low:
        return True
    return False


def display_user_id(resolved: SourceBinding) -> str:
    """``HOST\\user`` when both are known, else hostname, else ``unattributed``."""
    host = (resolved.hostname or "").strip()
    user = (resolved.os_user or "").strip()
    if user and "\\" in user:
        return user
    if host and user:
        return f"{host}\\{user}"
    if user:
        return user
    if host:
        return host
    return UNATTRIBUTED


def format_source_label(resolved: SourceBinding, *, user_id: str | None = None) -> str:
    """Operator Source cell: always show the address; ``(no user)`` when identity is unknown."""
    host = (resolved.hostname or "").strip()
    ip = (resolved.client_ip or "").strip()
    display = (user_id or "").strip() or display_user_id(resolved)
    if is_service_classifier_sub(display):
        display = display_user_id(resolved)
    if is_service_classifier_sub(display) or display == UNATTRIBUTED:
        display = ""
    parts: list[str] = []
    if host:
        parts.append(host)
    if ip:
        parts.append(ip)
    if display and display != host:
        parts.append(display)
    elif ip and not host and not display:
        parts.append("(no user)")
    elif host and not display:
        parts.append("(no user)")
    elif not parts:
        parts.append("(no user)")
    return " · ".join(parts)


def public_user_id(user_id: str | None) -> str:
    """Hide leftover classify JWT subjects on the read path."""
    if is_service_classifier_sub(user_id):
        return UNATTRIBUTED
    return (user_id or "").strip() or UNATTRIBUTED


def _parse_binding(raw: object, *, client_ip: str | None) -> SourceBinding:
    if raw is None:
        return SourceBinding(client_ip=client_ip)
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", errors="replace")
    if not isinstance(raw, str) or not raw.strip():
        return SourceBinding(client_ip=client_ip)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return SourceBinding(client_ip=client_ip)
    if not isinstance(data, dict):
        return SourceBinding(client_ip=client_ip)
    ts_raw = data.get("ts") or 0
    try:
        ts = float(ts_raw)
    except (TypeError, ValueError):
        ts = 0.0
    return SourceBinding(
        device_id=str(data.get("device_id") or "").strip()[:128],
        hostname=str(data.get("hostname") or "").strip()[:255],
        os_user=str(data.get("os_user") or "").strip()[:128],
        client_ip=client_ip,
        ts=ts,
    )


def _shared_until(old: dict | None, device_id: str, now: float) -> float | None:
    """When two devices used this address within the TTL, the time until which the guard treats it as shared
    (now + TTL, never earlier than a mark already there). Otherwise the existing mark is kept as it is."""
    if old is None:
        return None
    kept = old.get("shared_until")
    kept = float(kept) if isinstance(kept, (int, float)) and not isinstance(kept, bool) else 0.0
    try:
        recent = now - float(old.get("ts") or 0) <= SOURCE_BY_IP_TTL_SECONDS
    except (TypeError, ValueError):
        recent = True
    if str(old.get("device_id") or "") != device_id and recent:
        return max(now + SOURCE_BY_IP_TTL_SECONDS, kept)
    return kept if kept > now else None


def _encode(record: dict, shared_until: float | None) -> str:
    return json.dumps({**record, **({"shared_until": shared_until} if shared_until else {})}, separators=(",", ":"))


async def _store(client, key: str, record: dict, now: float) -> None:
    """Read the old record and write the new one in one WATCH/MULTI transaction, so two heartbeats from two
    devices cannot both miss each other (the later write would erase the mark). Fails closed: when the
    transaction keeps conflicting or the read fails, the address is written as shared for one TTL (a lost mark
    could let an exception match someone on a shared address; a spurious one only pauses exceptions there)."""
    from redis.exceptions import WatchError

    closed = _encode(record, now + SOURCE_BY_IP_TTL_SECONDS)
    try:
        for _ in range(TX_TRIES):
            async with client.pipeline(transaction=True) as pipe:
                try:
                    await pipe.watch(key)
                    old = _parse_stored(await pipe.get(key))
                    payload = _encode(record, _shared_until(old, record["device_id"], now))
                    pipe.multi()
                    pipe.set(key, payload, ex=SOURCE_BY_IP_TTL_SECONDS)
                    await pipe.execute()
                    return
                except WatchError:
                    continue
    except Exception:
        logger.debug("source_by_ip read failed, marking shared", exc_info=True)
    await client.set(key, closed, ex=SOURCE_BY_IP_TTL_SECONDS)


def _parse_stored(raw: object) -> dict | None:
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", errors="replace")
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


async def remember_source(tenant_id: str, ip: str | None, binding: SourceBinding) -> None:
    """Write heartbeat IP → device map (TTL ≈ stale heartbeat window)."""
    addr = (ip or "").strip()
    if not addr or addr.lower() == "unknown":
        return
    client = database.redis_client
    if client is None:
        return
    now = time.time()
    record = {
        "device_id": (binding.device_id or "")[:128],
        "hostname": (binding.hostname or "")[:255],
        "os_user": (binding.os_user or "")[:128],
        "ts": int(now),
    }
    try:
        from ..redis_call import redis_call_or_none

        await redis_call_or_none(_store, client, source_by_ip_key(tenant_id, addr), record, now)
    except Exception:
        logger.debug("source_by_ip remember failed for %s", addr, exc_info=True)


async def remember_rbi_session_source(
    *,
    tenant_id: str,
    session_ip: str | None,
    binding: SourceBinding,
    requester_user_id: str,
    session_id: str,
    ttl_seconds: int = SOURCE_BY_IP_TTL_SECONDS,
) -> None:
    """Bind a Goblin session container address to the requester for the session lifetime."""
    addr = (session_ip or "").strip()
    if not addr or addr.lower() == "unknown":
        return
    client = database.redis_client
    if client is None:
        return
    now = time.time()
    record = {
        "device_id": (binding.device_id or "")[:128],
        "hostname": (binding.hostname or "")[:255],
        "os_user": (binding.os_user or "")[:128],
        "requester_user_id": (requester_user_id or "")[:128],
        "session_id": (session_id or "")[:64],
        "ts": int(now),
        "kind": "rbi_session",
    }
    try:
        from ..redis_call import redis_call_or_none

        await redis_call_or_none(
            client.set,
            rbi_session_by_ip_key(tenant_id, addr),
            json.dumps(record, separators=(",", ":")),
            ex=max(60, int(ttl_seconds)),
        )
    except Exception:
        logger.debug("rbi_session_by_ip remember failed for %s", addr, exc_info=True)


async def forget_rbi_session_source(*, tenant_id: str, session_ip: str | None) -> None:
    addr = (session_ip or "").strip()
    if not addr:
        return
    client = database.redis_client
    if client is None:
        return
    try:
        from ..redis_call import redis_call_or_none

        await redis_call_or_none(client.delete, rbi_session_by_ip_key(tenant_id, addr))
    except Exception:
        logger.debug("rbi_session_by_ip forget failed for %s", addr, exc_info=True)


async def resolve_source(tenant_id: str, ip: str | None) -> SourceBinding:
    """Lookup enrolled device for ``ip``. Miss/stale → empty binding (still carries IP).

    W3-R2: a live remote-browser session address resolves to the requester who launched it.
    """
    addr = (ip or "").strip()
    if not addr or addr.lower() == "unknown":
        return SourceBinding(client_ip=None)
    client = database.redis_client
    if client is None:
        return SourceBinding(client_ip=addr)
    raw = None
    try:
        from ..redis_call import redis_call_or_none

        # Prefer the RBI session map so traffic from inside a session carries the requester.
        raw = await redis_call_or_none(client.get, rbi_session_by_ip_key(tenant_id, addr))
        if raw:
            binding = _parse_binding(raw, client_ip=addr)
            if binding.hostname or binding.os_user or binding.device_id:
                return binding
            # Fall through to device map when the session row only had requester_user_id.
            data = _parse_stored(raw) or {}
            req = str(data.get("requester_user_id") or "").strip()
            if req:
                return SourceBinding(
                    hostname=binding.hostname,
                    os_user=req if "\\" not in req else req,
                    device_id=binding.device_id,
                    client_ip=addr,
                    ts=binding.ts,
                )
        raw = await redis_call_or_none(client.get, source_by_ip_key(tenant_id, addr))
    except Exception:
        logger.debug("source_by_ip resolve failed for %s", addr, exc_info=True)
        return SourceBinding(client_ip=addr)
    return _parse_binding(raw, client_ip=addr)


async def bind_classify_source(
    *,
    tenant_id: str,
    jwt_sub: str | None,
    client_ip: str | None,
) -> tuple[str, SourceBinding]:
    """Display user_id for classify logs. Never returns a service/probe JWT ``sub``."""
    resolved = await resolve_source(tenant_id, client_ip)
    if client_ip:
        resolved.client_ip = client_ip
    sub = (jwt_sub or "").strip()
    if is_service_classifier_sub(sub) or resolved.hostname or resolved.os_user:
        return display_user_id(resolved), resolved
    return sub or UNATTRIBUTED, resolved


async def attach_source_fields(
    *,
    tenant_id: str,
    jwt_sub: str | None,
    client_ip: str | None,
) -> dict[str, str | None]:
    """Mongo ``requests`` identity fields (write-time enrich)."""
    user_id, resolved = await bind_classify_source(
        tenant_id=tenant_id, jwt_sub=jwt_sub, client_ip=client_ip
    )
    orig = (jwt_sub or "").strip()
    out: dict[str, str | None] = {
        "user_id": user_id,
        "client_ip": resolved.client_ip,
        "source_hostname": resolved.hostname or None,
        "os_user": resolved.os_user or None,
        "device_id": resolved.device_id or None,
        "classifier_sub": orig[:128] if is_service_classifier_sub(orig) and orig else None,
    }
    return out
