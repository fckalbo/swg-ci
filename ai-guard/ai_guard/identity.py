"""Who sent a request: the heartbeat IP -> PC map the sidecar keeps in Redis.

Looked up only when an event is written or an exception could loosen the answer (decide.loosenable), never for
an allowed request, and once per request. 50 ms at most; any failure or miss gives the IP-only identity. The redis package is imported only by make_redis().
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import time

logger = logging.getLogger(__name__)

# Must equal sidecar/app/policy/source_identity.source_by_ip_key("global", ip) (contract test).
SOURCE_KEY_FMT = "tenant:global:swg:source_by_ip:{ip}"
TIMEOUT_S = 0.05
IP_ONLY = {"source": "ip", "hostname": "", "os_user": "", "device_id": ""}   # no "shared": never matches
_LIMITS = {"hostname": 255, "os_user": 255, "device_id": 128}


def login_of(os_user: str) -> str:
    """The part after the last backslash, stripped, casefolded. Must equal the sidecar's
    ai_pack.policy_model.login_of (contract test): a different fold would match the wrong person.
    Hostnames are folded with strip().casefold() on both sides."""
    return os_user.rsplit("\\", 1)[-1].strip().casefold()


def fold_host(name: str) -> str:
    """How a PC name is compared: strip().casefold(), the same as the sidecar folds an exception's PC subject
    (ai_pack.policy_store.build_policy / policy_model; contract test)."""
    return name.strip().casefold()


def source_key(ip: str) -> str:
    # The sidecar builds the key with get_tenant_key(), which strips ":" from both ends of the part.
    return SOURCE_KEY_FMT.format(ip=ip.strip().strip(":"))


def _valid_ip(ip) -> str | None:
    if not isinstance(ip, str) or not ip.strip():
        return None
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return None


def _is_shared(v) -> bool:
    """The sidecar marks an address two devices used within the TTL (shared_until). Unreadable: shared."""
    if v is None:
        return False
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return True
    return v > time.time()


def _parse(raw) -> dict | None:
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    out = {"source": "agent"}
    for k, n in _LIMITS.items():
        v = data.get(k)
        out[k] = ("" if v is None else str(v)).strip()[:n]
    if not (out["hostname"] or out["os_user"] or out["device_id"]):
        return None
    out["shared"] = _is_shared(data.get("shared_until"))
    return out


async def resolve_identity(redis, client_ip: str, timeout: float = TIMEOUT_S) -> dict:
    """{"source": "agent"|"ip", "hostname", "os_user", "device_id"}. Never raises (except cancellation)."""
    ip = _valid_ip(client_ip)
    if redis is None or ip is None:
        return dict(IP_ONLY)
    try:
        raw = await asyncio.wait_for(redis.get(source_key(ip)), timeout)
    except Exception as exc:  # noqa: BLE001 - timeout, connection, auth, ACL: all mean "unknown"
        logger.debug("identity: lookup failed (%s)", type(exc).__name__)
        return dict(IP_ONLY)
    return _parse(raw) or dict(IP_ONLY)


def make_redis(url: str | None = None):
    """An asyncio Redis client for AI_GUARD_REDIS_URL, or None when it is not set."""
    url = (url if url is not None else os.environ.get("AI_GUARD_REDIS_URL") or "").strip()
    if not url:
        return None
    import redis.asyncio as aioredis

    return aioredis.from_url(url, socket_timeout=TIMEOUT_S, socket_connect_timeout=TIMEOUT_S,
                             health_check_interval=0, retry_on_timeout=False, decode_responses=False)
