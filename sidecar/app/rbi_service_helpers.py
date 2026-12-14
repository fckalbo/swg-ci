"""RBI identity and hop ticket helpers (imported by rbi_service)."""

from __future__ import annotations

import re
import secrets

from . import config, database
from .redis_rate_limit import redis_rate_limit_count

_ANON_EPHEMERAL_RE = re.compile(r"^anon:([^:]+):[0-9a-f]+$")


def mint_ephemeral_anon_requester(client_ip: str) -> str:
    """One-off owner id per anonymous RBI request (not derivable by other NAT clients)."""
    ip = (client_ip or "").strip()
    return f"anon:{ip}:{secrets.token_hex(8)}"


def anonymous_client_ip_from_requester(requester_user_id: str | None) -> str | None:
    uid = (requester_user_id or "").strip()
    m = _ANON_EPHEMERAL_RE.match(uid)
    if m:
        return m.group(1)
    if uid.startswith("anon:") and uid.count(":") == 1:
        return uid[5:]
    return None


def resolve_rbi_requester(
    *,
    tenant_id: str,
    user_id: str | None,
    client_ip: str | None,
) -> tuple[str, str, str, bool]:
    """Return (tenant, requester_user_id, hop_user_key, anonymous_ip_based)."""
    tenant = (tenant_id or "global").strip() or "global"
    uid = (user_id or "").strip()
    ip = (client_ip or "").strip()
    if uid and uid.lower() != "anonymous":
        return tenant, uid, f"{tenant}:{uid}", False
    if ip and ip not in ("unknown", ""):
        requester = f"anon:{ip}"
        return tenant, requester, requester, True
    return tenant, "anonymous", "anonymous", True


async def enforce_anonymous_rbi_rate(*, client_ip: str | None) -> bool:
    """Return True when anonymous client exceeded hourly RBI rate."""
    ip = (client_ip or "").strip()
    if not ip or ip == "unknown":
        return True
    if database.redis_client is None:
        return True
    rate = max(1, int(getattr(config, "RBI_USER_RATE_PER_HOUR", 3)))
    key = f"rbi_anon_rate:{ip}"
    try:
        count = await redis_rate_limit_count(key, 3600)
    except Exception:
        return True
    return count > rate


async def enforce_anonymous_rbi_per_ip_capacity(*, tenant_id: str, client_ip: str | None) -> bool:
    """Return True when this IP already has the max concurrent anonymous RBI sessions."""
    ip = (client_ip or "").strip()
    if not ip or ip == "unknown":
        return True
    if database.rbi_sessions_collection is None:
        return False
    tenant = (tenant_id or "global").strip() or "global"
    cap = max(1, int(getattr(config, "RBI_MAX_ANON_SESSIONS_PER_IP", 3)))
    filt: dict = {
        "status": "active",
        "tenant_id": tenant,
        "anonymous_client_ip": ip,
    }
    active = int(await database.rbi_sessions_collection.count_documents(filt))
    return active >= cap