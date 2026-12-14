"""PR29: DNS-without-proxy suspicion — list of signals, not bypass prevention.

Honesty banner (mandatory): Suspected unproxied activity. Signal only.
Does not detect full bypass, VPN use, non-enrolled devices, or offline browsing.
Not bypass prevention.
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from .. import config, database

logger = logging.getLogger(__name__)

HONESTY = (
    "Suspected unproxied activity. Signal only. "
    "Does not detect full bypass, VPN use, non-enrolled devices, or offline browsing. "
    "Not bypass prevention."
)

REASON = "dns_without_proxy_suspicion"
REDIS_EVENTS = "swg:proxy_compliance:events"
REDIS_IGNORED = "swg:proxy_compliance:ignored"
WINDOW_SECONDS_DEFAULT = 300
MAX_EVENTS = 500


def ff_on() -> bool:
    return bool(getattr(config, "FF_PROXY_COMPLIANCE_VISIBILITY", False))


def _claims() -> dict[str, bool]:
    return {
        "bypass_prevention": False,
        "full_bypass_detection": False,
        "vpn_detection": False,
        "non_enrolled_detection": False,
        "offline_detection": False,
        "host_firewall": False,
        "agent_change": False,
    }


async def status_payload() -> dict[str, Any]:
    enabled = ff_on()
    if not enabled:
        return {
            "configured": False,
            "status": "not_configured",
            "ff_proxy_compliance_visibility": False,
            "honesty": (
                "FF_PROXY_COMPLIANCE_VISIBILITY is false — suspected unproxied visibility off. "
                + HONESTY
            ),
            "claims": _claims(),
            "suspected_unproxied_events": [],
            "count": 0,
        }
    events = await list_events(limit=50)
    return {
        "configured": True,
        "status": "ok",
        "ff_proxy_compliance_visibility": True,
        "honesty": HONESTY,
        "claims": _claims(),
        "window_seconds": int(
            getattr(config, "PROXY_COMPLIANCE_WINDOW_SECONDS", WINDOW_SECONDS_DEFAULT)
            or WINDOW_SECONDS_DEFAULT
        ),
        "suspected_unproxied_events": events,
        "count": len(events),
        "aggregation": None,  # never a bypass score
    }


async def resolve_device_id(client_ip: str, *, tenant_id: str = "global") -> str | None:
    """Attribute device_id only when pilot registry has last_ip match."""
    ip = (client_ip or "").strip()
    if not ip:
        return None
    try:
        from ..pilot import store as pilot_store

        coll = database.authenticated_collection("pilot_endpoints")
        if coll is None:
            return None
        doc = await coll.find_one(
            {"tenant_id": tenant_id, "last_ip": ip},
            {"device_id": 1},
        )
        if doc and doc.get("device_id"):
            return str(doc["device_id"])
        # also try client_ip field
        doc = await coll.find_one(
            {"tenant_id": tenant_id, "client_ip": ip},
            {"device_id": 1},
        )
        if doc and doc.get("device_id"):
            return str(doc["device_id"])
        _ = pilot_store
    except Exception as exc:
        logger.debug("proxy_compliance device resolve skipped: %s", exc)
    return None


def _norm_host(h: str) -> str:
    return (h or "").strip().lower().rstrip(".")


async def evaluate_and_record(
    *,
    client_ip: str,
    qname: str,
    proxy_matched: bool,
    tenant_id: str = "global",
    source_type: str = "live",
    ts: datetime | None = None,
) -> dict[str, Any] | None:
    """If DNS observed without matching proxy request → record suspicion. Else None."""
    if not ff_on():
        return None
    if proxy_matched:
        return None
    host = _norm_host(qname)
    ip = (client_ip or "").strip()
    if not host or not ip:
        return None
    ignored = await _is_ignored(ip, host)
    if ignored:
        return None
    device_id = await resolve_device_id(ip, tenant_id=tenant_id)
    now = ts or datetime.now(UTC)
    event = {
        "event_id": str(uuid.uuid4()),
        "reason": REASON,
        "kind": REASON,
        "qname": host,
        "host": host,
        "client_ip": ip,
        "device_id": device_id,  # may be None → client_ip-only
        "attribution": "device_id" if device_id else "client_ip_only",
        "source_type": source_type if source_type in ("live", "seed") else "seed",
        "ts": now.isoformat(),
        "tenant_id": tenant_id,
        "honesty": HONESTY,
        # Explicit: not labelled bypass
        "label": "suspected_unproxied_event",
    }
    await _append_event(event)
    return event


async def _append_event(event: dict[str, Any]) -> None:
    coll = getattr(database, "proxy_compliance_collection", None)
    if coll is not None:
        try:
            await coll.insert_one(dict(event))
            return
        except Exception as exc:
            logger.debug("proxy_compliance mongo insert failed: %s", exc)
    if database.redis_client is None:
        return
    import json

    try:
        await database.redis_client.lpush(REDIS_EVENTS, json.dumps(event, sort_keys=True))
        await database.redis_client.ltrim(REDIS_EVENTS, 0, MAX_EVENTS - 1)
    except Exception as exc:
        logger.debug("proxy_compliance redis append failed: %s", exc)


async def list_events(*, limit: int = 100, tenant_id: str = "global") -> list[dict[str, Any]]:
    lim = max(1, min(int(limit), 200))
    out: list[dict[str, Any]] = []
    coll = getattr(database, "proxy_compliance_collection", None)
    if coll is not None:
        try:
            cur = coll.find({"tenant_id": tenant_id}).sort("ts", -1).limit(lim)
            async for doc in cur:
                d = {k: v for k, v in doc.items() if k != "_id"}
                out.append(d)
            return out
        except Exception as exc:
            logger.debug("proxy_compliance mongo list failed: %s", exc)
    if database.redis_client is None:
        return out
    import json

    try:
        raws = await database.redis_client.lrange(REDIS_EVENTS, 0, lim - 1)
        for raw in raws or []:
            try:
                d = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8", "ignore"))
                if d.get("tenant_id", "global") == tenant_id:
                    out.append(d)
            except Exception:
                continue
    except Exception as exc:
        logger.debug("proxy_compliance redis list failed: %s", exc)
    return out


async def _is_ignored(client_ip: str, host: str) -> bool:
    if database.redis_client is None:
        return False
    key = f"{client_ip}|{host}"
    try:
        return bool(await database.redis_client.sismember(REDIS_IGNORED, key))
    except Exception:
        return False


async def ignore_pair(
    *,
    client_ip: str,
    qname: str,
    updated_by: str = "operator",
) -> dict[str, Any]:
    """Operator ignore — does not enforce; only suppresses future list rows for pair."""
    if not ff_on():
        raise RuntimeError("not_configured")
    ip = (client_ip or "").strip()
    host = _norm_host(qname)
    if not ip or not host:
        raise ValueError("client_ip_and_qname_required")
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    key = f"{ip}|{host}"
    await database.redis_client.sadd(REDIS_IGNORED, key)
    return {
        "ok": True,
        "ignored": {"client_ip": ip, "qname": host},
        "updated_by": (updated_by or "operator")[:128],
        "honesty": HONESTY + " Ignore is operator hygiene only — not enforcement.",
        "claims": _claims(),
    }


async def seed_lab(
    *,
    client_ip: str,
    qname: str,
    proxy_matched: bool = False,
    tenant_id: str = "global",
    device_id: str | None = None,
) -> dict[str, Any]:
    """Lab seed for verify — source_type=seed."""
    if not ff_on():
        raise RuntimeError("not_configured")
    if device_id and database.authenticated_collection("pilot_endpoints") is not None:
        # optional: stamp last_ip so resolve works
        try:
            coll = database.authenticated_collection("pilot_endpoints")
            await coll.update_one(
                {"device_id": device_id, "tenant_id": tenant_id},
                {
                    "$set": {
                        "last_ip": client_ip.strip()[:64],
                        "updated_at": datetime.now(UTC),
                    }
                },
                upsert=False,
            )
        except Exception:
            pass
    ev = await evaluate_and_record(
        client_ip=client_ip,
        qname=qname,
        proxy_matched=proxy_matched,
        tenant_id=tenant_id,
        source_type="seed",
    )
    return {
        "ok": True,
        "recorded": ev is not None,
        "event": ev,
        "proxy_matched": proxy_matched,
        "honesty": HONESTY,
        "claims": _claims(),
    }
