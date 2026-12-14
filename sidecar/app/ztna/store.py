"""Mongo ``ztna_apps`` — private app catalog for Pomerium routes."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from .. import config, database
from ..redis_call import redis_call_or_none
from .metrics import set_apps_count

_APP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,62}$")
# R27-C: operator-gated enable without baking FF into compose (default off).
_REDIS_MODE = "ztna:operator:mode"
_ALLOWED_MODES = frozenset({"off", "enforcing"})


def valid_app_id(app_id: str) -> bool:
    return bool(_APP_ID_RE.match((app_id or "").strip()))


def serialize_app(doc: dict[str, Any] | None) -> dict[str, Any] | None:
    if not doc:
        return None
    return {
        "app_id": doc.get("app_id"),
        "name": doc.get("name"),
        "from_url": doc.get("from_url"),
        "to_url": doc.get("to_url"),
        "allowed_domains": list(doc.get("allowed_domains") or []),
        "allowed_users": list(doc.get("allowed_users") or []),
        "enabled": bool(doc.get("enabled", True)),
        "tenant_id": doc.get("tenant_id") or "global",
        "updated_at": doc.get("updated_at").isoformat() if doc.get("updated_at") else None,
    }


async def list_apps(*, tenant_id: str = "global", limit: int = 100) -> list[dict[str, Any]]:
    coll = database.ztna_apps_collection
    if coll is None:
        return []
    tenant = (tenant_id or "global").strip() or "global"
    cur = coll.find({"tenant_id": tenant}).sort("app_id", 1).limit(max(1, min(int(limit), 200)))
    out: list[dict[str, Any]] = []
    async for doc in cur:
        out.append(doc)
    set_apps_count(len(out))
    return out


async def get_app(app_id: str, *, tenant_id: str = "global") -> dict[str, Any] | None:
    coll = database.ztna_apps_collection
    if coll is None:
        return None
    tenant = (tenant_id or "global").strip() or "global"
    return await coll.find_one({"tenant_id": tenant, "app_id": (app_id or "").strip()})


async def upsert_app(
    *,
    app_id: str,
    name: str,
    from_url: str,
    to_url: str,
    tenant_id: str = "global",
    allowed_domains: list[str] | None = None,
    allowed_users: list[str] | None = None,
    enabled: bool = True,
) -> dict[str, Any] | None:
    coll = database.ztna_apps_collection
    if coll is None:
        return None
    aid = (app_id or "").strip().lower()
    if not valid_app_id(aid):
        raise ValueError("invalid_app_id")
    tenant = (tenant_id or "global").strip() or "global"
    now = datetime.now(UTC)
    fields = {
        "app_id": aid,
        "name": (name or aid).strip()[:128],
        "from_url": (from_url or "").strip()[:512],
        "to_url": (to_url or "").strip()[:512],
        "allowed_domains": [d.strip() for d in (allowed_domains or []) if d and d.strip()][:64],
        "allowed_users": [u.strip() for u in (allowed_users or []) if u and u.strip()][:128],
        "enabled": bool(enabled),
        "tenant_id": tenant,
        "updated_at": now,
    }
    if not fields["from_url"] or not fields["to_url"]:
        raise ValueError("from_url_and_to_url_required")
    await coll.update_one(
        {"tenant_id": tenant, "app_id": aid},
        {"$set": fields, "$setOnInsert": {"created_at": now}},
        upsert=True,
    )
    return await get_app(aid, tenant_id=tenant)


async def delete_app(app_id: str, *, tenant_id: str = "global") -> bool:
    coll = database.ztna_apps_collection
    if coll is None:
        return False
    tenant = (tenant_id or "global").strip() or "global"
    res = await coll.delete_one({"tenant_id": tenant, "app_id": (app_id or "").strip().lower()})
    return bool(res.deleted_count)


async def ensure_demo_app(*, tenant_id: str = "global", data_ip: str | None = None) -> dict[str, Any] | None:
    """Seed the lab timesheets→whoami route when catalog empty and ZTNA enabled."""
    existing = await list_apps(tenant_id=tenant_id, limit=1)
    if existing:
        return existing[0]
    ip = (data_ip or getattr(config, "SWG_DATA_IP", None) or "").strip()
    if not ip:
        return None
    return await upsert_app(
        app_id="timesheets",
        name="Timesheets (lab demo)",
        from_url=f"https://{ip}:8445",
        to_url="http://ztna-demo-app:80",
        tenant_id=tenant_id,
        allowed_domains=["ai-swg.local"],
        enabled=True,
    )


async def get_operator_mode() -> str:
    """R27-C: off | enforcing (Redis). Default off — never auto-enable."""
    if database.redis_client is None:
        return "off"
    raw = await redis_call_or_none(database.redis_client.get, _REDIS_MODE)
    if not raw:
        return "off"
    mode = (raw.decode() if isinstance(raw, bytes) else str(raw)).strip().lower()
    return mode if mode in _ALLOWED_MODES else "off"


async def set_operator_mode(mode: str) -> str:
    m = (mode or "").strip().lower()
    if m not in _ALLOWED_MODES:
        raise ValueError(f"mode must be one of {sorted(_ALLOWED_MODES)}")
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    if m == "off":
        await redis_call_or_none(database.redis_client.delete, _REDIS_MODE)
    else:
        await redis_call_or_none(database.redis_client.set, _REDIS_MODE, m)
    return m


async def ztna_active() -> bool:
    """True when compose FF is on OR operator mode is enforcing (R27-C)."""
    if bool(getattr(config, "FF_ZTNA_ENABLED", False)):
        return True
    return (await get_operator_mode()) == "enforcing"
