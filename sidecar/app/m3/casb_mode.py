"""Per-tenant CASB access mode (P6): monitor (log would-deny) or enforce (deny), default = env.

FF_CASB_ACCESS_ENFORCE stays the product capability switch (grant-aware decide at all);
this only chooses, per tenant, whether a would-deny is logged or applied. decide() is on the
request path, so reads come from a 30 s in-process cache, never a Mongo round trip per request.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any

from .. import config, database

_COLLECTION = "casb_tenant_mode"
MODES = ("monitor", "enforce")
_TTL_S = 30.0
_cache: dict[str, tuple[float, str | None]] = {}


def default_mode() -> str:
    mode = str(getattr(config, "CASB_ACCESS_MODE", "monitor") or "monitor").lower()
    return mode if mode in MODES else "monitor"


def _coll():
    if database.mongo_collection is None:
        return None
    return database.mongo_collection.database[_COLLECTION]


async def tenant_mode(tenant: str) -> str:
    """Effective mode for a tenant: its own setting, else the appliance default. Never raises."""
    now = time.monotonic()
    hit = _cache.get(tenant)
    if hit and now - hit[0] < _TTL_S:
        return hit[1] or default_mode()
    override: str | None = None
    try:
        coll = _coll()
        doc = await coll.find_one({"_id": tenant}) if coll is not None else None
        if doc and doc.get("mode") in MODES:
            override = doc["mode"]
    except Exception:
        override = hit[1] if hit else None  # keep the last known value when Mongo blips
    _cache[tenant] = (now, override)
    return override or default_mode()


async def get_setting(tenant: str) -> dict[str, Any]:
    coll = _coll()
    doc = await coll.find_one({"_id": tenant}) if coll is not None else None
    return {
        "tenant": tenant,
        "mode": (doc or {}).get("mode") or default_mode(),
        "source": "tenant" if doc else "default",
        "default_mode": default_mode(),
        "capability_on": bool(getattr(config, "FF_CASB_ACCESS_ENFORCE", False)),
        "updated_at": (doc or {}).get("updated_at").isoformat() if doc and doc.get("updated_at") else None,
        "updated_by": (doc or {}).get("updated_by"),
    }


async def set_mode(tenant: str, mode: str, *, actor: str) -> dict[str, Any]:
    if mode not in MODES:
        raise ValueError("mode must be monitor or enforce")
    coll = _coll()
    if coll is None:
        raise RuntimeError("Mongo unavailable: mode not saved")
    await coll.update_one(
        {"_id": tenant}, {"$set": {"mode": mode, "updated_at": datetime.now(UTC), "updated_by": actor}}, upsert=True
    )
    _cache.pop(tenant, None)
    return await get_setting(tenant)
