"""Package metadata + deploy target (Mongo, Redis JSON fallback)."""

from __future__ import annotations

import json
from typing import Any

from .. import database
from ..redis_call import redis_call_or_none

PACKAGES_COLLECTION = "browser_packages"
ASSIGN_COLLECTION = "browser_device_software"
_PKG_KEY = "swg:browser_packages:{tenant}"
_DEPLOY_KEY = "swg:browser_deploy:{tenant}"
_ASSIGN_KEY = "swg:browser_assign:{tenant}:{device}"

_memory_packages: dict[str, list[dict[str, Any]]] = {}
_memory_deploy: dict[str, dict[str, Any]] = {}
_memory_assign: dict[str, list[str]] = {}


def reset_memory_store() -> None:
    _memory_packages.clear()
    _memory_deploy.clear()
    _memory_assign.clear()


def _tid(tenant: str) -> str:
    return (tenant or "global").strip() or "global"


def _decode(raw: Any) -> Any:
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", errors="replace")
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return None


async def list_packages(tenant: str) -> list[dict[str, Any]]:
    tid = _tid(tenant)
    coll = database.authenticated_collection(PACKAGES_COLLECTION)
    if coll is not None:
        try:
            rows: list[dict[str, Any]] = []
            async for doc in coll.find({"tenant_id": tid}):
                doc.pop("_id", None)
                rows.append(doc)
            if rows:
                return rows
        except Exception:
            pass
    if database.redis_client is not None:
        raw = await redis_call_or_none(database.redis_client.get, _PKG_KEY.format(tenant=tid))
        parsed = _decode(raw)
        if isinstance(parsed, list):
            return [p for p in parsed if isinstance(p, dict)]
    return list(_memory_packages.get(tid) or [])


def _fmt(pkg: dict[str, Any]) -> str:
    # W7 row 14: one record per browser and installer format; a record without one is the .msi.
    return str(pkg.get("format") or "msi").strip().lower()


async def upsert_package(tenant: str, package: dict[str, Any]) -> dict[str, Any]:
    tid = _tid(tenant)
    fmt = _fmt(package)
    payload = {**package, "format": fmt, "tenant_id": tid}
    coll = database.authenticated_collection(PACKAGES_COLLECTION)
    if coll is not None:
        try:
            # The .msi key also matches a record from before the format field (no duplicate).
            fmt_q: Any = {"$in": [None, "msi"]} if fmt == "msi" else fmt
            await coll.update_one(
                {"tenant_id": tid, "browser_id": payload["browser_id"], "format": fmt_q},
                {"$set": payload},
                upsert=True,
            )
        except Exception:
            pass
    rows = [
        p
        for p in await list_packages(tid)
        if (p.get("browser_id"), _fmt(p)) != (payload["browser_id"], fmt)
    ]
    rows.append(payload)
    if database.redis_client is not None:
        await redis_call_or_none(
            database.redis_client.set,
            _PKG_KEY.format(tenant=tid),
            json.dumps(rows),
        )
    _memory_packages[tid] = rows
    return payload


async def get_package(tenant: str, browser_id: str, fmt: str = "msi") -> dict[str, Any] | None:
    """The record of ``browser_id`` in installer format ``fmt`` (never another format's)."""
    bid = (browser_id or "").strip().lower()
    for row in await list_packages(tenant):
        if str(row.get("browser_id") or "") == bid and _fmt(row) == fmt:
            return row
    return None


async def load_deploy(tenant: str) -> dict[str, Any]:
    tid = _tid(tenant)
    if database.redis_client is not None:
        raw = await redis_call_or_none(database.redis_client.get, _DEPLOY_KEY.format(tenant=tid))
        parsed = _decode(raw)
        if isinstance(parsed, dict):
            return parsed
    return dict(_memory_deploy.get(tid) or {"browser_ids": [], "target": "all", "device_ids": []})


async def save_deploy(tenant: str, deploy: dict[str, Any]) -> dict[str, Any]:
    tid = _tid(tenant)
    payload = {
        "browser_ids": list(deploy.get("browser_ids") or []),
        "target": str(deploy.get("target") or "all"),
        "device_ids": [str(x) for x in (deploy.get("device_ids") or [])],
    }
    if database.redis_client is not None:
        await redis_call_or_none(
            database.redis_client.set,
            _DEPLOY_KEY.format(tenant=tid),
            json.dumps(payload),
        )
    _memory_deploy[tid] = payload
    return payload


def _assign_key(tenant: str, device_id: str) -> str:
    return f"{_tid(tenant)}:{(device_id or '').strip()}"


def _norm_ids(raw: Any) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in raw or []:
        bid = str(item).strip().lower()
        if not bid or bid in seen:
            continue
        seen.add(bid)
        out.append(bid)
    return out


async def load_device_overlay(tenant: str, device_id: str) -> list[str]:
    tid = _tid(tenant)
    did = (device_id or "").strip()
    if not did:
        return []
    coll = database.authenticated_collection(ASSIGN_COLLECTION)
    if coll is not None:
        try:
            doc = await coll.find_one({"tenant_id": tid, "device_id": did})
            if doc:
                return _norm_ids(doc.get("browser_ids"))
        except Exception:
            pass
    if database.redis_client is not None:
        raw = await redis_call_or_none(
            database.redis_client.get,
            _ASSIGN_KEY.format(tenant=tid, device=did),
        )
        parsed = _decode(raw)
        if isinstance(parsed, list):
            return _norm_ids(parsed)
        if isinstance(parsed, dict):
            return _norm_ids(parsed.get("browser_ids"))
    return list(_memory_assign.get(_assign_key(tid, did)) or [])


async def save_device_overlay(tenant: str, device_id: str, browser_ids: list[str]) -> list[str]:
    tid = _tid(tenant)
    did = (device_id or "").strip()
    ids = _norm_ids(browser_ids)
    if not did:
        return ids
    payload = {"tenant_id": tid, "device_id": did, "browser_ids": ids}
    coll = database.authenticated_collection(ASSIGN_COLLECTION)
    if coll is not None:
        try:
            await coll.update_one(
                {"tenant_id": tid, "device_id": did},
                {"$set": payload},
                upsert=True,
            )
        except Exception:
            pass
    if database.redis_client is not None:
        await redis_call_or_none(
            database.redis_client.set,
            _ASSIGN_KEY.format(tenant=tid, device=did),
            json.dumps(ids),
        )
    _memory_assign[_assign_key(tid, did)] = ids
    return ids


async def add_device_browser(tenant: str, device_id: str, browser_id: str) -> list[str]:
    current = await load_device_overlay(tenant, device_id)
    bid = (browser_id or "").strip().lower()
    if bid and bid not in current:
        current.append(bid)
    return await save_device_overlay(tenant, device_id, current)
