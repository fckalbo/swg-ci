"""Mongo persistence for connector state, inventory, findings."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from .. import database
from .models import Finding, InventoryItem


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _conn_coll():
    return getattr(database, "saas_posture_connectors_collection", None)


def _inv_coll():
    return getattr(database, "saas_posture_inventory_collection", None)


def _find_coll():
    return getattr(database, "saas_posture_findings_collection", None)


async def get_connector_doc(tenant_id: str) -> dict[str, Any] | None:
    coll = _conn_coll()
    tid = (tenant_id or "global").strip() or "global"
    if coll is None:
        return _MEM_CONN.get(tid)
    return await coll.find_one({"tenant_id": tid})


async def upsert_connector(tenant_id: str, patch: dict[str, Any]) -> dict[str, Any]:
    coll = _conn_coll()
    tid = (tenant_id or "global").strip() or "global"
    if coll is None:
        # In-memory fallback for unit tests without Mongo
        doc = {"tenant_id": tid, **patch, "updated_at": _utcnow()}
        _MEM_CONN[tid] = doc
        return doc
    now = _utcnow()
    await coll.update_one(
        {"tenant_id": tid},
        {"$set": {**patch, "updated_at": now}, "$setOnInsert": {"tenant_id": tid, "created_at": now}},
        upsert=True,
    )
    return await coll.find_one({"tenant_id": tid}) or {"tenant_id": tid, **patch}


_MEM_CONN: dict[str, dict[str, Any]] = {}
_MEM_INV: dict[str, dict[str, Any]] = {}
_MEM_FIND: dict[str, dict[str, Any]] = {}


def _reset_mem_for_tests() -> None:
    _MEM_CONN.clear()
    _MEM_INV.clear()
    _MEM_FIND.clear()


async def upsert_inventory(item: InventoryItem) -> dict[str, Any]:
    coll = _inv_coll()
    doc = item.to_dict()
    doc["updated_at"] = _utcnow()
    key = f"{item.tenant_id}:{item.item_id}"
    if coll is None:
        _MEM_INV[key] = doc
        return doc
    await coll.update_one(
        {"tenant_id": item.tenant_id, "item_id": item.item_id},
        {"$set": doc, "$setOnInsert": {"created_at": _utcnow()}},
        upsert=True,
    )
    return doc


async def list_inventory(tenant_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
    coll = _inv_coll()
    tid = (tenant_id or "global").strip() or "global"
    lim = max(1, min(int(limit), 500))
    if coll is None:
        rows = [v for k, v in _MEM_INV.items() if v.get("tenant_id") == tid]
        return rows[:lim]
    cur = coll.find({"tenant_id": tid}).sort("updated_at", -1).limit(lim)
    return [doc async for doc in cur]


async def count_inventory(tenant_id: str) -> int:
    coll = _inv_coll()
    tid = (tenant_id or "global").strip() or "global"
    if coll is None:
        return sum(1 for v in _MEM_INV.values() if v.get("tenant_id") == tid)
    return int(await coll.count_documents({"tenant_id": tid}))


async def upsert_finding(finding: Finding) -> dict[str, Any]:
    coll = _find_coll()
    doc = finding.to_dict()
    doc["updated_at"] = _utcnow()
    if coll is None:
        prev = _MEM_FIND.get(finding.finding_id) or {}
        merged = {**prev, **doc}
        _MEM_FIND[finding.finding_id] = merged
        return dict(merged)
    await coll.update_one(
        {"tenant_id": finding.tenant_id, "finding_id": finding.finding_id},
        {"$set": doc, "$setOnInsert": {"created_at": finding.created_at}},
        upsert=True,
    )
    return doc


async def upsert_finding_raw(tenant_id: str, finding_id: str, patch: dict[str, Any]) -> None:
    coll = _find_coll()
    tid = (tenant_id or "global").strip() or "global"
    patch = {**patch, "updated_at": _utcnow()}
    if coll is None:
        cur = _MEM_FIND.get(finding_id) or {"tenant_id": tid, "finding_id": finding_id}
        cur.update(patch)
        _MEM_FIND[finding_id] = cur
        return
    await coll.update_one(
        {"tenant_id": tid, "finding_id": finding_id},
        {"$set": patch},
        upsert=False,
    )


async def get_finding(tenant_id: str, finding_id: str) -> dict[str, Any] | None:
    coll = _find_coll()
    tid = (tenant_id or "global").strip() or "global"
    if coll is None:
        doc = _MEM_FIND.get(finding_id)
        if doc and doc.get("tenant_id") == tid:
            return dict(doc)
        return None
    doc = await coll.find_one({"tenant_id": tid, "finding_id": finding_id})
    if doc:
        doc.pop("_id", None)
    return doc


async def get_inventory_item(tenant_id: str, item_id: str) -> dict[str, Any] | None:
    coll = _inv_coll()
    tid = (tenant_id or "global").strip() or "global"
    if coll is None:
        return _MEM_INV.get(f"{tid}:{item_id}")
    doc = await coll.find_one({"tenant_id": tid, "item_id": item_id})
    if doc:
        doc.pop("_id", None)
    return doc


async def list_findings(
    tenant_id: str,
    *,
    status: str | None = "open",
    owner_upn: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    coll = _find_coll()
    tid = (tenant_id or "global").strip() or "global"
    lim = max(1, min(int(limit), 500))
    q: dict[str, Any] = {"tenant_id": tid}
    if status:
        q["status"] = status
    if owner_upn:
        q["owner_upn"] = owner_upn.strip().lower()

    if coll is None:
        rows = [v for v in _MEM_FIND.values() if v.get("tenant_id") == tid]
        if status:
            rows = [r for r in rows if r.get("status") == status]
        if owner_upn:
            ou = owner_upn.strip().lower()
            rows = [r for r in rows if (r.get("owner_upn") or "").lower() == ou]
        return rows[:lim]
    cur = coll.find(q).sort("updated_at", -1).limit(lim)
    out = []
    async for doc in cur:
        doc.pop("_id", None)
        out.append(doc)
    return out


async def count_findings(tenant_id: str, *, status: str = "open") -> int:
    coll = _find_coll()
    tid = (tenant_id or "global").strip() or "global"
    if coll is None:
        return sum(
            1
            for v in _MEM_FIND.values()
            if v.get("tenant_id") == tid and v.get("status") == status
        )
    return int(await coll.count_documents({"tenant_id": tid, "status": status}))


def new_finding_id() -> str:
    return "spf_" + uuid4().hex[:16]
