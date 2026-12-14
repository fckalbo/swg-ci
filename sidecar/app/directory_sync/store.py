"""Persist sync policy, inventory snapshot, and last drift (Mongo, Redis fallback)."""

from __future__ import annotations

import json
from typing import Any

from .. import database
from ..redis_call import redis_call_or_none
from .models import DirectoryGroupRecord, DriftReport, InventorySnapshot, SyncPolicy

POLICY_COLLECTION = "directory_sync_policy"
SNAPSHOT_COLLECTION = "directory_sync_snapshot"
GROUPS_COLLECTION = "directory_groups"
_POLICY_KEY = "swg:directory_sync:policy:{tenant}"
_SNAPSHOT_KEY = "swg:directory_sync:snapshot:{tenant}"
_DRIFT_KEY = "swg:directory_sync:last_drift:{tenant}"
_GROUPS_KEY = "swg:directory_sync:groups:{tenant}"

_memory_policy: dict[str, dict[str, Any]] = {}
_memory_snapshot: dict[str, dict[str, Any]] = {}
_memory_drift: dict[str, dict[str, Any]] = {}
_memory_groups: dict[str, list[dict[str, Any]]] = {}


def reset_memory_store() -> None:
    """Clear in-process fallback (unit tests)."""
    _memory_policy.clear()
    _memory_snapshot.clear()
    _memory_drift.clear()
    _memory_groups.clear()


def _decode(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", errors="replace")
    if isinstance(raw, dict):
        return raw
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


async def load_policy(tenant: str) -> SyncPolicy:
    tid = (tenant or "global").strip() or "global"
    coll = database.authenticated_collection(POLICY_COLLECTION)
    if coll is not None:
        try:
            doc = await coll.find_one({"tenant_id": tid})
            if isinstance(doc, dict):
                return SyncPolicy.from_dict(doc)
        except Exception:
            pass
    if database.redis_client is not None:
        raw = await redis_call_or_none(database.redis_client.get, _POLICY_KEY.format(tenant=tid))
        parsed = _decode(raw)
        if parsed:
            return SyncPolicy.from_dict(parsed)
    return SyncPolicy.from_dict(_memory_policy.get(tid))


async def save_policy(tenant: str, policy: SyncPolicy) -> SyncPolicy:
    tid = (tenant or "global").strip() or "global"
    payload = policy.to_dict()
    coll = database.authenticated_collection(POLICY_COLLECTION)
    if coll is not None:
        try:
            await coll.update_one({"tenant_id": tid}, {"$set": {**payload, "tenant_id": tid}}, upsert=True)
        except Exception:
            pass
    if database.redis_client is not None:
        await redis_call_or_none(
            database.redis_client.set,
            _POLICY_KEY.format(tenant=tid),
            json.dumps(payload),
        )
    _memory_policy[tid] = payload
    return policy


async def load_snapshot(tenant: str) -> InventorySnapshot | None:
    tid = (tenant or "global").strip() or "global"
    coll = database.authenticated_collection(SNAPSHOT_COLLECTION)
    if coll is not None:
        try:
            doc = await coll.find_one({"tenant_id": tid})
            if isinstance(doc, dict) and (doc.get("users") or doc.get("computers") or doc.get("synced_at")):
                return InventorySnapshot.from_dict(doc)
        except Exception:
            pass
    if database.redis_client is not None:
        raw = await redis_call_or_none(database.redis_client.get, _SNAPSHOT_KEY.format(tenant=tid))
        parsed = _decode(raw)
        if parsed:
            return InventorySnapshot.from_dict(parsed)
    mem = _memory_snapshot.get(tid)
    return InventorySnapshot.from_dict(mem) if mem else None


async def save_snapshot(tenant: str, snapshot: InventorySnapshot) -> InventorySnapshot:
    tid = (tenant or "global").strip() or "global"
    payload = snapshot.to_dict()
    coll = database.authenticated_collection(SNAPSHOT_COLLECTION)
    if coll is not None:
        try:
            await coll.update_one({"tenant_id": tid}, {"$set": {**payload, "tenant_id": tid}}, upsert=True)
        except Exception:
            pass
    if database.redis_client is not None:
        await redis_call_or_none(
            database.redis_client.set,
            _SNAPSHOT_KEY.format(tenant=tid),
            json.dumps(payload),
        )
    _memory_snapshot[tid] = payload
    return snapshot


async def load_last_drift(tenant: str) -> DriftReport | None:
    tid = (tenant or "global").strip() or "global"
    if database.redis_client is not None:
        raw = await redis_call_or_none(database.redis_client.get, _DRIFT_KEY.format(tenant=tid))
        parsed = _decode(raw)
        if parsed:
            return DriftReport.from_dict(parsed)
    mem = _memory_drift.get(tid)
    return DriftReport.from_dict(mem) if mem else None


async def save_last_drift(tenant: str, drift: DriftReport) -> DriftReport:
    tid = (tenant or "global").strip() or "global"
    payload = drift.to_dict()
    if database.redis_client is not None:
        await redis_call_or_none(
            database.redis_client.set,
            _DRIFT_KEY.format(tenant=tid),
            json.dumps(payload),
        )
    _memory_drift[tid] = payload
    return drift


async def replace_groups(tenant: str, groups: list[DirectoryGroupRecord], *, synced_at: str) -> int:
    """Replace live AD group mirrors for tenant; soft-delete missing prior rows."""
    tid = (tenant or "global").strip() or "global"
    live_keys = {(g.sid or g.object_guid or g.dn).casefold() for g in groups if (g.sid or g.object_guid or g.dn)}
    coll = database.authenticated_collection(GROUPS_COLLECTION)
    if coll is not None:
        try:
            cursor = coll.find({"tenant_id": tid, "deleted_in_ad_at": None})
            async for doc in cursor:
                key = str(doc.get("sid") or doc.get("object_guid") or doc.get("dn") or "").casefold()
                if key and key not in live_keys:
                    await coll.update_one(
                        {"_id": doc["_id"]},
                        {"$set": {"deleted_in_ad_at": synced_at}},
                    )
            for g in groups:
                payload = g.to_dict()
                payload["tenant_id"] = tid
                payload["deleted_in_ad_at"] = None
                filt = {"tenant_id": tid}
                if g.sid:
                    filt["sid"] = g.sid
                elif g.object_guid:
                    filt["object_guid"] = g.object_guid
                else:
                    filt["dn"] = g.dn
                await coll.update_one(filt, {"$set": payload}, upsert=True)
        except Exception:
            pass
    serialized = [g.to_dict() for g in groups]
    if database.redis_client is not None:
        await redis_call_or_none(
            database.redis_client.set,
            _GROUPS_KEY.format(tenant=tid),
            json.dumps(serialized),
        )
    _memory_groups[tid] = serialized
    return len(groups)


async def list_groups(tenant: str, *, include_deleted: bool = False, limit: int = 500) -> list[DirectoryGroupRecord]:
    tid = (tenant or "global").strip() or "global"
    lim = max(1, min(int(limit), 2000))
    coll = database.authenticated_collection(GROUPS_COLLECTION)
    if coll is not None:
        try:
            query: dict[str, Any] = {"tenant_id": tid}
            if not include_deleted:
                query["deleted_in_ad_at"] = None
            cur = coll.find(query).sort("cn", 1).limit(lim)
            out: list[DirectoryGroupRecord] = []
            async for doc in cur:
                out.append(DirectoryGroupRecord.from_dict(doc))
            if out:
                return out
        except Exception:
            pass
    if database.redis_client is not None:
        raw = await redis_call_or_none(database.redis_client.get, _GROUPS_KEY.format(tenant=tid))
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            parsed = None
        if isinstance(parsed, list):
            rows = [DirectoryGroupRecord.from_dict(x) for x in parsed if isinstance(x, dict)]
            if not include_deleted:
                rows = [r for r in rows if not r.deleted_in_ad_at]
            return rows[:lim]
    mem = _memory_groups.get(tid) or []
    rows = [DirectoryGroupRecord.from_dict(x) for x in mem]
    if not include_deleted:
        rows = [r for r in rows if not r.deleted_in_ad_at]
    return rows[:lim]


async def groups_count(tenant: str) -> int:
    rows = await list_groups(tenant, include_deleted=False, limit=2000)
    return len(rows)
