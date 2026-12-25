"""Persist sync policy, inventory snapshot, and last drift (Mongo, Redis fallback).

W11 slice 3 round 5 (CTO (B)): Mongo is the only copy of the group member lists. The Redis copy of the
group mirror and the in-process copy hold the rows without them (``member_dns``, ``member_user_guids``,
``in_chain_user_guids``); the counts stay. ``list_groups(members=True)`` reads Mongo only and raises
``GroupMembersUnreadable`` when it cannot; ``members=False`` gives rows and may fall back, loudly.

Round 6 (W11-S3-POLICY-SILENT): the sync policy is saved to Mongo first or not at all (``PolicyNotSaved``),
and a database error never reads as the in-process copy or the default (``PolicyUnreadable``). Round 6b: nor
as the Redis copy, and a copy write that fails never fails a save Mongo took (``redis_copy_failed``).

Round 6c: the Keycloak full-sync trigger's last outcome, per tenant (``directory_sync_keycloak``), so a tick that
never runs the trigger does not clear its ``identity.sync_failed``. It is written ``pending`` (not known good)
before the trigger, and only a good trigger writes ``failed: False``. The error log names the exception type only
(a Redis or Mongo error's text can carry host:port).
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from prometheus_client import Counter

from .. import database
from ..redis_call import redis_call_or_none
from .models import DirectoryGroupRecord, DriftReport, InventorySnapshot, SyncPolicy

logger = logging.getLogger(__name__)

POLICY_COLLECTION = "directory_sync_policy"
SNAPSHOT_COLLECTION = "directory_sync_snapshot"
GROUPS_COLLECTION = "directory_groups"
_POLICY_KEY = "swg:directory_sync:policy:{tenant}"
_SNAPSHOT_KEY = "swg:directory_sync:snapshot:{tenant}"
_DRIFT_KEY = "swg:directory_sync:last_drift:{tenant}"
_GROUPS_KEY = "swg:directory_sync:groups:{tenant}"
KEYCLOAK_COLLECTION = "directory_sync_keycloak"  # round 6c: one document per tenant, ``_id`` = tenant

_memory_policy: dict[str, dict[str, Any]] = {}
_memory_snapshot: dict[str, dict[str, Any]] = {}
_memory_drift: dict[str, dict[str, Any]] = {}
_memory_groups: dict[str, list[dict[str, Any]]] = {}

# Round 5: the member lists, kept in Mongo only (the Redis copy at the envelope would be ~50 MB with them).
MEMBER_FIELDS = ("member_dns", "member_user_guids", "in_chain_user_guids")
_ROWS_ONLY = dict.fromkeys(MEMBER_FIELDS, 0)  # the Mongo projection of a rows-only read

STORE_ERRORS = Counter(
    "swg_directory_store_errors_total",
    "Directory store: Mongo errors (kind mongo_error), Mongo missing where it is required (mongo_absent), "
    "reads answered from the Redis or in-process copy (fallback), and Redis copy writes that failed after "
    "Mongo took the save (redis_copy_failed); op load_keycloak_record / save_keycloak_record is the Keycloak "
    "trigger record (round 6c)",
    ["op", "kind"],
)


class GroupMembersUnreadable(RuntimeError):
    """The group member lists could not be read: Mongo (their only copy) is absent, unreachable or failed."""


class GroupsNotSaved(RuntimeError):
    """The group mirror's Mongo write failed, or there is no Mongo; Redis and memory were not written."""


def _store_error(op: str, kind: str, exc: BaseException | None = None) -> None:
    STORE_ERRORS.labels(op=op, kind=kind).inc()
    if exc is not None:  # round 6c: the type only; a Redis or Mongo error's text can carry host:port
        logger.warning("directory store %s: database error (%s)", op, type(exc).__name__)


def _rows_only(row: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in row.items() if k not in MEMBER_FIELDS}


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


class PolicyNotSaved(RuntimeError):
    """The sync policy's Mongo write failed, or there is no Mongo; Redis and memory were not written."""


class PolicyUnreadable(RuntimeError):
    """Mongo is absent or failed: never answered as the Redis copy (round 6b), the in-process copy or the default."""


async def load_policy(tenant: str) -> SyncPolicy:
    """Mongo first. W11 round 6b (CTO correction): no database, or a Mongo error, is counted (``mongo_absent``
    / ``mongo_error``) and raises ``PolicyUnreadable``; no copy is read on that path. Mongo answering with no
    document keeps round 6's order: the Redis copy (a box upgraded from the old Redis-only save still holds
    its admin's policy there), then memory, then the default; a copy that answers is counted and logged."""
    tid = (tenant or "global").strip() or "global"
    coll = database.authenticated_collection(POLICY_COLLECTION)
    if coll is None:
        _store_error("load_policy", "mongo_absent")
        raise PolicyUnreadable("directory sync policy not readable: no database")
    try:
        doc = await coll.find_one({"tenant_id": tid})
    except Exception as exc:
        _store_error("load_policy", "mongo_error", exc)
        raise PolicyUnreadable(f"directory sync policy not readable: database error {type(exc).__name__}") from exc
    if isinstance(doc, dict):
        return SyncPolicy.from_dict(doc)
    parsed = None
    source = "redis"
    if database.redis_client is not None:
        raw = await redis_call_or_none(database.redis_client.get, _POLICY_KEY.format(tenant=tid))
        parsed = _decode(raw)
    if not parsed:
        parsed, source = _memory_policy.get(tid), "memory"
    if not parsed:
        return SyncPolicy()
    _store_error("load_policy", "fallback")
    logger.warning("directory sync policy for %s read from the %s copy (not in the database)", tid, source)
    return SyncPolicy.from_dict(parsed)


async def save_policy(tenant: str, policy: SyncPolicy) -> SyncPolicy:
    """Mongo first. W11 round 6: never reports a save that did not reach Mongo. No database, or a Mongo
    write error, raises ``PolicyNotSaved`` before Redis or memory change. Round 6b: the Redis copy (read only
    when Mongo has no document) never fails a save Mongo took; a copy not written is counted and logged."""
    tid = (tenant or "global").strip() or "global"
    payload = policy.to_dict()
    coll = database.authenticated_collection(POLICY_COLLECTION)
    if coll is None:
        _store_error("save_policy", "mongo_absent")
        raise PolicyNotSaved("directory sync policy not saved: no database")
    try:
        await coll.update_one({"tenant_id": tid}, {"$set": {**payload, "tenant_id": tid}}, upsert=True)
    except Exception as exc:
        _store_error("save_policy", "mongo_error", exc)
        raise PolicyNotSaved(f"directory sync policy not saved: {type(exc).__name__}") from exc
    wrote = None
    try:
        if database.redis_client is not None:
            wrote = await redis_call_or_none(
                database.redis_client.set,
                _POLICY_KEY.format(tenant=tid),
                json.dumps(payload),
            )
    except Exception as exc:  # a connection error before the breaker opens included
        _store_error("save_policy", "redis_copy_failed", exc)
    else:
        if wrote is None:  # no client, or the breaker is open
            _store_error("save_policy", "redis_copy_failed")
    if wrote is None:
        logger.warning("directory sync policy for %s is saved in the database; its Redis copy was not written", tid)
    _memory_policy[tid] = payload
    return policy


class KeycloakRecordUnreadable(RuntimeError):
    """Round 6c: the Keycloak trigger record could not be read (Mongo absent or failed); the alert is kept."""


async def keycloak_failure_recorded(tenant: str) -> bool:
    """Round 6c (CTO ruling 2): whether the tenant's last Keycloak full-sync trigger failed. No database, or a
    Mongo error, is counted (``load_keycloak_record``) and raises ``KeycloakRecordUnreadable``."""
    tid = (tenant or "global").strip() or "global"
    coll = database.authenticated_collection(KEYCLOAK_COLLECTION)
    if coll is None:
        _store_error("load_keycloak_record", "mongo_absent")
        raise KeycloakRecordUnreadable("directory Keycloak trigger record not readable: no database")
    try:
        doc = await coll.find_one({"_id": tid})
    except Exception as exc:
        _store_error("load_keycloak_record", "mongo_error", exc)
        raise KeycloakRecordUnreadable(
            f"directory Keycloak trigger record not readable: database error {type(exc).__name__}") from exc
    return isinstance(doc, dict) and doc.get("failed") is True


async def _write_keycloak_record(tenant: str, what: str, fields: dict[str, Any]) -> bool:
    """Round 6c: upsert the tenant's record; ``False`` when it was not written. A write that fails is logged at
    error and counted (``save_keycloak_record``); it never raises."""
    tid = (tenant or "global").strip() or "global"
    coll = database.authenticated_collection(KEYCLOAK_COLLECTION)
    if coll is None:
        _store_error("save_keycloak_record", "mongo_absent")
        logger.error("directory Keycloak trigger %s for %s not recorded: no database", what, tid)
        return False
    try:
        await coll.update_one({"_id": tid}, {"$set": {"tenant_id": tid, **fields}}, upsert=True)
    except Exception as exc:
        _store_error("save_keycloak_record", "mongo_error", exc)
        logger.error("directory Keycloak trigger %s for %s not recorded: %s", what, tid, type(exc).__name__)
        return False
    return True


async def mark_keycloak_pending(tenant: str) -> bool:
    """Round 6c (CTO rulings, item 2): before the trigger, the record says not known good (``failed`` and
    ``pending``), so a failure whose write is lost, or a stop before the answer, keeps the alert. An earlier
    failure's ``detail`` is kept. ``False``: not written, and the caller must not trigger Keycloak."""
    now = datetime.now(timezone.utc).isoformat()
    return await _write_keycloak_record(tenant, "pending", {"failed": True, "pending": True, "pending_at": now})


async def record_keycloak_failure(tenant: str, detail: str) -> None:
    """Round 6c: a manual sync's Keycloak trigger failed (a 429 cooldown is not a failure)."""
    now = datetime.now(timezone.utc).isoformat()
    await _write_keycloak_record(
        tenant, "failure", {"failed": True, "pending": False, "detail": str(detail)[:200], "failed_at": now})


async def clear_keycloak_failure(tenant: str) -> None:
    """Round 6c: a manual sync's Keycloak trigger went through (the only write of ``failed: False``)."""
    now = datetime.now(timezone.utc).isoformat()
    await _write_keycloak_record(tenant, "clear", {"failed": False, "pending": False, "cleared_at": now})


async def load_snapshot(tenant: str) -> InventorySnapshot | None:
    """Mongo, then the Redis copy, then memory. Round 5: a Mongo error is logged and counted, and so is
    an answer from the Redis or in-process copy."""
    tid = (tenant or "global").strip() or "global"
    coll = database.authenticated_collection(SNAPSHOT_COLLECTION)
    why = "no database" if coll is None else "not in the database"
    if coll is not None:
        try:
            doc = await coll.find_one({"tenant_id": tid})
            if isinstance(doc, dict) and (doc.get("users") or doc.get("computers") or doc.get("synced_at")):
                return InventorySnapshot.from_dict(doc)
        except Exception as exc:
            _store_error("load_snapshot", "mongo_error", exc)
            why = f"database error {type(exc).__name__}"
    parsed = None
    source = "redis"
    if database.redis_client is not None:
        raw = await redis_call_or_none(database.redis_client.get, _SNAPSHOT_KEY.format(tenant=tid))
        parsed = _decode(raw)
    if not parsed:
        parsed, source = _memory_snapshot.get(tid), "memory"
    if not parsed:
        return None
    _store_error("load_snapshot", "fallback")
    logger.warning("directory snapshot for %s read from the %s copy (%s)", tid, source, why)
    return InventorySnapshot.from_dict(parsed)


class SnapshotNotSaved(RuntimeError):
    """The snapshot's Mongo write failed (``DocumentTooLarge`` included); Redis and memory were not written."""


async def save_snapshot(tenant: str, snapshot: InventorySnapshot) -> InventorySnapshot:
    """Mongo first. W11 round 3: a Mongo write error is never swallowed. It raises ``SnapshotNotSaved``
    before Redis or memory change, so the old snapshot (and the index built from it) stays whole."""
    tid = (tenant or "global").strip() or "global"
    payload = snapshot.to_dict()
    coll = database.authenticated_collection(SNAPSHOT_COLLECTION)
    if coll is not None:
        try:
            await coll.update_one({"tenant_id": tid}, {"$set": {**payload, "tenant_id": tid}}, upsert=True)
        except Exception as exc:
            raise SnapshotNotSaved(f"directory snapshot not saved: {type(exc).__name__}") from exc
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
    """Replace live AD group mirrors for tenant; soft-delete missing prior rows.

    Round 5: Mongo gets the full rows (the only copy of the member lists); the Redis copy and memory get
    them without the member lists. No Mongo, or a failed Mongo write, raises ``GroupsNotSaved`` before
    Redis or memory change. A write that fails part way leaves the rows written before it (each with its
    own ``synced_at``) and the older rows after it; the sync then fails and asks for no index.
    """
    tid = (tenant or "global").strip() or "global"
    live_keys = {(g.sid or g.object_guid or g.dn).casefold() for g in groups if (g.sid or g.object_guid or g.dn)}
    coll = database.authenticated_collection(GROUPS_COLLECTION)
    if coll is None:
        _store_error("replace_groups", "mongo_absent")
        raise GroupsNotSaved("directory groups not saved: no database")
    try:
        cursor = coll.find({"tenant_id": tid, "deleted_in_ad_at": None}, _ROWS_ONLY)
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
    except Exception as exc:
        _store_error("replace_groups", "mongo_error", exc)
        raise GroupsNotSaved(f"directory groups not saved: {type(exc).__name__}") from exc
    serialized = [_rows_only(g.to_dict()) for g in groups]
    if database.redis_client is not None:
        await redis_call_or_none(
            database.redis_client.set,
            _GROUPS_KEY.format(tenant=tid),
            json.dumps(serialized),
        )
    _memory_groups[tid] = serialized
    return len(groups)


async def _read_mongo_groups(coll: Any, query: dict[str, Any], *, members: bool, lim: int,
                             unbounded: bool) -> list[DirectoryGroupRecord]:
    cur = (coll.find(query) if members else coll.find(query, _ROWS_ONLY)).sort("cn", 1)
    if not unbounded:
        cur = cur.limit(lim)
    out: list[DirectoryGroupRecord] = []
    async for doc in cur:
        out.append(DirectoryGroupRecord.from_dict(doc if members else _rows_only(doc)))
    return out


async def list_groups(
    tenant: str,
    *,
    members: bool,
    include_deleted: bool = False,
    limit: int = 500,
    unbounded: bool = False,
) -> list[DirectoryGroupRecord]:
    """Group mirrors, capped at ``limit`` (≤ 2000). ``unbounded``: every row (the member index needs all).

    Round 5, ``members`` (no default: each caller says which it needs):

    * True: the rows with their member lists, from Mongo only. No Mongo, Mongo not answering, or a failed
      read raises ``GroupMembersUnreadable``; there is no Redis or memory fallback, and never an empty
      list instead of the error. An empty Mongo answer is an answer.
    * False: the rows without member lists (their ``member_dns`` / ``member_user_guids`` are empty: read
      them with ``members=True``). Mongo, then the Redis copy, then memory; a Mongo error and each answer
      from a copy are logged and counted (``swg_directory_store_errors_total``).
    """
    tid = (tenant or "global").strip() or "global"
    lim = max(1, min(int(limit), 2000))
    query: dict[str, Any] = {"tenant_id": tid}
    if not include_deleted:
        query["deleted_in_ad_at"] = None
    coll = database.authenticated_collection(GROUPS_COLLECTION)
    if members:
        if coll is None:
            _store_error("list_groups", "mongo_absent")
            raise GroupMembersUnreadable("directory group members not readable: no database")
        try:
            return await _read_mongo_groups(coll, query, members=True, lim=lim, unbounded=unbounded)
        except Exception as exc:
            _store_error("list_groups", "mongo_error", exc)
            raise GroupMembersUnreadable(f"directory group members not readable: {type(exc).__name__}") from exc
    why = "no database" if coll is None else "not in the database"
    if coll is not None:
        try:
            out = await _read_mongo_groups(coll, query, members=False, lim=lim, unbounded=unbounded)
            if out:
                return out
        except Exception as exc:
            _store_error("list_groups", "mongo_error", exc)
            why = f"database error {type(exc).__name__}"
    parsed: Any = None
    source = "redis"
    if database.redis_client is not None:
        raw = await redis_call_or_none(database.redis_client.get, _GROUPS_KEY.format(tenant=tid))
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            parsed = None
    if not isinstance(parsed, list):
        parsed, source = _memory_groups.get(tid) or [], "memory"
    rows = [DirectoryGroupRecord.from_dict(_rows_only(x)) for x in parsed if isinstance(x, dict)]
    if not include_deleted:
        rows = [r for r in rows if not r.deleted_in_ad_at]
    if coll is None or why != "not in the database" or rows:
        _store_error("list_groups", "fallback")
        logger.warning("directory groups for %s read from the %s copy (%s)", tid, source, why)
    return rows if unbounded else rows[:lim]


async def groups_count(tenant: str) -> int:
    rows = await list_groups(tenant, members=False, include_deleted=False, limit=2000)
    return len(rows)
