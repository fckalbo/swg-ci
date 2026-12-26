"""The endpoint activity store: Mongo collection ``endpoint_activity`` (W7 AS-2; design §3.10).

One row per event, unique on (tenant, device, event_id); written with ``$setOnInsert`` so a re-sent
event is a duplicate, never a second row (a failover retry is safe: both sidecars write the same
Mongo). Rows expire on ``occurred_at_box`` (the box-corrected time) after the Endpoint activity
retention of Settings > Retention; the TTL is moved with ``collMod`` at save and at every start.

Never in a backup (``backup_api.NEVER_IN_BACKUP``), a support bundle, a log line or a SIEM export:
logs carry counts only.
"""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .. import database

logger = logging.getLogger(__name__)

COLLECTION = "endpoint_activity"
TTL_INDEX_NAME = "occurred_at_box_1_ttl"
TTL_KEY = [("occurred_at_box", 1)]
DAY_SECONDS = 86400
# Skew correction (design §3.10): beyond 120 s the PC clock is corrected; times are clamped to
# [received_at - 90 days, received_at].
SKEW_LIMIT_SECONDS = 120
CLAMP_DAYS = 90
_WRITE_TIMEOUT_S = 10.0
_DELETE_TIMEOUT_S = 30.0
_COUNT_TIMEOUT_S = 5.0
_DUPLICATE_KEY = 11000


class StoreUnavailable(RuntimeError):
    """The activity store cannot be reached (no Mongo, timeout, or a write error)."""


def _coll():
    return database.authenticated_collection(COLLECTION)


def _require_coll():
    coll = _coll()
    if coll is None:
        raise StoreUnavailable("activity store unavailable")
    return coll


def box_times(
    occurred_at: datetime, last_at: datetime, sent_at: datetime, received_at: datetime
) -> tuple[datetime, datetime, int]:
    """``(occurred_at_box, last_at_box, skew_s)``.

    ``skew = received_at - sent_at``. When ``|skew|`` > 120 s both times move by ``skew`` and
    ``skew_s`` is that correction in whole seconds (0 otherwise). Then ``occurred_at_box`` is clamped
    to [received_at - 90 days, received_at] and ``last_at_box`` to [occurred_at_box, received_at]."""
    skew = received_at - sent_at
    applied = skew if abs(skew.total_seconds()) > SKEW_LIMIT_SECONDS else timedelta(0)
    low = received_at - timedelta(days=CLAMP_DAYS)
    occurred = min(max(occurred_at + applied, low), received_at)
    last = min(max(last_at + applied, occurred), received_at)
    return occurred, last, int(round(applied.total_seconds()))


def older_than_retention(occurred_at_box: datetime, received_at: datetime, retention_days: int) -> bool:
    return occurred_at_box < received_at - timedelta(days=int(retention_days))


async def insert_rows(rows: list[dict[str, Any]]) -> tuple[int, int]:
    """``(inserted, duplicates)``. Each row must hold ``tenant_id``, ``device_id`` and ``event_id``."""
    if not rows:
        return 0, 0
    from pymongo import UpdateOne
    from pymongo.errors import BulkWriteError

    coll = _require_coll()
    ops = [
        UpdateOne(
            {"tenant_id": r["tenant_id"], "device_id": r["device_id"], "event_id": r["event_id"]},
            {"$setOnInsert": r},
            upsert=True,
        )
        for r in rows
    ]
    try:
        res = await asyncio.wait_for(coll.bulk_write(ops, ordered=False), timeout=_WRITE_TIMEOUT_S)
    except BulkWriteError as exc:
        details = exc.details or {}
        errors = details.get("writeErrors") or []
        if any(int(e.get("code") or 0) != _DUPLICATE_KEY for e in errors) or details.get("writeConcernErrors"):
            raise StoreUnavailable(f"activity store write failed: {type(exc).__name__}") from exc
        inserted = int(details.get("nUpserted") or 0)
        return inserted, len(rows) - inserted
    except Exception as exc:  # noqa: BLE001 - one type the route turns into 503
        raise StoreUnavailable(f"activity store write failed: {type(exc).__name__}") from exc
    inserted = int(getattr(res, "upserted_count", 0) or 0)
    return inserted, len(rows) - inserted


async def _delete(query: dict[str, Any]) -> int:
    coll = _require_coll()
    try:
        res = await asyncio.wait_for(coll.delete_many(query), timeout=_DELETE_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001 - the deletion stays asked for and is retried
        raise StoreUnavailable(f"activity store delete failed: {type(exc).__name__}") from exc
    return int(getattr(res, "deleted_count", 0) or 0)


async def delete_all(tenant_id: str | None) -> int:
    """Delete every row of the tenant (every row on the box when ``None``). The number deleted."""
    query: dict[str, Any] = {} if tenant_id is None else {"tenant_id": (tenant_id or "global").strip() or "global"}
    return await _delete(query)


def people_query(tenant_id: str, people: Any) -> dict[str, Any] | None:
    """The rows of these people: by SID, or by ``NETBIOS\\\\sAMAccountName`` for directory users with no
    SID. ``None`` when there is nobody."""
    tid = (tenant_id or "global").strip() or "global"
    sids = sorted({str(s).strip().upper() for s in getattr(people, "sids", ()) if str(s).strip()})
    names = sorted({str(n).strip().casefold() for n in getattr(people, "sam_names", ()) if str(n).strip()})
    ors: list[dict[str, Any]] = []
    if sids:
        ors.append({"user_sid": {"$in": sids}})
    for name in names:
        ors.append({"person": {"$regex": "^[^\\\\]+\\\\" + re.escape(name) + "$"}})
    if not ors:
        return None
    return {"tenant_id": tid, "$or": ors}


async def delete_people(tenant_id: str, people: Any) -> int:
    """Delete the rows of these people only. The number deleted."""
    query = people_query(tenant_id, people)
    if query is None:
        return 0
    return await _delete(query)


async def count_older_than(days: int, *, now: datetime | None = None) -> int | None:
    """Rows older than ``days`` (what a shortened retention removes), or ``None`` when unknown."""
    coll = _coll()
    if coll is None:
        return None
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=int(days))
    try:
        return int(
            await asyncio.wait_for(coll.count_documents({"occurred_at_box": {"$lt": cutoff}}), timeout=_COUNT_TIMEOUT_S)
        )
    except Exception as exc:  # noqa: BLE001 - a count only; the save goes on
        logger.warning("endpoint activity rows could not be counted: %s", type(exc).__name__)
        return None


async def apply_ttl(days: int) -> None:
    """Move the ``occurred_at_box`` TTL index to ``days`` (collMod; created when missing). Raises; a
    store that does not answer within the write budget is ``StoreUnavailable``."""
    coll = _require_coll()
    try:
        await asyncio.wait_for(
            database.ensure_ttl_index(
                coll, keys=TTL_KEY, expire_after_seconds=int(days) * DAY_SECONDS, name=TTL_INDEX_NAME
            ),
            timeout=_WRITE_TIMEOUT_S,
        )
    except asyncio.TimeoutError as exc:
        raise StoreUnavailable("activity store expiry index timed out") from exc


async def ttl_days_in_force() -> int | None:
    """Days the TTL index holds now, or ``None`` when it cannot be read or is absent."""
    coll = _coll()
    if coll is None:
        return None
    want = dict(TTL_KEY)

    async def _scan() -> int | None:
        async for idx in coll.list_indexes():
            if dict(idx.get("key") or {}) == want and "expireAfterSeconds" in idx:
                return int(idx["expireAfterSeconds"]) // DAY_SECONDS
        return None

    try:
        return await asyncio.wait_for(_scan(), timeout=_WRITE_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001 - a timeout too: unknown, as with the store down
        logger.warning("endpoint activity expiry index unreadable: %s", type(exc).__name__)
    return None
