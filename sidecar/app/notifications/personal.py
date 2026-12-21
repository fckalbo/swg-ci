"""Per-person bell state (spec §5.2 item 5): what I have read, and what I have snoozed for myself.

- ``notification_reads {user_id, item_id, occurrence, read_at}``: ``occurrence`` is the inbox row's
  ``count`` (how many times the problem started) when it was read. A reopen bumps ``count``, so the row
  is unread again for everyone.
- ``notification_snooze {user_id, item_id, until}``: hidden from this person's bell until ``until``.
  A TTL index on ``until`` removes old rows; reads also ignore an expired ``until`` (the TTL monitor
  runs about once a minute).

Acknowledge and close are not personal: they stay global, admin-only and audited (routes.py).
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from .. import database

logger = logging.getLogger(__name__)

READS = "notification_reads"
SNOOZE = "notification_snooze"
SNOOZE_FOR: dict[str, timedelta] = {"1h": timedelta(hours=1), "1d": timedelta(days=1)}
# System problems (protection, disk, database...) and appliance settings must reach every admin.
NO_SNOOZE_CATEGORIES = frozenset({"system"})
NO_SNOOZE_SOURCES = frozenset({"system", "settings"})


def _db():
    if database.mongo_collection is None:
        return None
    return database.mongo_collection.database


def _coll(name: str):
    db = _db()
    return None if db is None else db[name]


def snooze_refusal(item: dict[str, Any]) -> str | None:
    if str(item.get("category") or "") in NO_SNOOZE_CATEGORIES:
        return "System alerts cannot be snoozed: they stay in every admin's bell until fixed."
    if str(item.get("source") or "") in NO_SNOOZE_SOURCES:
        return "Appliance settings alerts cannot be snoozed: they stay in every admin's bell until fixed."
    return None


def occurrence_of(item: dict[str, Any]) -> int:
    try:
        return max(1, int(item.get("count") or 1))
    except (TypeError, ValueError):
        return 1


def is_unread(item: dict[str, Any], read_occurrence: int | None) -> bool:
    return read_occurrence is None or read_occurrence < occurrence_of(item)


async def ensure_indexes() -> None:
    reads, snooze = _coll(READS), _coll(SNOOZE)
    if reads is None or snooze is None:
        return
    await reads.create_index([("user_id", 1), ("item_id", 1)], unique=True, name="user_item_unique")
    await snooze.create_index([("user_id", 1), ("item_id", 1)], unique=True, name="user_item_unique")
    await database.ensure_ttl_index(snooze, keys=[("until", 1)], expire_after_seconds=0, name="until_1_ttl")


async def mark_read(user_id: str, items: list[dict[str, Any]]) -> int:
    coll = _coll(READS)
    if coll is None:
        raise RuntimeError("database not available")
    now = datetime.now(UTC)
    for item in items:
        await coll.update_one(
            {"user_id": user_id, "item_id": item["_id"]},
            {"$set": {"occurrence": occurrence_of(item), "read_at": now}},
            upsert=True,
        )
    return len(items)


async def mark_unread(user_id: str, item_id: str) -> None:
    coll = _coll(READS)
    if coll is None:
        raise RuntimeError("database not available")
    await coll.delete_one({"user_id": user_id, "item_id": item_id})


async def read_map(user_id: str, item_ids: list[str]) -> dict[str, int]:
    coll = _coll(READS)
    if coll is None or not user_id or not item_ids:
        return {}
    out: dict[str, int] = {}
    async for row in coll.find({"user_id": user_id, "item_id": {"$in": list(item_ids)}}):
        try:
            out[str(row["item_id"])] = int(row.get("occurrence") or 0)
        except (TypeError, ValueError, KeyError):
            continue
    return out


async def snooze(user_id: str, item_id: str, duration: str) -> datetime:
    coll = _coll(SNOOZE)
    if coll is None:
        raise RuntimeError("database not available")
    until = datetime.now(UTC) + SNOOZE_FOR[duration]
    await coll.update_one({"user_id": user_id, "item_id": item_id}, {"$set": {"until": until}}, upsert=True)
    return until


async def unsnooze(user_id: str, item_id: str) -> None:
    coll = _coll(SNOOZE)
    if coll is None:
        raise RuntimeError("database not available")
    await coll.delete_one({"user_id": user_id, "item_id": item_id})


async def snoozed_map(user_id: str) -> dict[str, datetime]:
    """This person's live snoozes (an expired ``until`` is ignored before the TTL monitor removes it)."""
    coll = _coll(SNOOZE)
    if coll is None or not user_id:
        return {}
    out: dict[str, datetime] = {}
    async for row in coll.find({"user_id": user_id, "until": {"$gt": datetime.now(UTC)}}):
        until = row.get("until")
        if isinstance(until, datetime):
            out[str(row.get("item_id"))] = until if until.tzinfo else until.replace(tzinfo=UTC)
    return out
