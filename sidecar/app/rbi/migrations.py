"""One-off Mongo migrations for RBI session documents."""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


async def migrate_legacy_rbi_session_ids(coll) -> int:
    """Copy ``kasm_id`` → ``rbi_session_id`` for legacy active rows (idempotent)."""
    if coll is None:
        return 0
    migrated = 0
    rows = await coll.find(
        {
            "status": "active",
            "$or": [
                {"rbi_session_id": {"$exists": False}},
                {"rbi_session_id": None},
                {"rbi_session_id": ""},
            ],
            "kasm_id": {"$exists": True, "$ne": None},
        }
    ).to_list(length=500)
    for doc in rows:
        kid = str(doc.get("kasm_id") or "").strip()
        if not kid:
            continue
        res = await coll.update_one(
            {"_id": doc["_id"]},
            {"$set": {"rbi_session_id": kid, "engine": doc.get("engine") or "kasm"}},
        )
        if res.modified_count:
            migrated += 1
    if migrated:
        logger.info("RBI migration: backfilled rbi_session_id on %s active legacy doc(s)", migrated)
    return migrated