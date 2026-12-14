#!/usr/bin/env python3
"""Recompute admin audit chain hashes after algorithm/canonicalization changes.

Walks ``admin_audit`` in ``seq`` order, updates ``prev_hash`` / ``entry_hash``, and
refreshes ``admin_audit_meta.head_hash``. Safe for lab recovery when verify reports
``entry_hash_mismatch`` on legacy rows.

Usage (on appliance, inside sidecar container or with sidecar PYTHONPATH):

  python3 scripts/ops/repair-audit-chain.py
  python3 scripts/ops/repair-audit-chain.py --dry-run
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from app.audit_chain import compute_entry_hash, verify_chain
from app import database

_META_SINGLETON_ID = "singleton"


def _record_from_doc(doc: dict, prev_hash: str | None) -> dict:
    return {
        "seq": int(doc["seq"]),
        "timestamp": doc["timestamp"],
        "user_id": doc["user_id"],
        "tenant_id": doc["tenant_id"],
        "action": doc["action"],
        "details": dict(doc.get("details") or {}),
        "prev_hash": prev_hash,
        "nonce": doc["nonce"],
    }


async def repair(*, dry_run: bool) -> int:
    await database.init_mongo()
    coll = database.admin_audit_collection
    meta = database.admin_audit_meta_collection

    rows = await coll.find({}).sort("seq", 1).to_list(length=None)
    if not rows:
        print("OK: admin_audit empty — nothing to repair")
        return 0

    ok_before, issues_before = await verify_chain(coll)
    print(f"Before: ok={ok_before} rows={len(rows)} issues={len(issues_before)}")

    prev_hash: str | None = None
    updates = 0
    for doc in rows:
        seq = int(doc["seq"])
        record = _record_from_doc(doc, prev_hash)
        new_hash = compute_entry_hash(prev_hash, record)
        old_hash = doc.get("entry_hash")
        old_prev = doc.get("prev_hash")
        if old_hash != new_hash or old_prev != prev_hash:
            updates += 1
            if dry_run:
                print(f"  would update seq={seq} prev={prev_hash!r} hash={new_hash[:16]}...")
            else:
                await coll.update_one(
                    {"_id": doc["_id"]},
                    {"$set": {"prev_hash": prev_hash, "entry_hash": new_hash}},
                )
        prev_hash = new_hash

    if dry_run:
        print(f"Dry run: {updates} row(s) would be updated; head_hash would be {prev_hash}")
        return 0

    await meta.update_one(
        {"_id": _META_SINGLETON_ID},
        {"$set": {"head_hash": prev_hash}, "$max": {"last_seq": len(rows)}},
        upsert=True,
    )

    ok_after, issues_after = await verify_chain(coll)
    print(f"After: ok={ok_after} updated={updates} issues={len(issues_after)}")
    if not ok_after:
        for issue in issues_after[:5]:
            print(f"  issue: {issue}")
        return 1
    print("OK: audit chain repaired")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Recompute admin audit hash chain")
    parser.add_argument("--dry-run", action="store_true", help="Print planned updates only")
    args = parser.parse_args()
    return asyncio.run(repair(dry_run=args.dry_run))


if __name__ == "__main__":
    raise SystemExit(main())
