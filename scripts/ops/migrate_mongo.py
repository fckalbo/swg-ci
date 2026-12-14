#!/usr/bin/env python3
"""Mongo schema migrations for appliance upgrades."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

MIGRATIONS: list[tuple[str, str]] = [
    ("001_baseline", "Ensure swg_schema_migrations collection and index baseline markers"),
]


async def _run() -> int:
    from sidecar.app import database as db

    await db.init_mongo()
    if db.mongo_client is None:
        print("migrate_mongo: Mongo unavailable", file=sys.stderr)
        return 1
    coll = db.mongo_client["swg"]["swg_schema_migrations"]
    applied = {doc["id"] async for doc in coll.find({}, {"id": 1})}
    ran = 0
    for mid, desc in MIGRATIONS:
        if mid in applied:
            print(f"skip {mid}: already applied")
            continue
        if mid == "001_baseline":
            await coll.create_index("id", unique=True)
            await coll.insert_one({"id": mid, "description": desc})
            print(f"applied {mid}: {desc}")
            ran += 1
        else:
            print(f"unknown migration {mid}", file=sys.stderr)
            return 1
    if ran == 0:
        print("migrate_mongo: schema up to date")
    else:
        print(f"migrate_mongo: applied {ran} migration(s)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Apply Mongo schema migrations")
    parser.add_argument("--dry-run", action="store_true", help="List pending migrations only")
    args = parser.parse_args()
    if args.dry_run:
        for mid, desc in MIGRATIONS:
            print(f"pending? {mid}: {desc}")
        return 0
    return asyncio.run(_run())


if __name__ == "__main__":
    raise SystemExit(main())
