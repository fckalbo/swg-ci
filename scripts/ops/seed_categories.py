#!/usr/bin/env python3
"""Seed sample website category blocklists into Redis (V2 MSP namespaced keys)."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

SAMPLE_CATEGORIES: dict[str, list[str]] = {
    "gambling": [
        "bet365.com",
        "draftkings.com",
        "pokerstars.com",
        "888casino.com",
    ],
    "social_media": [
        "facebook.com",
        "instagram.com",
        "tiktok.com",
        "twitter.com",
        "x.com",
    ],
    "phishing": [
        "evil-login.example",
        "secure-update.fake",
        "account-verify.scam",
    ],
}


async def main() -> int:
    parser = argparse.ArgumentParser(description="Seed category block domains into Redis")
    parser.add_argument("--tenant-id", default=os.getenv("SEED_TENANT_ID", "global"))
    parser.add_argument("--lic-id", default=os.getenv("SEED_LIC_ID", "open-core"))
    parser.add_argument("--redis-url", default=os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"))
    args = parser.parse_args()

    import redis.asyncio as redis

    from sidecar.app.licensing.keys import (
        category_block_key,
        category_domain_index_key,
        category_index_key,
    )

    client = redis.from_url(args.redis_url, decode_responses=True)
    try:
        domain_index = category_domain_index_key(tenant_id=args.tenant_id, lic_id=args.lic_id)
        cat_index = category_index_key(tenant_id=args.tenant_id, lic_id=args.lic_id)
        for cat_id, domains in SAMPLE_CATEGORIES.items():
            block_key = category_block_key(cat_id, tenant_id=args.tenant_id, lic_id=args.lic_id)
            normalized = [d.strip().lower() for d in domains if d.strip()]
            added = await client.sadd(block_key, *normalized)
            await client.sadd(cat_index, cat_id)
            await client.sadd(domain_index, *normalized)
            print(f"✅ {cat_id}: added={added} key={block_key}")

        await client.sadd(f"swg:license:{args.lic_id}:meta:tenants", args.tenant_id)
        print(
            f"✅ Registered tenant {args.tenant_id} under license {args.lic_id} "
            f"(index={cat_index}, domain_index={domain_index})"
        )
    finally:
        await client.aclose()
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
