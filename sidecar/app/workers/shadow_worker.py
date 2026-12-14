"""Hourly Shadow IT discovery worker — Mongo traffic logs → Redis risk ledger."""

from __future__ import annotations

import asyncio
import json
import logging
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from prometheus_client import Gauge

from .. import config, database
from ..analytics.shadow_catalog import lookup_baseline
from ..licensing.keys import shadow_ledger_key
from ..licensing.store import get_active_lic_id
from ..redis_call import redis_call

logger = logging.getLogger(__name__)

swg_shadow_apps_discovered = Gauge(
    "swg_shadow_apps_discovered",
    "Distinct shadow SaaS hosts observed in the last analysis window",
    ["tenant_id"],
)


def _host_from_url(url: str) -> str:
    try:
        return urlparse(url).netloc.split(":")[0].lower()
    except Exception:
        return ""


def _velocity_boost(unique_users: int, hit_count: int) -> int:
    """Dynamic score component from destination velocity (1–100 scale)."""
    if hit_count <= 0:
        return 0
    user_factor = min(30, unique_users * 3)
    volume_factor = min(25, hit_count // 5)
    return user_factor + volume_factor


def compute_risk_score(*, baseline: int, unique_users: int, hit_count: int) -> int:
    dynamic = _velocity_boost(unique_users, hit_count)
    raw = int(baseline * 0.6 + dynamic * 0.4)
    return max(1, min(100, raw))


async def analyze_shadow_traffic_once(
    *,
    tenant_id: str = "global",
    hours: int | None = None,
) -> dict[str, Any]:
    """Scan Mongo classify logs and write per-app risk scores to Redis."""
    if database.mongo_collection is None or database.redis_client is None:
        return {"skipped": True, "reason": "mongo_or_redis_unavailable"}

    window_h = hours if hours is not None else config.SHADOW_IT_ANALYSIS_HOURS
    since = datetime.now(timezone.utc) - timedelta(hours=max(1, window_h))
    query: dict[str, Any] = {"timestamp": {"$gte": since}, "tenant_id": tenant_id}

    host_hits: Counter[str] = Counter()
    host_users: dict[str, set[str]] = {}

    cursor = database.mongo_collection.find(query, {"url": 1, "user_id": 1})
    async for doc in cursor:
        host = _host_from_url(str(doc.get("url") or ""))
        if not host:
            continue
        matched, tier, baseline = lookup_baseline(host)
        if matched is None or tier is None:
            continue
        host_hits[matched] += 1
        host_users.setdefault(matched, set()).add(str(doc.get("user_id") or "anonymous"))

    lic_id = await get_active_lic_id()
    ledger_key = shadow_ledger_key(tenant_id=tenant_id, lic_id=lic_id)
    entries: dict[str, Any] = {}
    for host, count in host_hits.items():
        _, tier, baseline = lookup_baseline(host)
        users = len(host_users.get(host, set()))
        score = compute_risk_score(baseline=baseline, unique_users=users, hit_count=count)
        entries[host] = {
            "risk_score": score,
            "baseline_tier": tier.value if tier else "unknown",
            "hits": count,
            "unique_users": users,
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        }

    if entries:
        await redis_call(database.redis_client.set, ledger_key, json.dumps(entries, sort_keys=True))
    else:
        await redis_call(database.redis_client.delete, ledger_key)

    swg_shadow_apps_discovered.labels(tenant_id=tenant_id).set(len(entries))
    return {
        "tenant_id": tenant_id,
        "apps": len(entries),
        "window_hours": window_h,
        "ledger_key": ledger_key,
    }


async def shadow_it_worker_task() -> None:
    """Leader-only hourly loop."""
    if not config.SHADOW_IT_ENABLED:
        logger.info("Shadow IT worker disabled (SHADOW_IT_ENABLED=false)")
        return
    interval = max(300, config.SHADOW_IT_INTERVAL_SECONDS)
    logger.info("Shadow IT worker started (interval=%ss)", interval)
    while True:
        try:
            if database.shutdown_event is not None and database.shutdown_event.is_set():
                return
            if not database.background_leader:
                await asyncio.sleep(interval)
                continue
            tenants = ["global"]
            lic_id = await get_active_lic_id()
            if lic_id and database.redis_client is not None:
                meta_key = f"swg:license:{lic_id}:meta:tenants"
                try:
                    extra = await database.redis_client.smembers(meta_key)
                    tenants.extend(str(t) for t in (extra or set()) if str(t) != "global")
                except Exception:
                    pass
            for tid in dict.fromkeys(tenants):
                result = await analyze_shadow_traffic_once(tenant_id=tid)
                logger.info("Shadow IT analysis tenant=%s result=%s", tid, result.get("apps", 0))
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Shadow IT worker iteration failed")
        await asyncio.sleep(interval)
