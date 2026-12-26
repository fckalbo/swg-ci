"""Dashboard JSON API for operator console (no Prometheus exposure to browsers)."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any
from urllib.parse import urlparse

import httpx
from bson import ObjectId
from bson.errors import InvalidId
from pymongo import errors as pymongo_errors
from redis.exceptions import RedisError
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from prometheus_client import Gauge

from . import classifier, config, database, stale_read
from .admin_identity import get_admin_identity
from .audit_chain import SIGNING_KEY_MIN_LENGTH, signing_key_problem
from .auth import Identity, get_tenant_key
from .rbi import engine as rbi_engine
from .policy.source_identity import (
    SourceBinding,
    display_user_id,
    format_source_label,
    is_service_classifier_sub,
    public_user_id,
)
from .host_agent_client import host_agent_request, probe_host_agent_health
from .rbac import require_role
from .redis_call import RedisCircuitOpenError, RedisUnavailableError, redis_call, redis_call_or_none

logger = logging.getLogger(__name__)

_READY_SINCE_REDIS_KEY = "swg:stack:ready_since"


def _models_ready_status() -> tuple[bool, str]:
    return config.models_ready_status()


def _models_health() -> tuple[bool | None, str, str]:
    """Health-page models banner, following W2-J's edition rule (W2-PF7 round 3).

    Returns ``(models_ready, models_detail, models_state)``:
    - AI module not in the edition (Lite sets SWG_ML_DISABLED=1): ``(None, "not_in_edition",
      "not_in_edition")``: no banner, not a Problem;
    - edition unresolved: models still checked (a real gap must not hide), state ``unknown``;
    - AI in the edition: ``ready`` / ``not_ready`` from the models check.
    """
    edition, why = _module_edition_probe("ai")
    if edition == "out":
        return None, "not_in_edition", "not_in_edition"
    ok, detail = _models_ready_status()
    if edition == "unknown":
        return ok, detail if ok else f"{detail} (edition unknown: {why or 'unresolved'})", "unknown"
    return ok, detail, "ready" if ok else "not_ready"

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])

# Bounded threat counting — unbounded EXISTS pipelines OOM'd gunicorn workers (~11k keys).
_THREAT_INDEX_FAST_PATH = 512
_THREAT_EXISTS_BATCH = 128
_MONGO_METRICS_TIMEOUT_SEC = 8.0
_METRICS_CACHE_TTL_SEC = 15.0
_LAST_GOOD_MAX_AGE_SEC = 60.0
_REDIS_THREAT_COUNT_BLIND = -1
_metrics_cache: dict[str, Any] = {
    "tenant": "",
    "payload": None,
    "ts": 0.0,
    "last_good": None,
    "last_good_updated_at": None,
}
_metrics_cache_lock = asyncio.Lock()


def _zero_metrics(*, degraded: bool = False, detail: str = "", error: bool = False) -> dict[str, Any]:
    out = {
        "total_requests_24h": 0,
        "block_rate_percent": 0.0,
        "active_threats": 0,
        "rbi_sessions_today": 0,
        "rbi_ondemand_active": 0,
        "rbi_ondemand_today": 0,
        "rbi_ondemand_total": 0,
        "rbi_ondemand_by_purpose": {
            "admin": 0,
            "appeal_inspect": 0,
            "user_block": 0,
            "user_request": 0,
            "other": 0,
        },
    }
    if degraded:
        out["degraded"] = True
        if detail:
            out["detail"] = detail
    if error:
        out["error"] = True
    return out


from .util.timezone import parse_iso_utc, utc_now


def _last_good_fresh(updated_at: str | None) -> bool:
    parsed = parse_iso_utc(updated_at)
    if parsed is None:
        return False
    age = (utc_now() - parsed).total_seconds()
    return age <= _LAST_GOOD_MAX_AGE_SEC


def _stamp_metrics_payload(payload: dict[str, Any]) -> dict[str, Any]:
    stamped = dict(payload)
    stamped["last_good_updated_at"] = datetime.now(timezone.utc).isoformat()
    return stamped


def _degraded_fallback_from_cache(detail: str) -> dict[str, Any]:
    last_good = _metrics_cache.get("last_good")
    updated_at = _metrics_cache.get("last_good_updated_at") or (last_good or {}).get("last_good_updated_at")
    if last_good and _last_good_fresh(updated_at):
        payload = dict(last_good)
        payload["degraded"] = True
        payload["detail"] = detail
        return payload
    logger.critical("CRITICAL_METRICS_OUTAGE_ALERT token=stale_last_good detail=%s", detail)
    return _zero_metrics(degraded=True, detail=detail, error=True)


# ---------- Tenant-scoped query helpers ----------
def _principal_tenant(principal: Identity) -> str:
    """Normalized tenant id for dashboard queries."""
    return (principal.tenant_id or "global").strip() or "global"


def _mongo_tenant_filter(principal: Identity, *, all_tenants: bool = False) -> dict[str, Any]:
    """Mongo filter: tenant-scoped by default; superadmin may pass all_tenants=true."""
    roles = set(principal.roles or [])
    if all_tenants and "superadmin" in roles:
        return {}
    return {"tenant_id": _principal_tenant(principal)}


async def _count_active_threat_urls(tenant_id: str) -> int:
    """Count active threat-feed URLs; bounded to avoid Redis EXISTS storms that OOM workers."""
    client = database.redis_client
    if client is None:
        return _REDIS_THREAT_COUNT_BLIND
    try:
        index_key = get_tenant_key("threat:index", tenant_id=tenant_id)
        index_size = int(await redis_call(client.scard, index_key) or 0)
        if index_size <= 0:
            return 0
        if index_size > _THREAT_INDEX_FAST_PATH:
            return index_size

        hashes = await redis_call(client.smembers, index_key)
        if not hashes:
            return 0

        active = 0
        batch: list[str] = []
        for url_hash in hashes:
            batch.append(str(url_hash))
            if len(batch) < _THREAT_EXISTS_BATCH:
                continue
            active += await _count_existing_threat_keys(client, tenant_id, batch)
            batch = []
        if batch:
            active += await _count_existing_threat_keys(client, tenant_id, batch)
        return active
    except (RedisError, RedisCircuitOpenError, RedisUnavailableError, asyncio.TimeoutError, OSError) as exc:
        logger.error("Failed to count active threat URLs: %s", exc, exc_info=True)
        return _REDIS_THREAT_COUNT_BLIND


async def _count_existing_threat_keys(client, tenant_id: str, url_hashes: list[str]) -> int:
    pipe = client.pipeline(transaction=False)
    for url_hash in url_hashes:
        key = get_tenant_key(f"threat:{url_hash}", tenant_id=tenant_id)
        pipe.exists(key)

    async def _exec_pipeline() -> list[int]:
        return await pipe.execute()

    exists_flags = await redis_call(_exec_pipeline)
    return sum(1 for flag in exists_flags if flag)



async def _ondemand_rbi_counts(tenant_f: dict[str, Any]) -> dict[str, Any]:
    """Count timed Goblin hop sessions from ``rbi_sessions`` (admin / appeal inspect / user).

    Distinct from classify ``verdict=rbi`` rows in the traffic log.
    """
    empty = {
        "rbi_ondemand_active": 0,
        "rbi_ondemand_today": 0,
        "rbi_ondemand_total": 0,
        "rbi_ondemand_by_purpose": {
            "admin": 0,
            "appeal_inspect": 0,
            "user_block": 0,
            "user_request": 0,
            "other": 0,
        },
    }
    coll = getattr(database, "rbi_sessions_collection", None)
    if coll is None:
        return empty

    now = datetime.now(timezone.utc)
    start_today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    base = {k: v for k, v in tenant_f.items() if k != "timestamp"}

    active_q = {**base, "status": "active"}
    today_q = {**base, "created_at": {"$gte": start_today}}

    active_n, today_n, total_n, purpose_rows = await asyncio.gather(
        coll.count_documents(active_q),
        coll.count_documents(today_q),
        coll.count_documents(base),
        coll.aggregate(
            [
                {"$match": today_q},
                {"$group": {"_id": {"$ifNull": ["$purpose", "admin"]}, "n": {"$sum": 1}}},
            ]
        ).to_list(length=20),
        return_exceptions=True,
    )
    for label, result in (
        ("active", active_n),
        ("today", today_n),
        ("total", total_n),
        ("purpose", purpose_rows),
    ):
        if isinstance(result, BaseException):
            logger.warning("ondemand RBI count %s failed: %s", label, result)
            return empty

    by = dict(empty["rbi_ondemand_by_purpose"])
    for row in purpose_rows or []:
        key = str(row.get("_id") or "admin")
        if key not in by:
            key = "other"
        by[key] = int(row.get("n") or 0)

    return {
        "rbi_ondemand_active": int(active_n),
        "rbi_ondemand_today": int(today_n),
        "rbi_ondemand_total": int(total_n),
        "rbi_ondemand_by_purpose": by,
    }

async def _compute_dashboard_metrics(principal: Identity, *, all_tenants: bool = False) -> dict[str, Any]:
    """Aggregate Mongo + Redis dashboard counters."""
    if database.mongo_collection is None:
        return _zero_metrics(degraded=True, detail="mongo_unavailable")

    now = datetime.now(timezone.utc)
    since_24h = now - timedelta(hours=24)
    start_today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    tenant_f = _mongo_tenant_filter(principal, all_tenants=all_tenants)
    q_base = {"timestamp": {"$gte": since_24h}, **tenant_f}

    async def _mongo_counts() -> tuple[int, int, int]:
        block_q = {**q_base, "verdict": {"$regex": "^block"}}
        rbi_q = {**tenant_f, "verdict": "rbi", "timestamp": {"$gte": start_today}}

        total_r, blocked_r, rbi_r = await asyncio.gather(
            database.mongo_collection.count_documents(q_base),
            database.mongo_collection.count_documents(block_q),
            database.mongo_collection.count_documents(rbi_q),
            return_exceptions=True,
        )
        for label, result in (("total", total_r), ("blocked", blocked_r), ("rbi", rbi_r)):
            if isinstance(result, BaseException):
                raise result
        return int(total_r), int(blocked_r), int(rbi_r)

    total_24h, blocked_24h, rbi_today = await asyncio.wait_for(
        _mongo_counts(),
        timeout=_MONGO_METRICS_TIMEOUT_SEC,
    )
    block_rate = (blocked_24h / total_24h * 100.0) if total_24h else 0.0
    active_threats = await asyncio.wait_for(
        _count_active_threat_urls("global" if all_tenants else _principal_tenant(principal)),
        timeout=_MONGO_METRICS_TIMEOUT_SEC,
    )
    threat_feed_size = int(active_threats)
    ondemand = await asyncio.wait_for(
        _ondemand_rbi_counts(tenant_f),
        timeout=_MONGO_METRICS_TIMEOUT_SEC,
    )
    out: dict[str, Any] = {
        "total_requests_24h": total_24h,
        "block_rate_percent": round(block_rate, 2),
        "active_threats": threat_feed_size,
        "threat_feed_urls": threat_feed_size,
        # Classify-path isolations (verdict=rbi in traffic log) — kept for compatibility.
        "rbi_sessions_today": rbi_today,
        **ondemand,
    }
    if active_threats == _REDIS_THREAT_COUNT_BLIND:
        out["active_threats"] = _REDIS_THREAT_COUNT_BLIND
        out["threat_feed_urls"] = _REDIS_THREAT_COUNT_BLIND
        out["redis_blind"] = True
    return out


@router.get("/metrics")
async def dashboard_metrics(
    all_tenants: bool = Query(False),
    principal: Identity = Depends(require_role("auditor")),
):
    """Aggregated NOC metrics (Mongo + Redis). Always HTTP 200 — degraded payload on backend faults."""
    tenant_key = _principal_tenant(principal)
    now = time.monotonic()
    async with _metrics_cache_lock:
        cached = _metrics_cache.get("payload")
        if (
            cached
            and _metrics_cache.get("tenant") == tenant_key
            and now - float(_metrics_cache.get("ts") or 0.0) < _METRICS_CACHE_TTL_SEC
        ):
            return cached

    try:
        payload = await _compute_dashboard_metrics(principal, all_tenants=all_tenants)
        stamped = _stamp_metrics_payload(payload)
        async with _metrics_cache_lock:
            _metrics_cache["last_good"] = stamped
            _metrics_cache["last_good_updated_at"] = stamped["last_good_updated_at"]
        payload = stamped
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        logger.warning("dashboard_metrics timed out tenant=%s", tenant_key)
        async with _metrics_cache_lock:
            payload = _degraded_fallback_from_cache("metrics_timeout")
    except (pymongo_errors.PyMongoError, OSError) as exc:
        logger.error("dashboard_metrics Mongo failure: %s", exc, exc_info=True)
        async with _metrics_cache_lock:
            payload = _degraded_fallback_from_cache("metrics_store_unavailable")
    except Exception as exc:
        logger.error("dashboard_metrics unexpected failure: %s", exc, exc_info=True)
        async with _metrics_cache_lock:
            payload = _degraded_fallback_from_cache("metrics_internal_error")

    async with _metrics_cache_lock:
        _metrics_cache.update({"tenant": tenant_key, "payload": payload, "ts": now})
    return payload


@router.get("/verdict-counts")
async def dashboard_verdict_counts(
    hours: int = Query(24, ge=0, le=168),
    all_tenants: bool = Query(False),
    compare: Annotated[
        str | None,
        Query(pattern="^yesterday$", description="yesterday: also count the same window 24 h earlier"),
    ] = None,
    principal: Identity = Depends(require_role("auditor")),
):
    """Counts of logged classify verdicts in MongoDB ``requests`` for the tenant (allow / block* / rbi).

    ``hours=0`` means since install (lifetime / all-time); no timestamp window filter.
    ``compare=yesterday`` (W8C-3, R6) adds ``previous``: the same window shifted back 24 h, counted the
    same way (a real offset query); ``null`` with ``previous_unavailable`` when that window is older
    than activity retention.
    """
    if compare and hours <= 0:
        raise HTTPException(status_code=422, detail="compare needs a window: hours must be 1 or more")
    if database.mongo_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")

    tenant_f = _mongo_tenant_filter(principal, all_tenants=all_tenants)
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    q_base: dict[str, Any] = {}
    if hours > 0:
        q_base["timestamp"] = {"$gte": since}
    q_base.update(tenant_f)

    async def _counts(q: dict[str, Any]) -> tuple[int, int, int]:
        allow_n, block_n, rbi_n = await asyncio.wait_for(
            asyncio.gather(
                database.mongo_collection.count_documents({**q, "verdict": "allow"}),
                database.mongo_collection.count_documents({**q, "verdict": {"$regex": "^block"}}),
                database.mongo_collection.count_documents({**q, "verdict": "rbi"}),
                return_exceptions=True,
            ),
            timeout=_MONGO_METRICS_TIMEOUT_SEC,
        )
        for result in (allow_n, block_n, rbi_n):
            if isinstance(result, BaseException):
                raise result
        return int(allow_n), int(block_n), int(rbi_n)

    allow_n, block_n, rbi_n = await _counts(q_base)

    ondemand = await asyncio.wait_for(
        _ondemand_rbi_counts(tenant_f),
        timeout=_MONGO_METRICS_TIMEOUT_SEC,
    )
    out: dict[str, Any] = {
        "allow": allow_n,
        "block": block_n,
        "rbi": rbi_n,
        "window_hours": int(hours),
        **ondemand,
    }
    if compare == "yesterday":
        from .dashboard_trends import activity_retention_days

        offset = timedelta(hours=24)
        prev_from, prev_to = since - offset, now - offset
        if prev_from < now - timedelta(days=await activity_retention_days()):
            out["previous"] = None
            out["previous_unavailable"] = "older_than_retention"
        else:
            p_allow, p_block, p_rbi = await _counts({**tenant_f, "timestamp": {"$gte": prev_from, "$lt": prev_to}})
            out["previous"] = {
                "allow": p_allow,
                "block": p_block,
                "rbi": p_rbi,
                "from": prev_from.isoformat(),
                "to": prev_to.isoformat(),
                "offset_hours": 24,
            }
    return out


def _destination_host_from_url(url: str) -> str:
    """Host (and non-default port) for the requested URL — not a resolved server IP.

    Returns:
        Lowercased hostname or ``host:port``; empty string on parse failure.
    """
    if not url or not isinstance(url, str):
        return ""
    u = url.strip()
    if not u:
        return ""
    if "://" not in u:
        u = f"https://{u}"
    try:
        p = urlparse(u)
        host = (p.hostname or "").lower()
        if p.port and p.port not in (80, 443):
            return f"{host}:{p.port}" if host else (p.netloc or "").lower()
        return host or (p.netloc or "").lower()
    except (ValueError, AttributeError) as exc:
        logger.error("Failed to parse destination host from URL: %s", exc, exc_info=True)
        return ""


def _traffic_verdict_filter(verdict: str | None) -> dict[str, Any] | None:
    """Build Mongo verdict filter for traffic-requests; None means no filter.

    Raises:
        HTTPException: 400 when verdict string is invalid.
    """
    if not verdict or not str(verdict).strip():
        return None
    v = str(verdict).strip().lower()
    if v in ("all", "any"):
        return None
    if v == "allow":
        return {"verdict": "allow"}
    if v == "block":
        return {"verdict": {"$regex": "^block"}}
    if v == "rbi":
        return {"verdict": "rbi"}
    if len(v) > 32 or not re.match(r"^[a-z0-9_.-]+$", v):
        raise HTTPException(status_code=400, detail="invalid verdict filter")
    return {"verdict": v}


def _traffic_search_filter(
    search: str | None,
    *,
    identity_only: bool = False,
    min_chars: int | None = None,
) -> dict[str, Any] | None:
    """Case-insensitive regex filter on user, IP, hostname, device (and URL/reason unless identity_only).

    Raises:
        HTTPException: 400 when search exceeds 128 characters, or when ``min_chars`` is set
        and the needle is shorter (W4-H helpdesk Activity).
    """
    if not search or not str(search).strip():
        return None
    needle = str(search).strip()
    if len(needle) > 128:
        raise HTTPException(status_code=400, detail="search must be <= 128 characters")
    if min_chars is not None and len(needle) < min_chars:
        raise HTTPException(
            status_code=400,
            detail=f"search must be at least {min_chars} characters",
        )
    safe = re.escape(needle)
    rx = {"$regex": safe, "$options": "i"}
    clauses: list[dict[str, Any]] = [
        {"user_id": rx},
        {"client_ip": rx},
        {"source_hostname": rx},
        {"os_user": rx},
        {"device_id": rx},
    ]
    if not identity_only:
        clauses.extend(
            [
                {"url": rx},
                {"reason": rx},
                {"decided_by": rx},
            ]
        )
    return {"$or": clauses}


def _traffic_item_source(doc: dict[str, Any]) -> dict[str, Any]:
    """Hostname / os_user / device_id / source_label for a traffic row."""
    hostname = str(doc.get("source_hostname") or "").strip()
    os_user = str(doc.get("os_user") or "").strip()
    device_id = str(doc.get("device_id") or "").strip()
    client_ip = doc.get("client_ip")
    binding = SourceBinding(
        device_id=device_id,
        hostname=hostname,
        os_user=os_user,
        client_ip=str(client_ip).strip() if client_ip else None,
    )
    stored = doc.get("user_id")
    if is_service_classifier_sub(stored):
        user_id = display_user_id(binding)
    else:
        user_id = public_user_id(stored)
    return {
        "user_id": user_id,
        "source_hostname": hostname or None,
        "os_user": os_user or None,
        "device_id": device_id or None,
        "source_label": format_source_label(binding, user_id=user_id),
    }


def _traffic_channel_filter(channel: str | None) -> dict[str, Any] | None:
    """Build Mongo channel filter; None means no filter (all channels)."""
    if not channel or not str(channel).strip():
        return None
    ch = str(channel).strip().lower()
    if ch in ("all", "any"):
        return None
    if ch not in ("web", "email", "api"):
        raise HTTPException(status_code=400, detail="invalid channel filter")
    if ch == "web":
        return {"$or": [{"channel": "web"}, {"channel": {"$exists": False}}]}
    return {"channel": ch}


def _traffic_exclude_noise_filter(exclude_noise: bool) -> dict[str, Any] | None:
    """Drop lab automation / localhost / deep CDN subdomain rows from operator traffic table.

    Do **not** filter RFC1918 Docker gateway client IPs (e.g. 172.18.0.1): on the
    appliance HA path, Envoy/HAProxy→sidecar always presents that peer address, so
    excluding it hides all real proxy traffic.

    Blocks are never hidden (F-097 / Investigate "Hide background noise").
    """
    if not exclude_noise:
        return None
    noise = {
        "$or": [
            {"client_ip": {"$regex": r"^127\."}},
            {"url": {"$regex": r"\.invalid(/|$|:|\?)", "$options": "i"}},
            {"url": {"$regex": r"localhost|127\.0\.0\.1", "$options": "i"}},
            # Hostnames with 4+ labels (CDN/asset subdomains); keep apex + www.
            {"url": {"$regex": r"^https?://(?:[^@/:]+\.){3,}[^@/:]+", "$options": "i"}},
        ]
    }
    return {
        "$or": [
            {"verdict": {"$regex": r"^block", "$options": "i"}},
            {"$nor": [noise]},
        ]
    }


def _parse_traffic_bound(raw: str | None, *, field: str) -> datetime | None:
    """Parse an ISO-8601 ``from`` / ``to`` bound as UTC. Empty → None."""
    text = (raw or "").strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"{field} must be an ISO-8601 timestamp") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _traffic_window(
    *,
    hours: int,
    from_ts: str | None,
    to_ts: str | None,
    retention_days: int | None = None,
) -> tuple[datetime, datetime | None, str | None, str | None]:
    """Resolve the Activity time window.

    ``from``/``to`` (F-054) allow any period up to the Activity retention in force
    (``retention_days``: Settings > Retention over ``TRAFFIC_RETENTION_DAYS``, BE-02). When
    omitted, the legacy rolling ``hours`` window (≤168) applies. Never silently widens past retention.
    """
    if retention_days is None:
        retention_days = int(getattr(config, "TRAFFIC_RETENTION_DAYS", 30) or 30)
    retention_days = max(1, int(retention_days))
    now = datetime.now(timezone.utc)
    earliest = now - timedelta(days=retention_days)

    start = _parse_traffic_bound(from_ts, field="from")
    end = _parse_traffic_bound(to_ts, field="to")
    if start is None and end is None:
        return now - timedelta(hours=hours), None, None, None
    if start is None:
        start = earliest
    if end is None:
        end = now
    if end < start:
        raise HTTPException(status_code=422, detail="to must be at or after from")
    if start < earliest - timedelta(seconds=1):
        raise HTTPException(
            status_code=422,
            detail=f"from is older than TRAFFIC_RETENTION_DAYS={retention_days}",
        )
    if end - start > timedelta(days=retention_days) + timedelta(seconds=1):
        raise HTTPException(
            status_code=422,
            detail=f"range exceeds TRAFFIC_RETENTION_DAYS={retention_days}",
        )
    from_out = start.strftime("%Y-%m-%dT%H:%M:%SZ")
    to_out = end.strftime("%Y-%m-%dT%H:%M:%SZ")
    return start, end, from_out, to_out


async def _activity_retention_days_if_ranged(from_ts: str | None, to_ts: str | None) -> int | None:
    """Activity retention in force (BE-02) when an absolute range is asked; None for presets."""
    if not (from_ts or to_ts):
        return None
    from .retention_settings import activity_days_for_reads

    return await activity_days_for_reads()


def _traffic_query(
    principal: Identity,
    *,
    hours: int,
    verdict: str | None,
    channel: str | None,
    search: str | None,
    exclude_noise: bool,
    all_tenants: bool,
    from_ts: str | None = None,
    to_ts: str | None = None,
    retention_days: int | None = None,
) -> tuple[dict[str, Any], str, str | None, str | None]:
    """The Activity query and the noise filter's state, the same for the list and its CSV export.

    W2-PF10 (finding 20): each filter is one clause of ``$and``. They were merged with ``dict.update``; the
    search, the channel and the noise filter are each a top-level ``$or``, so the last one replaced the others
    (a search did nothing with "Hide background noise" ticked, yet the CSV header named it).

    A search the admin typed shows every matching row: the noise filter does not hide a site, person or
    address asked for by name (state ``off_for_search``). Otherwise ``applied`` or ``off``.

    W4-H: helpdesk Activity search is identity fields only and requires ≥ 3 characters.

    Returns ``(query, noise_filter, from_iso, to_iso)`` — ``from_iso``/``to_iso`` are set when an absolute
    range was requested (F-054).
    """
    since, until, from_iso, to_iso = _traffic_window(
        hours=hours, from_ts=from_ts, to_ts=to_ts, retention_days=retention_days
    )
    ts_clause: dict[str, Any] = {"$gte": since}
    if until is not None:
        ts_clause["$lte"] = until
    clauses: list[dict[str, Any]] = [{"timestamp": ts_clause}]
    tenant_f = _mongo_tenant_filter(principal, all_tenants=all_tenants)
    if tenant_f:
        clauses.append(tenant_f)
    searching = bool(search and str(search).strip())
    helpdesk = _helpdesk_only(principal)
    for part in (
        _traffic_verdict_filter(verdict),
        _traffic_search_filter(
            search,
            identity_only=helpdesk,
            min_chars=3 if helpdesk else None,
        ),
        _traffic_channel_filter(channel),
        _traffic_exclude_noise_filter(bool(exclude_noise) and not searching),
    ):
        if part is not None:
            clauses.append(part)
    if not exclude_noise:
        noise = "off"
    elif searching:
        noise = "off_for_search"
    else:
        noise = "applied"
    return {"$and": clauses}, noise, from_iso, to_iso


# ---------- Dashboard traffic & verdict endpoints ----------
def _helpdesk_only(principal: Identity) -> bool:
    roles = {str(x).strip() for x in (principal.roles or []) if str(x).strip()}
    if roles & {"superadmin", "admin", "auditor", "policy_editor", "soc_analyst"}:
        return False
    return "helpdesk" in roles


def _require_helpdesk_activity_scope(principal: Identity, search: str | None) -> None:
    """W4-H: helpdesk may read Activity only with a ≥3-char person/PC/IP search (no bulk browse)."""
    if not _helpdesk_only(principal):
        return
    needle = (search or "").strip()
    if not needle:
        raise HTTPException(
            status_code=403,
            detail="Insufficient permissions",
        )
    if len(needle) < 3:
        raise HTTPException(
            status_code=400,
            detail="search must be at least 3 characters",
        )


@router.get("/traffic-requests")
async def dashboard_traffic_requests(
    hours: int = Query(24, ge=1, le=168),
    limit: int = Query(100, ge=1, le=500),
    verdict: str | None = Query(None, description="allow | block | rbi | all"),
    channel: str | None = Query(None, description="web | email | api | all"),
    search: str | None = Query(
        None, description="Case-insensitive match on user, hostname, device, or client_ip"
    ),
    after_id: str | None = Query(None, max_length=32, description="Mongo ObjectId hex — older rows than this id"),
    exclude_noise: bool = Query(False, description="Hide Docker bridge / lab automation traffic"),
    all_tenants: bool = Query(False),
    from_ts: Annotated[
        str | None, Query(alias="from", description="ISO-8601 range start (UTC); up to TRAFFIC_RETENTION_DAYS")
    ] = None,
    to_ts: Annotated[
        str | None, Query(alias="to", description="ISO-8601 range end (UTC); up to TRAFFIC_RETENTION_DAYS")
    ] = None,
    principal: Identity = Depends(require_role("activity_read")),
):
    """Recent classification rows from MongoDB ``requests`` (allow / block / RBI paths that log).

    F-054: ``from``/``to`` select any period up to traffic retention; ``hours`` remains for presets ≤168h.
    W4-H: helpdesk requires ``search`` (scoped Activity only).
    """
    _require_helpdesk_activity_scope(principal, search)
    if database.mongo_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")

    q, noise_filter, from_iso, to_iso = _traffic_query(
        principal, hours=hours, verdict=verdict, channel=channel, search=search,
        exclude_noise=exclude_noise, all_tenants=all_tenants, from_ts=from_ts, to_ts=to_ts,
        retention_days=await _activity_retention_days_if_ranged(from_ts, to_ts),
    )

    total = 0
    try:
        total = int(await database.mongo_collection.count_documents(q))
    except Exception:
        logger.warning("traffic-requests total count failed", exc_info=True)
        total = 0

    if after_id and after_id.strip():
        try:
            oid = ObjectId(after_id.strip())
        except InvalidId as exc:
            raise HTTPException(status_code=400, detail="after_id must be a valid ObjectId hex") from exc
        q = {"$and": [*q["$and"], {"_id": {"$lt": oid}}]}

    cursor = database.mongo_collection.find(q).sort("_id", -1).limit(limit + 1)
    raw: list[dict[str, Any]] = []
    async for doc in cursor:
        raw.append(doc)

    has_more = len(raw) > limit
    page = raw[:limit]
    next_after_id = str(page[-1]["_id"]) if has_more and page else None

    items: list[dict[str, Any]] = []
    for doc in page:
        items.append(_traffic_item_from_doc(doc))

    out: dict[str, Any] = {
        "items": items,
        "has_more": has_more,
        "next_after_id": next_after_id,
        "hours": hours,
        "limit": limit,
        "total": total,
        "noise_filter": noise_filter,
    }
    if from_iso is not None:
        out["from"] = from_iso
    if to_iso is not None:
        out["to"] = to_iso
    return out


def _traffic_item_from_doc(doc: dict[str, Any]) -> dict[str, Any]:
    ts = doc.get("timestamp")
    ts_out = ts.isoformat() if hasattr(ts, "isoformat") else (str(ts) if ts is not None else None)
    url = doc.get("url") or ""
    src = _traffic_item_source(doc)
    status = doc.get("status")
    verdict = doc.get("verdict") or ""
    action = verdict
    if status == 503 and str(verdict).lower() == "allow":
        action = "refused by gateway guard (503)"
    return {
        "id": str(doc.get("_id", "")),
        "timestamp": ts_out,
        "user_id": src["user_id"],
        "client_ip": doc.get("client_ip"),
        "source_hostname": src["source_hostname"],
        "os_user": src["os_user"],
        "device_id": src["device_id"],
        "source_label": src["source_label"],
        "url": url,
        "destination": _destination_host_from_url(url),
        "action": action,
        "verdict": verdict,
        "final_score": doc.get("final_score"),
        "score": doc.get("final_score"),
        "reason": doc.get("reason"),
        "decided_by": doc.get("decided_by"),
        # W2-PF10 (finding 21): why a verdict the filter answered from its cache was cached.
        "cached_from": doc.get("cached_from") or None,
        "ai_used": bool(doc.get("ai_used")),
        "dup_count": doc.get("dup_count") or 1,
        "status": status,
        "response_flags": doc.get("response_flags"),
        "ja3_hash": doc.get("ja3_hash") or None,
    }


_TRAFFIC_CSV_CAP = 100_000


def _appliance_display_name() -> str:
    return (
        (getattr(config, "SWG_APPLIANCE_ID", None) or "").strip()
        or (os.getenv("SWG_APPLIANCE_NAME") or "").strip()
        or (os.getenv("HOSTNAME") or "").strip()
        or "appliance"
    )


@router.get("/traffic-requests/export")
async def dashboard_traffic_requests_export(
    hours: int = Query(24, ge=1, le=168),
    verdict: str | None = Query(None, description="allow | block | rbi | all"),
    channel: str | None = Query(None, description="web | email | api | all"),
    search: str | None = Query(None, description="Case-insensitive match on user, hostname, device, client_ip, or URL"),
    exclude_noise: bool = Query(False, description="Hide Docker bridge / lab automation traffic"),
    all_tenants: bool = Query(False),
    from_ts: Annotated[
        str | None, Query(alias="from", description="ISO-8601 range start (UTC); up to TRAFFIC_RETENTION_DAYS")
    ] = None,
    to_ts: Annotated[
        str | None, Query(alias="to", description="ISO-8601 range end (UTC); up to TRAFFIC_RETENTION_DAYS")
    ] = None,
    principal: Identity = Depends(require_role("soc_reader")),
):
    """Stream the whole filtered Activity range as CSV (cap 100,000 rows) with a UTC header.

    The header states the filters the file was built with, exactly (W2-PF10, finding 20): ``exclude_noise`` is
    the noise filter as applied, ``noise_filter`` says why (``off_for_search``: a search shows every match).
    F-054: when ``from``/``to`` are set, the header names that absolute range (timezone UTC).
    """
    if database.mongo_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")

    q, noise_filter, from_iso, to_iso = _traffic_query(
        principal, hours=hours, verdict=verdict, channel=channel, search=search,
        exclude_noise=exclude_noise, all_tenants=all_tenants, from_ts=from_ts, to_ts=to_ts,
        retention_days=await _activity_retention_days_if_ranged(from_ts, to_ts),
    )

    exported_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    appliance = _appliance_display_name()
    filter_bits = [
        f"hours={hours}",
        f"verdict={verdict or 'all'}",
        f"channel={channel or 'all'}",
        f"search={(search or '').strip()}",
        f"exclude_noise={noise_filter == 'applied'}",
        f"noise_filter={noise_filter}",
        f"timezone=UTC",
    ]
    if from_iso is not None:
        filter_bits.append(f"from={from_iso}")
    if to_iso is not None:
        filter_bits.append(f"to={to_iso}")
    match_total: int | None = None
    try:
        match_total = int(await database.mongo_collection.count_documents(q))
    except Exception:
        match_total = None
    will_truncate = match_total is not None and match_total > _TRAFFIC_CSV_CAP

    async def _gen():
        header = (
            f"# exported_at_utc={exported_at}; appliance={appliance}; filter={';'.join(filter_bits)}"
        )
        if will_truncate:
            header += f"; truncated=first {_TRAFFIC_CSV_CAP} rows of {match_total}"
        yield header + "\n"
        yield "timestamp,user_id,client_ip,source_hostname,os_user,destination,verdict,decided_by,ai_used,dup_count,reason,status,url,cached_from\n"
        count = 0
        cursor = database.mongo_collection.find(q).sort("_id", -1)
        async for doc in cursor:
            if count >= _TRAFFIC_CSV_CAP:
                break
            item = _traffic_item_from_doc(doc)
            row = [
                item.get("timestamp") or "",
                item.get("user_id") or "",
                item.get("client_ip") or "",
                item.get("source_hostname") or "",
                item.get("os_user") or "",
                item.get("destination") or "",
                item.get("verdict") or "",
                item.get("decided_by") or "",
                "true" if item.get("ai_used") else "false",
                str(item.get("dup_count") or 1),
                item.get("reason") or "",
                "" if item.get("status") is None else str(item.get("status")),
                item.get("url") or "",
                item.get("cached_from") or "",
            ]
            yield ",".join(_csv_escape(c) for c in row) + "\n"
            count += 1
        if will_truncate or count >= _TRAFFIC_CSV_CAP:
            total_s = match_total if match_total is not None else f">={count}"
            yield f"# truncated: first {_TRAFFIC_CSV_CAP} rows of {total_s}\n"

    headers = {"Content-Disposition": 'attachment; filename="activity-export.csv"'}
    if will_truncate:
        headers["X-SWG-Export-Truncated"] = "1"
        headers["X-SWG-Export-Truncated-Detail"] = f"first {_TRAFFIC_CSV_CAP} rows of {match_total}"
    return StreamingResponse(
        _gen(),
        media_type="text/csv; charset=utf-8",
        headers=headers,
    )


from .csv_safe import CSV_LEADING_JUNK as _CSV_LEADING_JUNK  # noqa: E402  (one rule for every export)


def _csv_escape(value: str) -> str:
    """CSV cell escape; neutralize spreadsheet formula injection on leading =+-@ / tab / CR.

    Decide after removing leading whitespace of any kind (ASCII/Unicode spaces, tabs,
    zero-width / BOM). If what remains is dangerous, prefix the whole cell with ``'``.
    """
    text = str(value).replace("\r", " ").replace("\n", " ")
    cleaned = _CSV_LEADING_JUNK.sub("", text)
    if cleaned and cleaned[0] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    if any(ch in text for ch in (',', '"', ' ')):
        return '"' + text.replace('"', '""') + '"'
    return text


@router.get("/top-blocked-domains")
async def dashboard_top_blocked_domains(
    hours: int = Query(24, ge=1, le=168),
    limit: int = Query(10, ge=1, le=50),
    sample_limit: int = Query(50000, ge=100, le=200000),
    all_tenants: bool = Query(False),
    principal: Identity = Depends(require_role("auditor")),
):
    """Top blocked destination hosts from Mongo ``requests`` (block* verdicts).

    W8C-3 / B14: one aggregate over the window, newest rows first, capped at ``sample_limit`` rows;
    ``window_complete`` says whether the cap cut the window. Each domain is split by the ``decided_by``
    stored on its rows (``not_recorded`` when a row has none): no other reason is claimed (R7 / R13).
    """
    if database.mongo_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")

    tenant_f = _mongo_tenant_filter(principal, all_tenants=all_tenants)
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    q: dict[str, Any] = {
        "timestamp": {"$gte": since},
        "verdict": {"$regex": "^block"},
    }
    q.update(tenant_f)

    url_str = {"$toString": {"$ifNull": ["$url", ""]}}
    origin = {
        "$ifNull": [
            {
                "$let": {
                    "vars": {"m": {"$regexFind": {"input": url_str, "regex": "^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*"}}},
                    "in": "$$m.match",
                }
            },
            url_str,
        ]
    }
    pipeline: list[dict[str, Any]] = [
        {"$match": q},
        {"$sort": {"timestamp": -1}},
        {"$limit": sample_limit},
        {
            "$facet": {
                "groups": [{"$group": {"_id": {"o": origin, "d": "$decided_by"}, "count": {"$sum": 1}}}],
                "scanned": [{"$count": "n"}],
            }
        },
    ]
    try:
        cursor = database.mongo_collection.aggregate(pipeline, maxTimeMS=int(_MONGO_METRICS_TIMEOUT_SEC * 1000))
        rows = await asyncio.wait_for(cursor.to_list(length=None), timeout=_MONGO_METRICS_TIMEOUT_SEC)
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=504, detail="MongoDB top blocked domains timed out") from exc
    except pymongo_errors.PyMongoError as exc:
        logger.warning("top-blocked-domains aggregation failed: %s", exc)
        raise HTTPException(status_code=503, detail="MongoDB aggregation failed") from exc

    facet = rows[0] if rows else {}
    scanned = int(((facet.get("scanned") or [{}])[0] or {}).get("n") or 0)
    counts: dict[str, int] = {}
    by_decided: dict[str, dict[str, int]] = {}
    for row in facet.get("groups") or []:
        rid = row.get("_id") or {}
        host = _destination_host_from_url(str(rid.get("o") or ""))
        if not host:
            continue
        n = int(row.get("count") or 0)
        decided = str(rid.get("d") or "").strip() or "not_recorded"
        counts[host] = counts.get(host, 0) + n
        per = by_decided.setdefault(host, {})
        per[decided] = per.get(decided, 0) + n

    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    return {
        "items": [
            {
                "domain": dom,
                "count": cnt,
                "by_decided_by": dict(sorted(by_decided[dom].items(), key=lambda kv: (-kv[1], kv[0]))),
            }
            for dom, cnt in ranked
        ],
        "hours": hours,
        "limit": limit,
        "sample_limit": sample_limit,
        "total_blocked_in_sample": sum(counts.values()),
        "rows_scanned": scanned,
        "window_complete": scanned < sample_limit,
        "order": "newest_first",
        "source": "database",
    }


def _traffic_user_id_expr() -> dict[str, Any]:
    """Mongo expression: normalized user_id; empty/missing → ``anonymous``."""
    return {
        "$let": {
            "vars": {"uid": {"$trim": {"input": {"$ifNull": ["$user_id", ""]}}}},
            "in": {"$cond": [{"$eq": ["$$uid", ""]}, "anonymous", "$$uid"]},
        }
    }


def _normalize_hour_utc(ts: datetime) -> datetime:
    """Normalize aggregation bucket timestamps to UTC-aware hour keys."""
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    else:
        ts = ts.astimezone(timezone.utc)
    return ts.replace(minute=0, second=0, microsecond=0)


def _fill_hourly_buckets(
    since: datetime,
    rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return UTC hour buckets from ``since`` through now, filling missing hours with zero."""
    counts: dict[datetime, int] = {}
    for row in rows:
        ts = row.get("_id")
        if isinstance(ts, datetime):
            counts[_normalize_hour_utc(ts)] = int(row.get("count") or 0)

    start = _normalize_hour_utc(since)
    end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    out: list[dict[str, Any]] = []
    cursor = start
    while cursor <= end:
        out.append({"hour": cursor.isoformat(), "count": counts.get(cursor, 0)})
        cursor += timedelta(hours=1)
    return out


@router.get("/traffic-summary")
async def dashboard_traffic_summary(
    hours: int = Query(24, ge=0, le=168),
    top_users: int = Query(10, ge=1, le=50),
    exclude_noise: bool = Query(False, description="Hide Docker bridge / lab automation traffic"),
    all_tenants: bool = Query(False),
    principal: Identity = Depends(require_role("auditor")),
):
    """Aggregate traffic volume, hourly buckets, and top users from Mongo ``requests``.

    ``hours=0`` is since-install / lifetime: total + unique users only (no hourly chart).
    """
    if database.mongo_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")

    tenant_f = _mongo_tenant_filter(principal, all_tenants=all_tenants)
    since_install = hours <= 0
    q: dict[str, Any] = {}
    since = datetime.now(timezone.utc)
    if not since_install:
        since = datetime.now(timezone.utc) - timedelta(hours=hours)
        q["timestamp"] = {"$gte": since}
    q.update(tenant_f)

    nf = _traffic_exclude_noise_filter(exclude_noise)
    if nf is not None:
        q.update(nf)

    user_expr = _traffic_user_id_expr()
    max_ms = int(_MONGO_METRICS_TIMEOUT_SEC * 1000)

    async def _agg(pipeline: list[dict[str, Any]]) -> list[dict[str, Any]]:
        cursor = database.mongo_collection.aggregate(pipeline, maxTimeMS=max_ms)
        return await cursor.to_list(length=None)

    try:
        if since_install:
            total_n, unique_raw, top_raw = await asyncio.wait_for(
                asyncio.gather(
                    database.mongo_collection.count_documents(q),
                    _agg([{"$match": q}, {"$group": {"_id": user_expr}}, {"$count": "unique_users"}]),
                    _agg(
                        [
                            {"$match": q},
                            {"$group": {"_id": user_expr, "count": {"$sum": 1}}},
                            {"$sort": {"count": -1, "_id": 1}},
                            {"$limit": top_users},
                        ]
                    ),
                ),
                timeout=_MONGO_METRICS_TIMEOUT_SEC,
            )
            hourly_raw: list[dict[str, Any]] = []
        else:
            total_n, hourly_raw, unique_raw, top_raw = await asyncio.wait_for(
                asyncio.gather(
                    database.mongo_collection.count_documents(q),
                    _agg(
                        [
                            {"$match": q},
                            {
                                "$group": {
                                    "_id": {
                                        "$dateTrunc": {"date": "$timestamp", "unit": "hour", "timezone": "UTC"}
                                    },
                                    "count": {"$sum": 1},
                                }
                            },
                            {"$sort": {"_id": 1}},
                        ]
                    ),
                    _agg([{"$match": q}, {"$group": {"_id": user_expr}}, {"$count": "unique_users"}]),
                    _agg(
                        [
                            {"$match": q},
                            {"$group": {"_id": user_expr, "count": {"$sum": 1}}},
                            {"$sort": {"count": -1, "_id": 1}},
                            {"$limit": top_users},
                        ]
                    ),
                ),
                timeout=_MONGO_METRICS_TIMEOUT_SEC,
            )
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=504, detail="MongoDB traffic summary timed out") from exc
    except pymongo_errors.PyMongoError as exc:
        logger.warning("traffic-summary aggregation failed: %s", exc)
        raise HTTPException(status_code=503, detail="MongoDB aggregation failed") from exc

    unique_users = int(unique_raw[0]["unique_users"]) if unique_raw else 0
    requests_per_hour = [] if since_install else _fill_hourly_buckets(since, hourly_raw)
    top = [
        {"user_id": str(row.get("_id") or "anonymous"), "requests": int(row.get("count") or 0)}
        for row in top_raw
    ]

    return {
        "window_hours": int(hours),
        "since_install": since_install,
        "total_requests": int(total_n),
        "unique_users": unique_users,
        "requests_per_hour": requests_per_hour,
        "top_users": top,
        "exclude_noise": exclude_noise,
    }


def _mongo_email_query(*, since: datetime, tenant_f: dict[str, Any]) -> dict[str, Any]:
    """Mongo filter for logged email-channel classify rows."""
    return {"timestamp": {"$gte": since}, "channel": "email", **tenant_f}


async def _read_email_bypass_status() -> dict[str, Any] | None:
    """Ingester fail-open circuit status from Redis (set by email ingester)."""
    if database.redis_client is None:
        return None
    try:
        raw = await redis_call(database.redis_client.get, "swg:email:bypass_status")
        if not raw:
            return None
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        logger.warning("Failed to read email bypass status", exc_info=True)
        return None


@router.get("/email-summary")
async def dashboard_email_summary(
    hours: int = Query(24, ge=1, le=168),
    top_domains: int = Query(10, ge=1, le=50),
    sample_limit: int = Query(5000, ge=100, le=20000),
    all_tenants: bool = Query(False),
    principal: Identity = Depends(require_role("auditor")),
):
    """Email URL classify volume, verdict mix, hourly buckets, and top blocked hosts."""
    if database.mongo_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")

    tenant_f = _mongo_tenant_filter(principal, all_tenants=all_tenants)
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    q = _mongo_email_query(since=since, tenant_f=tenant_f)
    max_ms = int(_MONGO_METRICS_TIMEOUT_SEC * 1000)

    async def _agg(pipeline: list[dict[str, Any]]) -> list[dict[str, Any]]:
        cursor = database.mongo_collection.aggregate(pipeline, maxTimeMS=max_ms)
        return await cursor.to_list(length=None)

    try:
        total_n, allow_n, block_n, rbi_n, hourly_raw, bypass = await asyncio.wait_for(
            asyncio.gather(
                database.mongo_collection.count_documents(q),
                database.mongo_collection.count_documents({**q, "verdict": "allow"}),
                database.mongo_collection.count_documents({**q, "verdict": {"$regex": "^block"}}),
                database.mongo_collection.count_documents({**q, "verdict": "rbi"}),
                _agg(
                    [
                        {"$match": q},
                        {
                            "$group": {
                                "_id": {"$dateTrunc": {"date": "$timestamp", "unit": "hour", "timezone": "UTC"}},
                                "count": {"$sum": 1},
                            }
                        },
                        {"$sort": {"_id": 1}},
                    ]
                ),
                _read_email_bypass_status(),
            ),
            timeout=_MONGO_METRICS_TIMEOUT_SEC,
        )
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=504, detail="MongoDB email summary timed out") from exc
    except pymongo_errors.PyMongoError as exc:
        logger.warning("email-summary aggregation failed: %s", exc)
        raise HTTPException(status_code=503, detail="MongoDB aggregation failed") from exc

    block_q = {**q, "verdict": {"$regex": "^block"}}
    domain_counts: dict[str, int] = {}
    cursor = database.mongo_collection.find(block_q, {"url": 1}).limit(sample_limit)
    async for doc in cursor:
        host = _destination_host_from_url(doc.get("url") or "")
        if host:
            domain_counts[host] = domain_counts.get(host, 0) + 1
    ranked = sorted(domain_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:top_domains]

    total_n = int(total_n)
    block_n = int(block_n)
    block_rate = (block_n / total_n * 100.0) if total_n else 0.0

    return {
        "window_hours": int(hours),
        "total_url_checks": total_n,
        "allow": int(allow_n),
        "block": block_n,
        "rbi": int(rbi_n),
        "block_rate_percent": round(block_rate, 2),
        "requests_per_hour": _fill_hourly_buckets(since, hourly_raw),
        "top_blocked_domains": [{"domain": dom, "count": cnt} for dom, cnt in ranked],
        "bypass": bypass,
        "sample_limit": sample_limit,
    }


# ---------- Health probes (Redis, Triton, Milvus, dependencies) ----------
async def _http_get(client: httpx.AsyncClient, url: str, *, ok_if_status_lt: int = 400) -> tuple[bool, str]:
    """GET ``url`` and return ``(healthy, message)`` for health-details probes."""
    try:
        r = await client.get(url, timeout=3.0)
        ok = r.status_code < ok_if_status_lt
        return ok, f"HTTP {r.status_code}" if not ok else "ok"
    except httpx.RequestError as exc:
        return False, str(exc)[:200]


_MILVUS_NOT_CONNECTED = "not connected yet (connects on the first grey-zone site)"


async def _milvus_healthy() -> tuple[bool, str]:
    """Milvus as the classify path sees it (W6F: never green where it is not installed).

    Reads ``classifier_ml`` itself: the ``classifier`` facade holds an import-time copy of
    ``milvus_collection`` (always None), which made every lazy box read "healthy".
    """
    from . import classifier_ml

    reason = classifier_ml.milvus_unavailable_reason()
    if reason == "not_installed":
        return False, "not installed in this profile"
    if reason is not None:
        return False, f"unavailable ({reason}): {classifier_ml.milvus_last_error() or 'connect failed'}"[:200]

    def _ping() -> tuple[bool, str]:
        """Blocking check that Milvus collection handle responds."""
        try:
            coll = classifier_ml.milvus_collection
            if coll is None:
                if config.LAZY_MILVUS_INIT:
                    # Review P3: installed but never loaded is not known good.
                    return False, _MILVUS_NOT_CONNECTED
                return False, "no_collection"
            _ = coll.num_entities
            return True, "ok"
        except Exception as exc:
            return False, str(exc)[:200]

    return await asyncio.to_thread(_ping)


def _swg_layout() -> str:
    """Appliance layout: ha | standard | lite (default ha for today's lab)."""
    return (os.getenv("SWG_LAYOUT") or "ha").strip().lower()


def _layout_has_ha_replicas() -> bool:
    """True when envoy-b / sidecar-b..d are expected to be up."""
    return _swg_layout() not in ("standard", "lite")


def _dashboard_sidecar_health_specs() -> list[tuple[str, str]]:
    """Return (output_key, health_url) for each sidecar replica in this layout."""
    defaults = {
        "sidecar-a": "http://sidecar-a:8000/health",
        "sidecar-b": "http://sidecar-b:8000/health",
        "sidecar-c": "http://sidecar-c:8000/health",
        "sidecar-d": "http://sidecar-d:8000/health",
    }
    env_map = {
        "sidecar-a": "DASHBOARD_SIDECAR_A_HEALTH",
        "sidecar-b": "DASHBOARD_SIDECAR_B_HEALTH",
        "sidecar-c": "DASHBOARD_SIDECAR_C_HEALTH",
        "sidecar-d": "DASHBOARD_SIDECAR_D_HEALTH",
    }
    keys = list(defaults)
    if not _layout_has_ha_replicas():
        keys = ["sidecar-a"]
    specs: list[tuple[str, str]] = []
    for key in keys:
        raw = os.getenv(env_map[key], defaults[key]).strip()
        url = raw if raw.startswith("http") else f"http://{raw}"
        specs.append((key, url))
    return specs


@router.get("/health-details")
async def dashboard_health_details(principal: Identity = Depends(require_role("auditor"))):
    """Dataplane ``edge_ready`` plus dependency probes (operator UI topology).

    Envoy health is HTTP GET ``{DASHBOARD_ENVOY_*_ADMIN}/ready`` (compose DNS).
    Distinct from ``GET /health``, which only checks Redis + Mongo (+ Triton).
    """
    void = principal  # reserved for future per-tenant health scoping
    _ = void

    envoy_a_base = os.getenv("DASHBOARD_ENVOY_A_ADMIN", "http://envoy-a:9901")
    envoy_b_base = os.getenv("DASHBOARD_ENVOY_B_ADMIN", "http://envoy-b:9901")

    out: dict[str, dict[str, Any]] = {}
    _refresh_filescan_module_gauge()

    async with httpx.AsyncClient(timeout=httpx.Timeout(4.0)) as client:
        ea_ok, _ = await _http_get(client, f"{envoy_a_base.rstrip('/')}/ready")
        out["envoy-a"] = {"healthy": ea_ok}

        eb_ok = False
        if _layout_has_ha_replicas():
            eb_ok, _ = await _http_get(client, f"{envoy_b_base.rstrip('/')}/ready")
            out["envoy-b"] = {"healthy": eb_ok}
        # F-017: single layouts omit envoy-b entirely (not emitted as not_configured).

        # F-083: HAProxy tile is HAProxy itself (internal :8404), not Envoy /ready.
        ha_ok, ha_msg = await _http_get(client, _haproxy_health_url())
        out["haproxy"] = {"healthy": ha_ok, "message": ha_msg if not ha_ok else "haproxy_health"}
        out["proxy"] = {
            "healthy": ea_ok or eb_ok,
            "message": "proxy_down" if not (ea_ok or eb_ok) else "envoy_ready",
        }

        for sidecar_key, sidecar_url in _dashboard_sidecar_health_specs():
            sc_ok, _ = await _http_get(client, sidecar_url)
            out[sidecar_key] = {"healthy": sc_ok}

        try:
            triton_base = config.TRITON_URL
            if not triton_base.startswith("http"):
                triton_base = f"http://{triton_base}"
            tr_ready = f"{triton_base.rstrip('/')}/v2/health/ready"
            tr_ok, tr_msg = await _http_get(client, tr_ready)
            out["triton"] = {"healthy": tr_ok, **({"message": tr_msg} if not tr_ok else {})}
        except (ValueError, TypeError) as exc:
            out["triton"] = {"healthy": False, "message": str(exc)[:200]}

    try:
        await asyncio.wait_for(database.redis_client.ping(), timeout=2.0)
        out["redis"] = {"healthy": True}
    except (RedisError, asyncio.TimeoutError, OSError) as exc:
        out["redis"] = {"healthy": False, "message": str(exc)[:200]}

    try:
        await asyncio.wait_for(database.mongo_client.admin.command("ping"), timeout=5.0)
        out["mongodb"] = {"healthy": True}
    except (pymongo_errors.PyMongoError, asyncio.TimeoutError, OSError) as exc:
        out["mongodb"] = {"healthy": False, "message": str(exc)[:200]}

    mv_ok, mv_msg = await _milvus_healthy()
    out["milvus"] = {"healthy": mv_ok, **({"message": mv_msg} if not mv_ok else {})}

    # ClamAV / Blocky are sensors — never gate GET /ready; report degraded status only.
    try:
        from .scan.clamd import ping_clamav

        clam_ok = await ping_clamav(timeout=2.0)
        out["clamav"] = {"healthy": clam_ok, **({} if clam_ok else {"message": "clamav_unavailable"})}
    except Exception as exc:
        out["clamav"] = {"healthy": False, "message": str(exc)[:200]}

    if not config.FF_DNS_BLOCKING_ENABLED:
        # S8: Blocky is not started while DNS blocking is off; do not probe (and do not zero the gauge).
        out["blocky"] = {"healthy": True, "message": "disabled (FF_DNS_BLOCKING_ENABLED=false)"}
    else:
        try:
            from .dns.blocky_client import ping_blocky

            blk_ok = await ping_blocky(timeout=2.0)
            out["blocky"] = {"healthy": blk_ok, **({} if blk_ok else {"message": "blocky_unavailable"})}
        except Exception as exc:
            out["blocky"] = {"healthy": False, "message": str(exc)[:200]}

    # Pomerium ZTNA — never gate GET /ready; report degraded status only.
    try:
        from .ztna.pomerium_client import ping_pomerium

        if config.FF_ZTNA_ENABLED:
            pom_ok = await ping_pomerium(timeout=2.0)
            out["pomerium"] = {
                "healthy": pom_ok,
                **({} if pom_ok else {"message": "pomerium_unavailable"}),
            }
        else:
            out["pomerium"] = {"healthy": True, "message": "ztna_disabled"}
    except Exception as exc:
        out["pomerium"] = {"healthy": False, "message": str(exc)[:200]}

    # OPA — never gate GET /ready; never publish :8181 on LAN.
    try:
        from .m3.opa_client import ping_opa

        if config.FF_OPA_ENABLED:
            opa_ok = await ping_opa(timeout=2.0)
            out["opa"] = {
                "healthy": opa_ok,
                **({} if opa_ok else {"message": "opa_unavailable"}),
            }
        else:
            out["opa"] = {"healthy": True, "message": "opa_disabled"}
    except Exception as exc:
        out["opa"] = {"healthy": False, "message": str(exc)[:200]}

    # W6F LABA-05: the Overview "internet" arch (healthy True / False; None while not known).
    try:
        from .upstream_probe import health_detail

        out["internet"] = health_detail()
    except Exception:
        logger.warning("internet health detail failed", exc_info=True)
        out["internet"] = {"healthy": None, "message": "check_stale"}

    return {**out, "endpoint_activity_trail": await _endpoint_activity_trail_health()}  # W7 AS-2 (end of file)


# HAProxy / first-hop probes can exceed 2s on cold starts; keep a tight bound for the BFF.
SYSTEM_HEALTH_HTTP_TIMEOUT = 3.0

swg_system_health_up = Gauge(
    "swg_system_health_up",
    "1 if last /api/dashboard/system-health probe considered the component healthy",
    ["component"],
)
swg_system_health_probe_latency_seconds = Gauge(
    "swg_system_health_probe_latency_seconds",
    "Wall time for the last probe (seconds)",
    ["component"],
)
# W2-J: gate ClamAVDown / AiClassificationDown when the module is not in this edition.
# livemax (not mostrecent): edition flags are the same on every live worker; a dead
# worker's stale 0/1 must not keep max() wrong. swg_ai_available uses mostrecent
# because it is a last-probe result, not a static edition bit.
# Set at import + lifespan + background so the first scrape never reads an unset default.
amastan_filescan_module_enabled = Gauge(
    "amastan_filescan_module_enabled",
    "1 when the filescan module is in the resolved edition/module set",
    multiprocess_mode="livemax",
)
amastan_ai_module_enabled = Gauge(
    "amastan_ai_module_enabled",
    "1 when an AI classification module (ai-edge / ai-heavy / ai) is in the edition",
    multiprocess_mode="livemax",
)
# Companion gauges for Admin UI cert honesty (days series stay on cert-rotator).
amastan_admin_ui_cert_auto_renewed = Gauge(
    "amastan_admin_ui_cert_auto_renewed",
    "1 when the Admin UI HTTPS leaf is rotator-issued (auto-renewed); 0 when imported/unknown",
    multiprocess_mode="livemax",
)
amastan_admin_ui_cert_lifetime_days = Gauge(
    "amastan_admin_ui_cert_lifetime_days",
    "Configured/observed lifetime days for the Admin UI HTTPS leaf",
    multiprocess_mode="livemax",
)


def _haproxy_health_url() -> str:
    """HAProxy's own HTTP health frontend (not the TCP :80 data plane)."""
    raw = (os.getenv("DASHBOARD_HAPROXY_HEALTH") or "http://haproxy:8404/").strip()
    url = raw if raw.startswith("http") else f"http://{raw}"
    return url if url.endswith("/") else f"{url}/"


class ModuleEditionError(RuntimeError):
    """Edition / module list could not be resolved cleanly."""


def _module_in_edition(mod_id: str) -> bool:
    """Return whether ``mod_id`` is on. Raises ModuleEditionError when resolution fails."""
    try:
        from .modules import module_enabled
        from .modules.registry_loader import registry_available

        if not registry_available():
            raise ModuleEditionError("module registry unavailable")
        return bool(module_enabled(mod_id))
    except ModuleEditionError:
        raise
    except Exception as exc:
        logger.warning("module_enabled(%s) failed during health probe", mod_id, exc_info=True)
        raise ModuleEditionError(str(exc) or "module resolution failed") from exc


def unknown_modules_in_settings() -> list[str]:
    """Names listed in SWG_MODULES_ENABLED that are not in the registry."""
    try:
        from .modules.registry_loader import enabled_ids_from_env, load_registry, registry_available

        explicit = enabled_ids_from_env()
        if not explicit or not registry_available():
            return []
        known = set(load_registry().keys()) | {"ai"}  # legacy alias
        return sorted(m for m in explicit if m not in known)
    except Exception:
        logger.warning("unknown module name check failed", exc_info=True)
        return []


def refresh_edition_module_gauges() -> None:
    """Export module-enabled gauges for Prom alerts (startup + background)."""
    try:
        filescan_on = bool(_module_in_edition("filescan"))
    except Exception:
        filescan_on = False
        logger.error("Failed to resolve filescan module for gauge", exc_info=True)
    try:
        ai_on = bool(_module_in_edition("ai"))
    except Exception:
        ai_on = False
        logger.error("Failed to resolve AI module for gauge", exc_info=True)
    try:
        amastan_filescan_module_enabled.set(1.0 if filescan_on else 0.0)
        amastan_ai_module_enabled.set(1.0 if ai_on else 0.0)
    except Exception:
        logger.error("Failed to set edition module gauges", exc_info=True)


def refresh_admin_ui_cert_gauges(
    *,
    auto_renewed: bool,
    lifetime_days: float,
) -> None:
    """Export Admin UI auto-renew / lifetime companions for Prom rules."""
    try:
        amastan_admin_ui_cert_auto_renewed.set(1.0 if auto_renewed else 0.0)
        life = float(lifetime_days)
        if life > 0:
            amastan_admin_ui_cert_lifetime_days.set(life)
    except Exception:
        logger.error("Failed to set Admin UI cert companion gauges", exc_info=True)


def _refresh_filescan_module_gauge() -> None:
    refresh_edition_module_gauges()


# Eager set so a first /metrics scrape never reads an unset default (0 from Gauge ctor
# without a write can still look "set" in multiproc; write explicitly now).
try:
    refresh_edition_module_gauges()
except Exception:
    amastan_filescan_module_enabled.set(0.0)
    amastan_ai_module_enabled.set(0.0)
# Fail closed: unknown Admin UI source → not auto-renewed until Certificates status says otherwise.
amastan_admin_ui_cert_auto_renewed.set(0.0)
amastan_admin_ui_cert_lifetime_days.set(397.0)


def _module_edition_probe(mod_id: str) -> tuple[str, str | None]:
    """Return ``("in"|"out"|"unknown", detail)``. ``not_in_edition`` only on a clean ``out``."""
    try:
        return ("in" if _module_in_edition(mod_id) else "out", None)
    except ModuleEditionError as exc:
        return ("unknown", str(exc) or "module resolution failed")
    except Exception as exc:
        return ("unknown", str(exc) or "module resolution failed")


def _not_in_edition_row(name: str, cid: str, *, group: str | None = None) -> dict[str, Any]:
    row: dict[str, Any] = {
        "name": name,
        "id": cid,
        "status": "not_in_edition",
        "latency_ms": 0.0,
        "detail": "Not in this edition",
        "honesty": "Module absent for this edition / SWG_MODULES_ENABLED — not a Problem.",
    }
    if group:
        row["group"] = group
    return row


def _unknown_edition_row(
    name: str, cid: str, *, reason: str, group: str | None = None
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "name": name,
        "id": cid,
        "status": "unknown",
        "latency_ms": 0.0,
        "detail": reason or "Could not resolve edition modules",
        "honesty": "Edition / module list could not be read — not marked absent.",
    }
    if group:
        row["group"] = group
    return row


def _edition_gated_row(
    name: str, cid: str, mod_id: str, *, group: str | None = None
) -> dict[str, Any] | None:
    """If the module is out/unknown, return the tile row; if in, return None (probe it)."""
    state, detail = _module_edition_probe(mod_id)
    if state == "out":
        return _not_in_edition_row(name, cid, group=group)
    if state == "unknown":
        return _unknown_edition_row(name, cid, reason=detail or "unknown", group=group)
    return None


async def _system_health_probe_http(
    client: httpx.AsyncClient, url: str, *, ok_if_status_lt: int = 400
) -> tuple[str, float]:
    """HTTP probe for system-health: returns ``(healthy|unhealthy, latency_ms)``."""
    t0 = time.perf_counter()
    try:
        r = await client.get(url, timeout=SYSTEM_HEALTH_HTTP_TIMEOUT)
        ms = (time.perf_counter() - t0) * 1000.0
        if r.status_code < ok_if_status_lt:
            return "healthy", ms
        return "unhealthy", ms
    except httpx.RequestError:
        return "unhealthy", (time.perf_counter() - t0) * 1000.0


async def _system_health_probe_loki(client: httpx.AsyncClient, url: str) -> tuple[str, float]:
    """Loki ``/ready`` may return 503 with a body while ingesters join; treat 200+ready body as healthy."""
    t0 = time.perf_counter()
    try:
        r = await client.get(url, timeout=SYSTEM_HEALTH_HTTP_TIMEOUT)
        ms = (time.perf_counter() - t0) * 1000.0
        if r.status_code == 200 and r.text.strip().lower() == "ready":
            return "healthy", ms
        return "unhealthy", ms
    except httpx.RequestError:
        return "unhealthy", (time.perf_counter() - t0) * 1000.0


_AUDIT_SIGNING_UNSIGNED = (
    "admin changes are still recorded, but not signed, so nobody can prove they were not edited afterwards."
)
_AUDIT_SIGNING_DETAIL = {
    "missing": "The signing key is missing: " + _AUDIT_SIGNING_UNSIGNED,
    "too_short": f"The signing key is shorter than {SIGNING_KEY_MIN_LENGTH} characters: " + _AUDIT_SIGNING_UNSIGNED,
}


def _audit_signing_row() -> dict[str, Any]:
    """W6-R (founder ruling 2026-12-20, L3141): "Admin trail signing" from the configured key only.

    Verify reads every trail row, too slow for this page, so it is not run here. Red (unhealthy) without
    a usable key, naming the case; never the key. No latency: nothing is probed. Never gates edge_ready.
    """
    row: dict[str, Any] = {"name": "Admin trail signing", "id": "audit_signing"}
    problem = signing_key_problem()
    if problem is None:
        return {**row, "status": "healthy", "detail": "Admin changes are signed."}
    return {**row, "status": "unhealthy", "reason": problem, "detail": _AUDIT_SIGNING_DETAIL[problem]}


def _record_system_health_metrics(component: str, status: str, latency_ms: float) -> None:
    """Update Prometheus gauges for the last system-health probe (best-effort).

    ``not_configured`` / idle optional sensors must not look like ``down`` (0.0).
    Use 1.0 only for healthy; leave gauge unset for not_configured; 0.0 for unhealthy.
    """
    try:
        st = (status or "").strip().lower()
        if st in ("not_configured", "not_in_edition", "starting"):
            # Do not paint absent/off modules (or one still starting) as Prometheus down —
            # omit up-series update.
            pass
        else:
            swg_system_health_up.labels(component).set(1.0 if st == "healthy" else 0.0)
        swg_system_health_probe_latency_seconds.labels(component).set(latency_ms / 1000.0)
    except Exception:
        logger.error("Failed to set system health gauge metrics", exc_info=True)


# W2-L gave the sign-in page 3 minutes of "identity service is starting" before it says failed
# (admin-ui AuthContext FAIL_AFTER_MS). The Health row uses the same window, counted from the
# start of this container: the stack starts Keycloak and the sidecar together.
KEYCLOAK_STARTING_SECONDS = 180.0


def _container_age_seconds(proc: str = "/proc") -> float | None:
    """Seconds since this container's first process started, or None when that cannot be read.

    The age of PID 1 (start time in /proc/1/stat, field 22, against /proc/uptime), not of this
    worker: a recycled gunicorn worker must not reopen the "starting" window.
    """
    try:
        with open(f"{proc}/1/stat", encoding="utf-8") as fh:
            # The process name (field 2) may hold spaces and parentheses: count after the last ")".
            after_name = fh.read().rsplit(")", 1)[1].split()
        with open(f"{proc}/uptime", encoding="utf-8") as fh:
            uptime = float(fh.read().split()[0])
        started = float(after_name[19]) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        return None
    age = uptime - started
    return age if age >= 0 else None


async def _keycloak_health_row(client: httpx.AsyncClient, url: str) -> dict[str, Any]:
    """The Keycloak row of system-health; it follows the single sign-on switch (W2-L).

    Off: no Keycloak container exists, by design. The row says so (``not_configured``), nothing is
    probed and nothing is written as down. On: ``healthy`` when it answers; ``starting`` when
    it does not answer during the first minutes of this container; ``unhealthy`` after that, or
    when the container's age cannot be read (a down Keycloak is never hidden by a doubt).
    """
    row: dict[str, Any] = {"name": "Keycloak", "id": "keycloak"}
    if not config.SWG_SSO_ENABLED:
        row.update(
            status="not_configured",
            latency_ms=0.0,
            detail="single sign-on is off",
            honesty=(
                "Single sign-on is off on this appliance, so no identity service runs: "
                "not a problem. Admins sign in with local appliance accounts."
            ),
        )
        _record_system_health_metrics("keycloak", "not_configured", 0.0)
        return row
    st, ms = await _system_health_probe_http(client, url, ok_if_status_lt=400)
    if st != "healthy":
        age = _container_age_seconds()
        if age is not None and age < KEYCLOAK_STARTING_SECONDS:
            st = "starting"
            row["detail"] = "the identity service is starting"
            row["honesty"] = (
                "Single sign-on is on and the identity service has not answered yet. "
                "Local sign-in works meanwhile. A problem is shown if it still does not "
                "answer 3 minutes after the appliance's services started."
            )
    row.update(status=st, latency_ms=round(ms, 2))
    _record_system_health_metrics("keycloak", st, ms)
    return row


async def _kerberos_windows_login_health_row() -> dict[str, Any]:
    """Windows-login / Kerberos sub-check (W5-SSO). Never green without spnego_probe success.

    Keycloak HTTP healthy alone must not imply Windows login ready (design §2.4 bans).
    Operator has not enabled Windows login yet → ``not_configured`` (not unhealthy).
    """
    row: dict[str, Any] = {"name": "Windows login (Kerberos)", "id": "kerberos"}
    if not config.SWG_SSO_ENABLED:
        row.update(
            status="not_configured",
            latency_ms=0.0,
            detail="single sign-on is off",
            honesty=(
                "Single sign-on is off, so Windows login (Kerberos) is not available. "
                "Not a problem: local appliance sign-in remains."
            ),
        )
        _record_system_health_metrics("kerberos", "not_configured", 0.0)
        return row
    try:
        from .admin_keycloak_kerberos import (
            _read_kerberos_config_meta,
            _read_kerberos_last_probe,
            windows_login_status,
        )
        from .identity.kerberos_keytab import read_keytab_meta

        meta = read_keytab_meta()
        try:
            last_probe = await _read_kerberos_last_probe()
        except Exception:
            last_probe = None
        try:
            config_meta = await _read_kerberos_config_meta()
        except Exception:
            config_meta = None
        enabled = bool(meta.present) or bool(config_meta and config_meta.get("configured"))
        if not enabled:
            row.update(
                status="not_configured",
                latency_ms=0.0,
                detail="windows_login_not_enabled",
                windows_login_status="not_working",
                honesty=(
                    "Windows login is optional. Upload an IdP keytab and complete a Negotiate "
                    "probe before it shows as working. Web rules still apply to everyone."
                ),
            )
            _record_system_health_metrics("kerberos", "not_configured", 0.0)
            return row
        status_name = windows_login_status(
            sso_enabled=True,
            keytab_present=bool(meta.present),
            config_present=bool(config_meta and config_meta.get("configured")),
            last_probe=last_probe,
        )
        if meta.present and meta.custody_ok is not True:
            # Wrong mode or group, or readable by everyone: the key is exposed. Never OK, even
            # when the last Negotiate probe worked.
            reason = meta.custody_detail or "custody_not_checked"
            row.update(
                status="unhealthy",
                latency_ms=0.0,
                detail=f"keytab_custody_fault: {reason}",
                windows_login_status="not_working",
                custody_ok=False,
                custody_detail=reason,
                honesty=(
                    "The Windows login key file (keytab) is not stored safely: it must be mode 0640, "
                    "owned by the Kerberos group and never readable by everyone. Upload the keytab "
                    "again in Windows login settings to restore its permissions. "
                    "Web rules still apply to everyone."
                ),
            )
            _record_system_health_metrics("kerberos", "unhealthy", 0.0)
            return row
        if status_name == "working":
            st = "healthy"
            detail = "spnego_probe ok"
        else:
            st = "unhealthy"
            if not meta.present:
                detail = "keytab_missing"
            elif not (config_meta and config_meta.get("configured")):
                detail = "kerberos_config_missing"
            else:
                detail = "spnego_not_verified"
        row.update(
            status=st,
            latency_ms=0.0,
            detail=detail,
            windows_login_status=status_name,
            honesty=(
                "Windows login is ready only after a real Negotiate probe succeeds. "
                "Keycloak healthy or LDAP password login alone is not enough. "
                "Web rules still apply to everyone."
            ),
        )
        _record_system_health_metrics("kerberos", st, 0.0)
        return row
    except Exception:
        logger.warning("Kerberos system-health row failed", exc_info=True)
        # Fail closed to not_configured when we cannot read state (do not paint Keycloak as down).
        row.update(status="not_configured", latency_ms=0.0, detail="probe_error")
        _record_system_health_metrics("kerberos", "not_configured", 0.0)
        return row


def _cert_rotator_health_url() -> str:
    """Compose-network cert-rotator ``/healthz`` (not host loopback ``:9099``)."""
    raw = (
        os.getenv("DASHBOARD_CERT_ROTATOR_HEALTH")
        or os.getenv("SWG_CERT_ROTATOR_URL")
        or "http://cert-rotator:9099"
    ).strip()
    base = raw if raw.startswith("http") else f"http://{raw}"
    base = base.rstrip("/")
    if base.endswith("/healthz"):
        return base
    return f"{base}/healthz"


async def _system_health_probe_goblin_hop() -> tuple[str, float, str]:
    """Probe Goblin hop /v1/images via configured engine client."""
    t0 = time.perf_counter()
    try:
        ok = await rbi_engine.available()
        ms = (time.perf_counter() - t0) * 1000.0
        if ok:
            return "healthy", ms, "hop_images"
        return "unhealthy", ms, "hop_unavailable"
    except Exception:
        logger.warning("Goblin hop system-health probe failed", exc_info=True)
        return "unhealthy", (time.perf_counter() - t0) * 1000.0, "probe_error"


async def _system_health_probe_host_agent() -> tuple[str, float, str]:
    """Existing host-agent UDS client. Unhealthy never raises."""
    try:
        return await probe_host_agent_health(timeout=SYSTEM_HEALTH_HTTP_TIMEOUT)
    except Exception:
        logger.warning("Host agent system-health probe crashed", exc_info=True)
        return "unhealthy", 0.0, "probe_error"


async def _append_optional_sensor_components(
    components: list[dict[str, Any]],
    client: httpx.AsyncClient,
    *,
    dlp_worker_url: str,
    dlp_engine_url: str,
    rspamd_url: str,
    urlvet_url: str,
) -> None:
    """Optional sensor cards — FF/pack gated; never affect /ready or edge_ready."""

    async def _ff_gated(
        *,
        name: str,
        cid: str,
        enabled: bool,
        off_detail: str,
        ping,
    ) -> None:
        if not enabled:
            components.append(
                {
                    "name": name,
                    "id": cid,
                    "status": "not_configured",
                    "latency_ms": 0.0,
                    "group": "sensor",
                    "detail": off_detail,
                    "honesty": "Optional sensor — off does not mean unprotected estate; /ready independent.",
                }
            )
            _record_system_health_metrics(cid, "not_configured", 0.0)
            return
        t0 = time.perf_counter()
        try:
            ok = await ping(timeout=2.0)
            st = "healthy" if ok else "unhealthy"
            detail = "reachable" if ok else f"{cid}_unavailable"
        except Exception as exc:
            st = "unhealthy"
            detail = str(exc)[:160]
        ms = (time.perf_counter() - t0) * 1000.0
        components.append(
            {
                "name": name,
                "id": cid,
                "status": st,
                "latency_ms": round(ms, 2),
                "group": "sensor",
                "detail": detail,
                "honesty": "Optional sensor — unhealthy here does not fail /ready.",
            }
        )
        _record_system_health_metrics(cid, st, ms)

    try:
        from .scan.clamd import ping_clamav

        gated = _edition_gated_row("ClamAV", "clamav", "filescan", group="sensor")
        if gated is not None:
            components.append(gated)
            _record_system_health_metrics("clamav", gated["status"], 0.0)
        else:
            await _ff_gated(
                name="ClamAV",
                cid="clamav",
                enabled=await _scan_runtime_enabled(),
                off_detail="File scanning is switched off",
                ping=ping_clamav,
            )
    except Exception:
        components.append(
            {
                "name": "ClamAV",
                "id": "clamav",
                "status": "not_configured",
                "latency_ms": 0.0,
                "group": "sensor",
                "detail": "probe_unavailable",
            }
        )

    try:
        from .dns.blocky_client import ping_blocky

        await _ff_gated(
            name="Blocky DNS",
            cid="blocky",
            enabled=bool(config.FF_DNS_BLOCKING_ENABLED),
            off_detail="FF_DNS_BLOCKING_ENABLED is false — Policies blocklist is separate",
            ping=ping_blocky,
        )
    except Exception:
        components.append(
            {
                "name": "Blocky DNS",
                "id": "blocky",
                "status": "not_configured",
                "latency_ms": 0.0,
                "group": "sensor",
                "detail": "probe_unavailable",
                "honesty": "DNS denylist ≠ Policies blocklist; lists do not sync.",
            }
        )

    try:
        from .m3.opa_client import ping_opa

        await _ff_gated(
            name="OPA",
            cid="opa",
            enabled=bool(config.FF_OPA_ENABLED),
            off_detail="FF_OPA_ENABLED is false",
            ping=ping_opa,
        )
    except Exception:
        components.append(
            {
                "name": "OPA",
                "id": "opa",
                "status": "not_configured",
                "latency_ms": 0.0,
                "group": "sensor",
                "detail": "probe_unavailable",
            }
        )

    try:
        from .ztna.pomerium_client import ping_pomerium

        await _ff_gated(
            name="Pomerium",
            cid="pomerium",
            enabled=bool(config.FF_ZTNA_ENABLED),
            off_detail="FF_ZTNA_ENABLED is false",
            ping=ping_pomerium,
        )
    except Exception:
        components.append(
            {
                "name": "Pomerium",
                "id": "pomerium",
                "status": "not_configured",
                "latency_ms": 0.0,
                "group": "sensor",
                "detail": "probe_unavailable",
            }
        )

    # DLP worker — Phase A when DLP on + external worker; still optional for /ready.
    dlp_worker_gated = _edition_gated_row("DLP worker", "dlp_worker", "dlp", group="sensor")
    dlp_engine_gated = _edition_gated_row("DLP engine", "dlp_engine", "dlp", group="sensor")
    if dlp_worker_gated is not None:
        components.append(dlp_worker_gated)
        _record_system_health_metrics("dlp_worker", dlp_worker_gated["status"], 0.0)
        components.append(dlp_engine_gated or _unknown_edition_row(
            "DLP engine", "dlp_engine", reason="module resolution failed", group="sensor"
        ))
        _record_system_health_metrics(
            "dlp_engine", (dlp_engine_gated or {"status": "unknown"})["status"], 0.0
        )
    elif not config.DLP_ENABLED or not config.DLP_WORKER_EXTERNAL:
        components.append(
            {
                "name": "DLP worker",
                "id": "dlp_worker",
                "status": "not_configured",
                "latency_ms": 0.0,
                "group": "sensor",
                "detail": (
                    "DLP_ENABLED off"
                    if not config.DLP_ENABLED
                    else "DLP_WORKER_EXTERNAL is false — in-process tap path"
                ),
                "honesty": "Optional Phase A worker — detect-and-alert only; does not gate /ready.",
            }
        )
        _record_system_health_metrics("dlp_worker", "not_configured", 0.0)
        # Engine still reported below when module is present.
        if not config.DLP_ENGINE_CLASSIFY:
            eng_st, eng_ms = await _system_health_probe_http(client, dlp_engine_url, ok_if_status_lt=400)
            status = "not_configured" if eng_st == "healthy" else eng_st
            components.append(
                {
                    "name": "DLP engine",
                    "id": "dlp_engine",
                    "status": status,
                    "latency_ms": round(eng_ms, 2),
                    "group": "sensor",
                    "detail": "DLP_ENGINE_CLASSIFY=0 hold — detect-and-alert only",
                    "honesty": "Internal API may be up; classify steal remains off by default.",
                }
            )
            _record_system_health_metrics("dlp_engine", status, eng_ms)
        else:
            eng_st, eng_ms = await _system_health_probe_http(client, dlp_engine_url, ok_if_status_lt=400)
            components.append(
                {
                    "name": "DLP engine",
                    "id": "dlp_engine",
                    "status": eng_st,
                    "latency_ms": round(eng_ms, 2),
                    "group": "sensor",
                    "detail": "classify_enabled",
                    "honesty": "Named-buyer classify path — detect-and-alert; does not gate /ready.",
                }
            )
            _record_system_health_metrics("dlp_engine", eng_st, eng_ms)
    else:
        st, ms = await _system_health_probe_http(client, dlp_worker_url, ok_if_status_lt=400)
        components.append(
            {
                "name": "DLP worker",
                "id": "dlp_worker",
                "status": st,
                "latency_ms": round(ms, 2),
                "group": "sensor",
                "detail": "tap_stream detect_and_alert",
                "honesty": "Phase A worker — detect-and-alert; does not gate /ready.",
            }
        )
        _record_system_health_metrics("dlp_worker", st, ms)
        if not config.DLP_ENGINE_CLASSIFY:
            eng_st, eng_ms = await _system_health_probe_http(client, dlp_engine_url, ok_if_status_lt=400)
            status = "not_configured" if eng_st == "healthy" else eng_st
            components.append(
                {
                    "name": "DLP engine",
                    "id": "dlp_engine",
                    "status": status,
                    "latency_ms": round(eng_ms, 2),
                    "group": "sensor",
                    "detail": "DLP_ENGINE_CLASSIFY=0 hold — detect-and-alert only",
                    "honesty": "Internal API may be up; classify steal remains off by default.",
                }
            )
            _record_system_health_metrics("dlp_engine", status, eng_ms)
        else:
            eng_st, eng_ms = await _system_health_probe_http(client, dlp_engine_url, ok_if_status_lt=400)
            components.append(
                {
                    "name": "DLP engine",
                    "id": "dlp_engine",
                    "status": eng_st,
                    "latency_ms": round(eng_ms, 2),
                    "group": "sensor",
                    "detail": "classify_enabled",
                    "honesty": "Named-buyer classify path — detect-and-alert; does not gate /ready.",
                }
            )
            _record_system_health_metrics("dlp_engine", eng_st, eng_ms)

    # Optional pack profiles — not_configured unless pack FF on.
    if not config.FF_MAIL_PACK:
        components.append(
            {
                "name": "Rspamd pack",
                "id": "rspamd",
                "status": "not_configured",
                "latency_ms": 0.0,
                "group": "sensor",
                "detail": "FF_MAIL_PACK is false — not on-box mail",
                "honesty": "Optional pack — thin email classify remains default path.",
            }
        )
        _record_system_health_metrics("rspamd", "not_configured", 0.0)
    else:
        st, ms = await _system_health_probe_http(client, rspamd_url, ok_if_status_lt=400)
        components.append(
            {
                "name": "Rspamd pack",
                "id": "rspamd",
                "status": st,
                "latency_ms": round(ms, 2),
                "group": "sensor",
                "detail": "mail_pack",
                "honesty": "Optional pack — not a mail gateway; /ready independent.",
            }
        )
        _record_system_health_metrics("rspamd", st, ms)

    if not config.FF_URLVET_PACK:
        components.append(
            {
                "name": "url.vet pack",
                "id": "urlvet",
                "status": "not_configured",
                "latency_ms": 0.0,
                "group": "sensor",
                "detail": "FF_URLVET_PACK is false — local intel default",
                "honesty": "Optional pack — not Safe Browsing; not every risky browse.",
            }
        )
        _record_system_health_metrics("urlvet", "not_configured", 0.0)
    else:
        st, ms = await _system_health_probe_http(client, urlvet_url, ok_if_status_lt=400)
        components.append(
            {
                "name": "url.vet pack",
                "id": "urlvet",
                "status": st,
                "latency_ms": round(ms, 2),
                "group": "sensor",
                "detail": "urlvet_pack",
                "honesty": "Optional pack — not Safe Browsing; /ready independent.",
            }
        )
        _record_system_health_metrics("urlvet", st, ms)


@router.get("/disk-usage")
async def dashboard_disk_usage(principal: Identity = Depends(require_role("auditor"))):
    """W4-HW-d: the appliance's volumes and what fills them, with 80/90 alerts.

    Measured on the host by amastan-agent; 503 (never a container figure) when it cannot answer.
    """
    _ = principal
    from .disk_usage import DiskUsageUnavailable, fetch_disk_usage

    try:
        return await fetch_disk_usage()
    except DiskUsageUnavailable as exc:
        raise HTTPException(status_code=503, detail=f"disk usage not measured: {exc}") from exc


@router.post("/disk-grow")
async def dashboard_disk_grow(principal: Identity = Depends(require_role("superadmin"))):
    """W4-HW-d Health action: Use new disk space (amastan-priv grow-root via host-agent). Superadmin only.

    The agent starts the grow in the background (202); its result shows in GET /disk-usage ``grow``.
    """
    _ = principal
    try:
        data = await host_agent_request("POST", "/v1/priv/grow-root", timeout=20.0)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 409:
            raise HTTPException(status_code=409, detail="a grow is already running") from exc
        raise HTTPException(status_code=503, detail=f"grow-root unavailable: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 — surface host-agent absence honestly
        raise HTTPException(status_code=503, detail=f"grow-root unavailable: {exc}") from exc
    return data if isinstance(data, dict) else {"ok": True, "result": data}


@stale_read.system_health_route(router, "/system-health")  # LABA-04: readable in a store outage
async def dashboard_system_health(principal: Identity = Depends(get_admin_identity)):
    """Operator ``edge_ready`` board (valid session only — no extra RBAC).

    Probes Envoy admin ``/ready`` on the compose network
    (``DASHBOARD_ENVOY_A_ADMIN`` / ``DASHBOARD_ENVOY_B_ADMIN``, default
    ``http://envoy-a:9901`` / ``http://envoy-b:9901``). HAProxy is probed on its
    own health frontend (``DASHBOARD_HAPROXY_HEALTH``, default ``http://haproxy:8404/``).
    Also probes compose-network extras: cert-rotator ``/healthz``, rbi DNS
    (not host ``.79:4443``), host-agent UDS, Grafana, Alertmanager, and optional
    sensors (clamav/blocky/opa/pomerium/dlp/rspamd/urlvet) with ``not_configured``
    when FF/pack off, or ``not_in_edition`` when the module is absent. Optional
    sensors never gate ``/ready`` or ``edge_ready``.
    Keycloak follows the single sign-on switch: ``not_configured`` and not probed when it is
    off, ``starting`` during the first minutes when it is on (``_keycloak_health_row``).
    Distinct from ``GET /health`` (Redis + Mongo + Triton process deps only).
    """
    void = principal
    _ = void
    _refresh_filescan_module_gauge()

    envoy_a_base = os.getenv("DASHBOARD_ENVOY_A_ADMIN", "http://envoy-a:9901")
    envoy_b_base = os.getenv("DASHBOARD_ENVOY_B_ADMIN", "http://envoy-b:9901")

    triton_base = config.TRITON_URL
    if not str(triton_base).startswith("http"):
        triton_base = f"http://{triton_base}"
    triton_ready = f"{str(triton_base).rstrip('/')}/v2/health/ready"

    prometheus_url = os.getenv("DASHBOARD_PROMETHEUS_HEALTH", "http://prometheus:9090/-/healthy")
    loki_base = (config.LOKI_URL or "http://loki:3100").rstrip("/")
    if not loki_base.startswith("http"):
        loki_base = f"http://{loki_base}"
    loki_ready = f"{loki_base}/ready"
    keycloak_url = os.getenv("DASHBOARD_KEYCLOAK_HEALTH", "http://keycloak:8080/realms/master")
    grafana_url = os.getenv(
        "DASHBOARD_GRAFANA_HEALTH", "http://grafana_ha:3000/api/health"
    )
    alertmanager_url = os.getenv(
        "DASHBOARD_ALERTMANAGER_HEALTH", "http://alertmanager:9093/-/healthy"
    )
    dlp_worker_url = os.getenv("DASHBOARD_DLP_WORKER_HEALTH", "http://dlp-worker:8000/ready")
    dlp_engine_url = os.getenv("DASHBOARD_DLP_ENGINE_HEALTH", "http://dlp-engine:8000/ready")
    rspamd_url = os.getenv("DASHBOARD_RSPAMD_HEALTH", "http://rspamd-pack:11334/ping")
    urlvet_url = os.getenv("DASHBOARD_URLVET_HEALTH", "http://urlvet-pack:8080/health")

    components: list[dict[str, Any]] = []
    checked_at = datetime.now(timezone.utc).isoformat()

    async with httpx.AsyncClient(timeout=httpx.Timeout(SYSTEM_HEALTH_HTTP_TIMEOUT)) as client:
        ea_st, ea_ms = await _system_health_probe_http(
            client, f"{envoy_a_base.rstrip('/')}/ready", ok_if_status_lt=400
        )
        if _layout_has_ha_replicas():
            eb_st, eb_ms = await _system_health_probe_http(
                client, f"{envoy_b_base.rstrip('/')}/ready", ok_if_status_lt=400
            )
        else:
            # F-017: single-box packs do not emit, probe, or count envoy_b.
            eb_st, eb_ms = "not_configured", 0.0

        ha_st, ha_ms = await _system_health_probe_http(
            client, _haproxy_health_url(), ok_if_status_lt=400
        )
        components.append(
            {
                "name": "HAProxy",
                "id": "haproxy",
                "status": ha_st,
                "latency_ms": round(ha_ms, 2),
                "detail": "haproxy_health",
            }
        )
        _record_system_health_metrics("haproxy", ha_st, ha_ms)

        envoy_up = ea_st == "healthy" or (
            _layout_has_ha_replicas() and eb_st == "healthy"
        )
        proxy_st = "healthy" if envoy_up else "proxy_down"
        components.append(
            {
                "name": "Proxy (Envoy)",
                "id": "proxy",
                "status": proxy_st,
                "latency_ms": round(
                    ea_ms
                    if not _layout_has_ha_replicas()
                    else (min(ea_ms, eb_ms) if envoy_up else max(ea_ms, eb_ms)),
                    2,
                ),
                "detail": "envoy_ready" if envoy_up else "proxy_down",
            }
        )
        _record_system_health_metrics("proxy", "healthy" if envoy_up else "unhealthy", ea_ms)

        components.append(
            {"name": "Envoy A", "id": "envoy_a", "status": ea_st, "latency_ms": round(ea_ms, 2)}
        )
        _record_system_health_metrics("envoy_a", ea_st, ea_ms)
        if _layout_has_ha_replicas():
            components.append(
                {"name": "Envoy B", "id": "envoy_b", "status": eb_st, "latency_ms": round(eb_ms, 2)}
            )
            _record_system_health_metrics("envoy_b", eb_st, eb_ms)

        http_specs: list[tuple[str, str, str, int]] = []
        for sidecar_key, sidecar_url in _dashboard_sidecar_health_specs():
            suffix = sidecar_key.rsplit("-", 1)[-1]
            http_specs.append((f"Sidecar {suffix.upper()}", f"sidecar_{suffix}", sidecar_url, 400))
        http_specs.extend(
            [
                ("Triton", "triton", triton_ready, 400),
                ("Prometheus", "prometheus", prometheus_url, 400),
                ("Loki", "loki", loki_ready, 400),
                ("Keycloak", "keycloak", keycloak_url, 400),
            ]
        )

        for name, cid, url, ok_lt in http_specs:
            if cid == "triton":
                gated = _edition_gated_row(name, cid, "ai-edge")
                if gated is not None:
                    components.append(gated)
                    _record_system_health_metrics(cid, gated["status"], 0.0)
                    continue
            if cid == "loki":
                # F-096: Loki follows obs_full, not the HA layout. Absent → not_in_edition.
                gated = _edition_gated_row(name, cid, "obs_full") or await _own_monitoring_row(name, cid, client, url)
                if gated is not None:
                    components.append(gated)
                    _record_system_health_metrics(cid, gated["status"], 0.0)
                    continue
                st, ms = await _system_health_probe_loki(client, url)
                row = {"name": name, "id": cid, "status": st, "latency_ms": round(ms, 2)}
                components.append(row)
                _record_system_health_metrics(cid, st, ms)
                continue
            if cid == "keycloak":
                components.append(await _keycloak_health_row(client, url))
                # W5-SSO round 2: kerberos row only when SSO is on (SSO off = programme surface).
                if config.SWG_SSO_ENABLED:  # LABA-10 / LABA-11: Kerberos follows Keycloak; company directory row
                    components.extend(await _w6f_identity_rows(await _kerberos_windows_login_health_row(), components[-1]))
                continue
            st, ms = await _system_health_probe_http(client, url, ok_if_status_lt=ok_lt)
            st, detail = await _ai_checks_row_state(client, cid, st)  # W6F-AI-WEIGHTS (end of file)
            row = {"name": name, "id": cid, "status": st, "latency_ms": round(ms, 2)}
            if detail:
                row["detail"] = detail
            components.append(row)
            _record_system_health_metrics(cid, st, ms)

        try:
            cr_st, cr_ms = await _system_health_probe_http(client, _cert_rotator_health_url())
        except Exception:
            logger.warning("Cert-rotator system-health probe crashed", exc_info=True)
            cr_st, cr_ms = "unhealthy", 0.0
        components.append(
            {
                "name": "Cert rotator",
                "id": "cert_rotator",
                "status": cr_st,
                "latency_ms": round(cr_ms, 2),
                "detail": "healthz",
            }
        )
        _record_system_health_metrics("cert_rotator", cr_st, cr_ms)

        try:
            k_st, k_ms, k_detail = await _system_health_probe_goblin_hop()
        except Exception:
            logger.warning("Goblin hop system-health probe crashed", exc_info=True)
            k_st, k_ms, k_detail = "unhealthy", 0.0, "probe_error"
        components.append(
            {
                "name": "Goblin hop",
                "id": "goblin_hop",
                "status": k_st,
                "latency_ms": round(k_ms, 2),
                "detail": k_detail,
            }
        )
        _record_system_health_metrics("goblin_hop", k_st, k_ms)

        try:
            hag_st, hag_ms, hag_detail = await _system_health_probe_host_agent()
        except Exception:
            logger.warning("Host-agent system-health probe crashed", exc_info=True)
            hag_st, hag_ms, hag_detail = "unhealthy", 0.0, "probe_error"
        components.append(
            {
                "name": "Host agent",
                "id": "host_agent",
                "status": hag_st,
                "latency_ms": round(hag_ms, 2),
                "detail": hag_detail,
                "group": "core",
            }
        )
        _record_system_health_metrics("host_agent", hag_st, hag_ms)

        # Ops Tools — never gate /ready. Grafana is ha-only on lite.
        for name, cid, url, honesty in (
            (
                "Grafana",
                "grafana",
                grafana_url,
                "Ops Tools console — not required for /ready or browse path.",
            ),
            (
                "Alertmanager",
                "alertmanager",
                alertmanager_url,
                "Ops Tools alerting — not required for /ready or browse path.",
            ),
        ):
            if cid == "grafana" and _swg_layout() == "lite":
                # W6F-LABA-ALERTS (LABA-18): plain words on a Community box ("off on lite" was jargon).
                row = _not_in_edition_row(name, cid, group="ops")
                row["honesty"] = _GRAFANA_NOT_IN_EDITION_HONESTY
                components.append(row)
                continue
            if cid == "grafana" and (off := await _own_monitoring_row(name, cid, client, url, group="ops")):
                components.append(off)  # W9-6: "Use my monitoring" (helpers at the end of this file)
                continue
            st, ms = await _system_health_probe_http(client, url, ok_if_status_lt=400)
            components.append(
                {
                    "name": name,
                    "id": cid,
                    "status": st,
                    "latency_ms": round(ms, 2),
                    "group": "ops",
                    "honesty": honesty,
                    "detail": "ops_tools",
                }
            )
            _record_system_health_metrics(cid, st, ms)

        # Optional sensors — not_configured when FF/pack off; never gate /ready.
        try:
            await _append_optional_sensor_components(
                components,
                client,
                dlp_worker_url=dlp_worker_url,
                dlp_engine_url=dlp_engine_url,
                rspamd_url=rspamd_url,
                urlvet_url=urlvet_url,
            )
        except Exception:
            logger.warning("Optional sensor system-health append crashed", exc_info=True)
            components.append(
                {
                    "name": "Optional sensors",
                    "id": "optional_sensors",
                    "status": "unhealthy",
                    "latency_ms": 0.0,
                    "group": "sensor",
                    "detail": "probe_error",
                    "honesty": "Sensor probe crash — does not fail /ready or edge_ready.",
                }
            )

    t0 = time.perf_counter()
    try:
        await asyncio.wait_for(database.redis_client.ping(), timeout=2.0)
        r_ms = (time.perf_counter() - t0) * 1000.0
        rst = "healthy"
    except (RedisError, asyncio.TimeoutError, OSError):
        r_ms = (time.perf_counter() - t0) * 1000.0
        rst = "unhealthy"
    components.append({"name": "Redis", "id": "redis", "status": rst, "latency_ms": round(r_ms, 2)})
    _record_system_health_metrics("redis", rst, r_ms)

    t0 = time.perf_counter()
    try:
        await asyncio.wait_for(database.mongo_client.admin.command("ping"), timeout=5.0)
        m_ms = (time.perf_counter() - t0) * 1000.0
        mst = "healthy"
    except (pymongo_errors.PyMongoError, asyncio.TimeoutError, OSError):
        m_ms = (time.perf_counter() - t0) * 1000.0
        mst = "unhealthy"
    components.append({"name": "MongoDB", "id": "mongodb", "status": mst, "latency_ms": round(m_ms, 2)})
    _record_system_health_metrics("mongodb", mst, m_ms)

    t0 = time.perf_counter()
    # W6F: Milvus ships with ai-heavy (compose profile mod-ai-heavy), not ai-edge: Community has
    # ai-edge on and no milvus container (lab1 showed "Milvus healthy 0.09 ms").
    milvus_gated = _edition_gated_row("Milvus", "milvus", "ai-heavy")
    if milvus_gated is not None:
        if milvus_gated["status"] == "not_in_edition":
            milvus_gated["detail"] = "Not installed in this profile"
        components.append(milvus_gated)
        _record_system_health_metrics("milvus", milvus_gated["status"], 0.0)
    else:
        mv_ok, mv_msg = await _milvus_healthy()
        mv_ms = (time.perf_counter() - t0) * 1000.0
        mv_st = "healthy" if mv_ok else ("unknown" if mv_msg == _MILVUS_NOT_CONNECTED else "unhealthy")
        mv_row = {"name": "Milvus", "id": "milvus", "status": mv_st, "latency_ms": round(mv_ms, 2)}
        if not mv_ok:
            mv_row["detail"] = mv_msg
        components.append(mv_row)
        _record_system_health_metrics("milvus", mv_st, mv_ms)

    components.extend([_audit_signing_row(), await _siem_export_path_health(), *(await _alerts_notify_path_rows()), await _endpoint_activity_health_row()])  # W7 rule 7 (end of file)
    # W6F LABA-05: "Internet / upstream" from the sidecar's own check (upstream_probe). Never green without
    # a fresh check; never part of edge_ready (a cut line is not a proxy that is down).
    try:
        from .upstream_probe import health_row

        components.append(health_row())
    except Exception:
        logger.warning("internet health row failed", exc_info=True)
        components.append(
            {"name": "Internet / upstream", "id": "internet", "status": "unknown", "detail": "check_stale"}
        )

    unknown_mods = unknown_modules_in_settings()
    settings_warnings = [
        f"unknown module name {name} in the appliance settings" for name in unknown_mods
    ]

    proxy_down = not envoy_up
    edge_ready = not proxy_down
    models_ready, models_detail, models_state = _models_health()
    # W6F-LABA-ALERTS (LABA-07): the models flag never asks Triton; with AI in the edition the Triton
    # row (probed above) decides too. A stopped Triton is "not_ready", never "ready".
    triton_row = next((c for c in components if c.get("id") == "triton"), None)
    if models_ready and triton_row is not None and _ai_models_flag_applies(triton_row):  # W6F R3e (end of file)
        # Red Triton row -> not ready; AI checks not measured (unknown) -> None / not_measured, never "ready".
        models_ready, models_detail, models_state = _ai_models_flag(triton_row, models_state)
        # (unhealthy: False, "ai_service_unreachable", "not_ready" as before)

    # W4-OBS: applied signal, node facts, ready-since / images, NIC link alerts.
    try:
        policy_applied = await collect_policy_applied(
            envoy_a_base=envoy_a_base, envoy_b_base=envoy_b_base
        )
    except Exception:
        logger.warning("policy applied collect failed", exc_info=True)
        policy_applied = {
            "gateways": [],
            "applied_count": 0,
            "total": 0,
            "published_version": None,
            "summary_state": "not_known",
        }
    try:
        node_facts = await collect_node_facts()
    except Exception:
        logger.warning("node facts collect failed", exc_info=True)
        node_facts = {
            "product_version": "not_known",
            "disk_encryption": {"state": "not_known", "detail": None},
            "clock_sync": {"synchronised": None, "source": None, "state": "not_known"},
            "last_backup_at": "not_known",
        }
    try:
        stack = await collect_stack_readiness(edge_ready=edge_ready)
    except Exception:
        logger.warning("stack readiness collect failed", exc_info=True)
        stack = {"ready_since": None, "images_loaded": None, "images_total": None}
    try:
        from .link_alerts import reconcile_nic_link_alerts

        await reconcile_nic_link_alerts()
    except Exception:
        logger.warning("NIC link alert reconcile failed", exc_info=True)
    # W8C-3 / R5: Internet / upstream from the synthetic probe only; "not_set_up" until it reports.
    try:
        from .dashboard_trends import collect_upstream_status

        upstream = await collect_upstream_status()
    except Exception:
        logger.warning("upstream probe status collect failed", exc_info=True)
        upstream = {"status": "not_measured", "reason": "collect_failed", "checked_at": None}

    return {
        "upstream": upstream,
        "checked_at": checked_at,
        "edge_ready": edge_ready,
        "proxy_down": proxy_down,
        "models_ready": models_ready,
        "warnings": settings_warnings,
        "settings_warnings": settings_warnings,
        "models_detail": models_detail,
        "models_state": models_state,
        "components": components,
        "policy_applied": policy_applied,
        "node_facts": node_facts,
        "ready_since": stack.get("ready_since"),
        "images_loaded": stack.get("images_loaded"),
        "images_total": stack.get("images_total"),
    }


@router.get("/policy-applied")
async def dashboard_policy_applied(principal: Identity = Depends(get_admin_identity)):
    """Small GET for the top bar: Policy applied n of m (W4-OBS B08)."""
    _ = principal
    envoy_a_base = os.getenv("DASHBOARD_ENVOY_A_ADMIN", "http://envoy-a:9901")
    envoy_b_base = os.getenv("DASHBOARD_ENVOY_B_ADMIN", "http://envoy-b:9901")
    return await collect_policy_applied(envoy_a_base=envoy_a_base, envoy_b_base=envoy_b_base)


async def _scan_runtime_enabled() -> bool:
    from .scan import runtime as scan_runtime

    return await scan_runtime.enabled()


def _product_version_fact() -> str | None:
    tag = (os.getenv("AMASTAN_PRODUCT_IMAGE_TAG") or "").strip()
    return tag or None


async def _read_host_node_facts() -> dict[str, Any] | None:
    try:
        payload = await host_agent_request("GET", "/v1/node-facts")
        return payload if isinstance(payload, dict) else None
    except Exception:
        logger.warning("host-agent node-facts read failed", exc_info=True)
        return None


async def _last_backup_at_fact() -> str | None:
    coll = getattr(database, "backups_meta_collection", None)
    if coll is None:
        return None
    try:
        doc = await coll.find_one({}, sort=[("created_at", -1)])
    except Exception:
        logger.warning("last backup read failed", exc_info=True)
        return None
    if not doc:
        return None
    raw = doc.get("created_at")
    if isinstance(raw, datetime):
        if raw.tzinfo is None:
            raw = raw.replace(tzinfo=timezone.utc)
        return raw.isoformat()
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return None


def format_images_loaded(*, loaded: int | None, total: int | None) -> dict[str, Any]:
    if loaded is None or total is None:
        return {"images_loaded": None, "images_total": None, "state": "not_known"}
    return {"images_loaded": int(loaded), "images_total": int(total), "state": "known"}


async def collect_node_facts() -> dict[str, Any]:
    """Product version, disk encryption, clock sync, last backup — ``not_known`` when unread."""
    host = await _read_host_node_facts()
    version = _product_version_fact()
    if not version and isinstance(host, dict):
        version = host.get("product_version_file")
    disk = (
        host.get("disk_encryption")
        if isinstance(host, dict) and isinstance(host.get("disk_encryption"), dict)
        else {"state": "not_known", "detail": None}
    )
    clock = (
        host.get("clock_sync")
        if isinstance(host, dict) and isinstance(host.get("clock_sync"), dict)
        else {"synchronised": None, "source": None, "state": "not_known"}
    )
    last_backup = await _last_backup_at_fact()
    return {
        "product_version": version or "not_known",
        "disk_encryption": disk,
        "clock_sync": clock,
        "last_backup_at": last_backup or "not_known",
    }


async def collect_stack_readiness(*, edge_ready: bool) -> dict[str, Any]:
    """Ready-since stamp and images loaded n of m (never a bare percentage)."""
    ready_since = await _ensure_ready_since(edge_ready=edge_ready)
    host = await _read_host_node_facts()
    images = (
        host.get("images")
        if isinstance(host, dict) and isinstance(host.get("images"), dict)
        else None
    )
    if images is None:
        fmt = format_images_loaded(loaded=None, total=None)
    else:
        fmt = format_images_loaded(
            loaded=images.get("images_loaded"),
            total=images.get("images_total"),
        )
    return {
        "ready_since": ready_since,
        "images_loaded": fmt["images_loaded"],
        "images_total": fmt["images_total"],
    }


def _boot_id() -> str | None:
    """This boot of the host (the kernel's boot id is the host's, also inside a container)."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as fh:
            return fh.read().strip() or None
    except OSError:
        return None


def _ready_since_of_this_boot(raw: Any, boot: str) -> str | None:
    if raw is None:
        return None
    text = raw.decode() if isinstance(raw, (bytes, bytearray)) else str(raw)
    try:
        doc = json.loads(text)
    except ValueError:
        return None  # a stamp from before W6F (no boot id): another boot as far as we know
    if not isinstance(doc, dict) or doc.get("boot") != boot or not doc.get("since"):
        return None
    return str(doc["since"])


async def _ensure_ready_since(*, edge_ready: bool) -> str | None:
    """Since when the proxy has been ready without a break seen on this boot; None = not known.

    W6F-LABA-ALERTS (LABA-15): the stamp never moved (a power cut left the first boot's time). It is
    now kept per host boot (``{"boot": <boot id>, "since": <iso>}``) and dropped whenever Health
    sees the proxy not ready, so it starts again after a reboot or an outage. Not ready now, no
    boot id, no Redis, or a stamp that cannot be read/persisted: ``None`` (UI: not known), never
    a synthesised ``now()`` and never another boot's stamp.
    """
    client = getattr(database, "redis_client", None)
    if client is None:
        return None
    boot = _boot_id()
    if not boot:
        return None
    try:
        if not edge_ready:
            await redis_call_or_none(client.delete, _READY_SINCE_REDIS_KEY)
            return None
        existing = _ready_since_of_this_boot(await redis_call_or_none(client.get, _READY_SINCE_REDIS_KEY), boot)
        if existing:
            return existing
        stamp = json.dumps({"boot": boot, "since": datetime.now(timezone.utc).isoformat()})
        # Not NX: an older boot's (or pre-W6F) stamp is replaced. Two workers racing write stamps
        # milliseconds apart; the last one wins for both.
        await redis_call_or_none(client.set, _READY_SINCE_REDIS_KEY, stamp)
        # Set/get failed soft (circuit open / unavailable): None, never an invented stamp.
        return _ready_since_of_this_boot(await redis_call_or_none(client.get, _READY_SINCE_REDIS_KEY), boot)
    except Exception:
        logger.warning("ready_since redis failed", exc_info=True)
        return None


async def collect_policy_applied(
    *,
    envoy_a_base: str | None = None,
    envoy_b_base: str | None = None,
) -> dict[str, Any]:
    from .edge_policy import applied as applied_mod

    return await applied_mod.collect_gateway_applied(
        envoy_a_base=envoy_a_base,
        envoy_b_base=envoy_b_base,
    )


def _counter_total(metric: Any) -> float:
    """Sum all labeled samples of a Prometheus Counter (best-effort)."""
    try:
        # collect() works for labelled and unlabelled counters alike (an unlabelled Counter has no
        # ``_metrics`` dict, which made this log a traceback on every dashboard refresh).
        return float(
            sum(s.value for fam in metric.collect() for s in fam.samples if s.name.endswith("_total"))
        )
    except Exception:
        logger.error("Failed to read Prometheus counter total", exc_info=True)
        return 0.0


def _histogram_count(h: Any) -> float:
    """Read observation count from a Prometheus Histogram (best-effort)."""
    try:
        return h._count.get()
    except Exception:
        logger.error("Failed to read Prometheus histogram count", exc_info=True)
        return 0.0


@router.get("/runtime-errors")
async def dashboard_runtime_errors(principal: Identity = Depends(require_role("auditor"))):
    """BFF snapshot of error-related Prometheus counters (no browser scrape)."""
    void = principal
    _ = void
    from .classifier import (
        swg_rbi_unreachable_total,
        swg_redis_errors_total,
        swg_triton_timeout_total,
        swg_unhandled_errors_total,
    )

    unhandled: dict[str, float] = {}
    try:
        for label_vals, child in swg_unhandled_errors_total._metrics.items():
            comp = label_vals[0] if label_vals else "unknown"
            unhandled[str(comp)] = float(child._value.get())
    except Exception:
        logger.error("Failed to read swg_unhandled_errors_total metrics", exc_info=True)

    return {
        "swg_unhandled_errors_total": unhandled,
        "swg_redis_errors_total": _counter_total(swg_redis_errors_total),
        "swg_triton_timeout_total": _counter_total(swg_triton_timeout_total),
        "swg_rbi_unreachable_total": _counter_total(swg_rbi_unreachable_total),
        "classify_request_histogram_count": _histogram_count(classifier.request_duration),
    }


@router.get("/operations")
async def dashboard_operations(principal: Identity = Depends(require_role("auditor"))):
    """Aggregated operational signals for the admin console (BFF)."""
    void = principal
    _ = void
    from .workers.offline import (
        swg_offline_heavy_blocked_total,
        swg_offline_heavy_dlq_total,
        swg_offline_heavy_processed_total,
        swg_offline_heavy_retries_total,
    )
    from .workers.threat_feed import swg_threat_feed_urls_total

    out: dict[str, Any] = {}

    # Threat feed — latest Mongo ingestion doc
    try:
        coll = database.mongo_collection.database["threat_feed_ingestion"]
        latest = await coll.find_one({}, sort=[("timestamp", -1)])
        if latest:
            latest.pop("_id", None)
            if latest.get("timestamp") and hasattr(latest["timestamp"], "isoformat"):
                latest["timestamp"] = latest["timestamp"].isoformat()
        out["threat_feed"] = {
            "enabled": config.THREAT_FEED_ENABLED,
            "interval_seconds": config.THREAT_FEED_INTERVAL_SECONDS,
            "latest_ingestion": latest,
            "gauge_active_urls": swg_threat_feed_urls_total._value.get(),
        }
    except Exception as exc:
        out["threat_feed"] = {"error": str(exc)[:200]}

    # Offline heavy queue
    try:
        stream_len = await database.redis_client.xlen(config.OFFLINE_HEAVY_STREAM_NAME)
        dlq_len = await database.redis_client.xlen(config.OFFLINE_HEAVY_DLQ_STREAM_NAME)
        pending = None
        try:
            pend = await database.redis_client.xpending(
                config.OFFLINE_HEAVY_STREAM_NAME,
                config.OFFLINE_HEAVY_CONSUMER_GROUP,
            )
            if isinstance(pend, dict):
                pending = pend.get("pending")
            elif pend is not None:
                pending = pend[0]
        except Exception:
            logger.error("Failed to read offline heavy stream pending count", exc_info=True)
            pending = None
        out["offline_heavy"] = {
            "enabled": config.OFFLINE_HEAVY_ENABLED,
            "stream_depth": int(stream_len),
            "dlq_depth": int(dlq_len),
            "pending": int(pending) if pending is not None else None,
            "counters": {
                "processed": _counter_total(swg_offline_heavy_processed_total),
                "blocked": _counter_total(swg_offline_heavy_blocked_total),
                "retries": _counter_total(swg_offline_heavy_retries_total),
                "dlq": _counter_total(swg_offline_heavy_dlq_total),
            },
        }
    except Exception as exc:
        out["offline_heavy"] = {"error": str(exc)[:200]}

    # Learner
    try:
        tenant_id = "global"
        suggested = await database.redis_client.scard(
            get_tenant_key("swg:suggested_wildcards", tenant_id=tenant_id)
        )
        last_action = await database.mongo_collection.database["learner_actions"].find_one(
            {}, sort=[("timestamp", -1)]
        )
        if last_action:
            last_action.pop("_id", None)
            if last_action.get("timestamp") and hasattr(last_action["timestamp"], "isoformat"):
                last_action["timestamp"] = last_action["timestamp"].isoformat()
        out["learner"] = {
            "auto_mode": config.LEARNER_AUTO_MODE,
            "dry_run": config.LEARNER_DRY_RUN,
            "schedule_seconds": config.LEARNER_SCHEDULE_SECONDS,
            "suggested_pending_count": int(suggested),
            "last_action": last_action,
        }
    except Exception as exc:
        out["learner"] = {"error": str(exc)[:200]}

    # Background leader lock (who holds Redis lock)
    try:
        holder = await database.redis_client.get(config.BACKGROUND_LEADER_LOCK_KEY)
        ttl = await database.redis_client.ttl(config.BACKGROUND_LEADER_LOCK_KEY)
        out["background_leader"] = {
            "this_worker_is_leader": bool(database.background_leader),
            "lock_holder": holder,
            "lock_ttl_seconds": int(ttl) if ttl is not None else None,
            "this_worker_token": database.background_leader_value,
        }
    except Exception as exc:
        out["background_leader"] = {"error": str(exc)[:200]}

    # SIEM mirrors (Redis)
    try:
        r = database.redis_client
        out["siem"] = {
            "webhook_configured": bool((config.SIEM_WEBHOOK_URL or "").strip()),
            "last_success_ts": await r.get("swg:siem:last_success_ts"),
            "last_failure_ts": await r.get("swg:siem:last_failure_ts"),
            "last_success_seq": await r.get("swg:siem:last_success_seq"),
            "delivery_success_total": int((await r.get("swg:siem:delivery_success_total")) or 0),
            "delivery_failure_total": int((await r.get("swg:siem:delivery_failure_total")) or 0),
        }
    except Exception as exc:
        out["siem"] = {"error": str(exc)[:200]}

    # GPU slots + Triton models (best-effort)
    try:
        in_use = 0
        for i in range(config.GPU_MAX_CONCURRENT_HEAVY):
            k = get_tenant_key(f"swg:gpu_slot:{i}")
            if await database.redis_client.exists(k):
                in_use += 1
        out["inference"] = {
            "gpu_max_concurrent_heavy": config.GPU_MAX_CONCURRENT_HEAVY,
            "gpu_slots_in_use": in_use,
            "triton_base": config.TRITON_URL,
        }
        triton_base = config.TRITON_URL
        if not str(triton_base).startswith("http"):
            triton_base = f"http://{triton_base}"
        async with httpx.AsyncClient(timeout=httpx.Timeout(3.0)) as client:
            resp = await client.get(f"{str(triton_base).rstrip('/')}/v2/repository/index")
            if resp.status_code < 400:
                data = resp.json()
                if isinstance(data, list):
                    out["inference"]["triton_models"] = [x.get("name") for x in data if isinstance(x, dict)]
                else:
                    out["inference"]["triton_models"] = []
            else:
                out["inference"]["triton_models_error"] = f"HTTP {resp.status_code}"
    except Exception as exc:
        out["inference"] = {"error": str(exc)[:200]}

    # Redis / Mongo footprint (lightweight)
    try:
        info = await database.redis_client.info("memory")
        dbsize = await database.redis_client.dbsize()
        out["redis_storage"] = {
            "used_memory_human": info.get("used_memory_human"),
            "used_memory_bytes": info.get("used_memory"),
            "keys_approx": int(dbsize),
        }
    except Exception as exc:
        out["redis_storage"] = {"error": str(exc)[:200]}

    try:
        db = database.mongo_client["swg"]
        st = await db.command("dbStats")
        out["mongodb_storage"] = {
            "data_size_bytes": st.get("dataSize"),
            "storage_size_bytes": st.get("storageSize"),
            "collections": st.get("collections"),
            "objects": st.get("objects"),
        }
    except Exception as exc:
        out["mongodb_storage"] = {"error": str(exc)[:200]}

    # Classify path mix (policy refactor metrics)
    try:
        from .classifier_metrics import swg_classify_path_total, swg_policy_verdict_total

        paths: dict[str, float] = {}
        for label_vals, child in swg_classify_path_total._metrics.items():
            path = label_vals[0] if label_vals else "unknown"
            paths[str(path)] = float(child._value.get())
        hits: dict[str, float] = {}
        for label_vals, child in swg_policy_verdict_total._metrics.items():
            hit = label_vals[0] if label_vals else "unknown"
            hits[str(hit)] = float(child._value.get())
        out["classify_paths"] = {"path": paths, "policy_hit_type": hits}
    except Exception as exc:
        out["classify_paths"] = {"error": str(exc)[:200]}

    return out


# ---------- Prometheus funnel (BFF; no direct browser access to Prometheus) ----------
_FUNNEL_QUERIES: dict[str, dict[str, str]] = {
    "l1": {
        "suffix": "sum(rate(swg_l1_hit_total_suffix[5m]))",
        "exact": "sum(rate(swg_l1_hit_total_exact[5m]))",
        "bloom": "sum(rate(swg_l1_hit_total_bloom[5m]))",
        "miss": "sum(rate(swg_l1_hit_total_miss[5m]))",
    },
    "l2": {
        "policy_hit": 'sum(rate(swg_classify_path_total{path="policy_hit"}[5m]))',
        "cache_hit": 'sum(rate(swg_classify_path_total{path="cache_hit"}[5m]))',
        "ml_path": 'sum(rate(swg_classify_path_total{path="ml_path"}[5m]))',
        "policy_verdict": "sum(rate(swg_policy_verdict_total[5m]))",
    },
    "l3": {
        "ml_path": 'sum(rate(swg_classify_path_total{path="ml_path"}[5m]))',
        "triton_rps": "sum(rate(nv_inference_request_success[5m]))",
        "triton_latency_s": (
            "sum(rate(nv_inference_request_duration_us_sum[5m])) "
            "/ clamp_min(sum(rate(nv_inference_request_duration_us_count[5m])), 1e-9) / 1e6"
        ),
    },
}


def _prometheus_base() -> str:
    return (os.getenv("DASHBOARD_PROMETHEUS_URL") or "http://prometheus:9090").rstrip("/")


def _normalize_query_range(payload: dict[str, Any]) -> list[dict[str, float]]:
    """Convert Prometheus matrix result to [{t: unix_sec, v: float}, ...]."""
    if payload.get("status") != "success":
        return []
    result = ((payload.get("data") or {}).get("result")) or []
    if not result:
        return []
    values = result[0].get("values") or []
    out: list[dict[str, float]] = []
    for pair in values:
        if not isinstance(pair, (list, tuple)) or len(pair) < 2:
            continue
        try:
            out.append({"t": float(pair[0]), "v": float(pair[1])})
        except (TypeError, ValueError):
            continue
    return out


async def _prom_query_range(expr: str, *, hours: int) -> tuple[list[dict[str, float]], bool]:
    """Run PromQL range query (sum across instances). Returns (points, reachable)."""
    end = time.time()
    start = end - hours * 3600
    step = max(30, int((hours * 3600) / 180))
    client = classifier.http_client
    if client is None:
        return [], False
    try:
        resp = await client.get(
            f"{_prometheus_base()}/api/v1/query_range",
            params={"query": expr, "start": start, "end": end, "step": step},
            timeout=15.0,
        )
        if resp.status_code >= 400:
            return [], True
        return _normalize_query_range(resp.json()), True
    except (httpx.RequestError, ValueError, TypeError, KeyError):
        return [], False


def _funnel_has_points(layer: dict[str, list[dict[str, float]]]) -> bool:
    return any(points for points in layer.values())


@router.get("/prometheus/funnel")
async def dashboard_prometheus_funnel(
    hours: int = Query(6, ge=1, le=48),
    principal: Identity = Depends(require_role("auditor")),
):
    """L1/L2/L3 classification funnel time series via Prometheus (auditor BFF)."""
    void = principal
    _ = void
    out: dict[str, Any] = {"hours": hours, "l1": {}, "l2": {}, "l3": {}}
    tasks: list[tuple[str, str, str]] = []
    for layer, series in _FUNNEL_QUERIES.items():
        for name, expr in series.items():
            tasks.append((layer, name, expr))
    results = await asyncio.gather(
        *[_prom_query_range(expr, hours=hours) for _, _, expr in tasks],
        return_exceptions=True,
    )
    prometheus_reachable = False
    for (layer, name, _), result in zip(tasks, results):
        if isinstance(result, BaseException):
            points, reachable = [], False
        else:
            points, reachable = result
        if reachable:
            prometheus_reachable = True
        out[layer][name] = points
    out["prometheus_reachable"] = prometheus_reachable
    out["prometheus_has_data"] = any(
        _funnel_has_points(out.get(layer) or {}) for layer in ("l1", "l2", "l3")
    )
    return out


# --- W6F-LABA-SIGNIN: identity rows of system-health (LABA-10, LABA-11) -------------------------
# Kept at the end of the file so the line cites of earlier code stay valid.

# Keytab present but the saved settings or the last probe read as absent: with Redis down (or its
# circuit breaker still open) that absence is not known. Without a keytab the row stays as it is.
_KERBEROS_UNREADABLE_DETAILS = frozenset({"kerberos_config_missing", "spnego_not_verified"})


async def _w6f_identity_rows(kerberos_row: dict[str, Any], keycloak_row: dict[str, Any]) -> list[dict[str, Any]]:
    """Kerberos row as it follows the Keycloak row, then the company directory row."""
    return [await _kerberos_follows_keycloak(kerberos_row, keycloak_row), await _directory_reachability_row()]


async def _kerberos_follows_keycloak(row: dict[str, Any], keycloak_row: dict[str, Any] | None) -> dict[str, Any]:
    """LABA-10: the Windows login row never claims more than the reads behind it can show.

    - Keycloak not answering: the Negotiate exchange runs in Keycloak, so Windows login cannot
      work, whatever the last probe said (Lab A S43: the row stayed green with Keycloak stopped).
    - Settings and last probe unreadable (Redis down, or its circuit breaker still open after a
      restart): ``unknown``, never "settings missing" (Lab A S41: false ``kerberos_config_missing``
      for ~30 s). A strict read raises on an outage where ``redis_call_or_none`` hid it as "absent".
    """
    if row.get("status") == "not_configured":
        return row  # SSO off, Windows login not set up, or the row could not be built (probe_error)
    kc_status = (keycloak_row or {}).get("status")
    if (keycloak_row or {}).get("id") == "keycloak" and kc_status in ("unhealthy", "starting"):
        out = dict(row)
        out.update(
            status="starting" if kc_status == "starting" else "unhealthy",
            detail="Windows login needs the identity service, which is not answering",
            windows_login_status="not_working",
        )
        _record_system_health_metrics("kerberos", out["status"], 0.0)
        return out
    if row.get("detail") in _KERBEROS_UNREADABLE_DETAILS:
        from .admin_keycloak_kerberos import KERBEROS_CONFIG_REDIS_KEY, KERBEROS_LAST_PROBE_REDIS_KEY
        from .redis_call import redis_call

        try:
            for key in (KERBEROS_CONFIG_REDIS_KEY, KERBEROS_LAST_PROBE_REDIS_KEY):
                await asyncio.wait_for(redis_call(database.redis_client.get, key), timeout=2.0)
        except Exception:
            out = dict(row)
            out.update(
                status="unknown",
                detail="Windows login settings cannot be read right now (policy cache not answering)",
            )
            out.pop("windows_login_status", None)
            _record_system_health_metrics("kerberos", "unknown", 0.0)
            return out
    return row


async def _directory_reachability_row() -> dict[str, Any]:
    """LABA-11: is the company directory (AD / LDAP) behind company sign-in answering?

    Read from the last background check (``directory_sync/reachability.py``, one TCP connect a
    minute on the background leader; no bind, no password). A check that cannot be read, or that
    stopped running, is ``unknown``: it never vouches for the directory.
    """
    from .directory_sync import reachability

    row: dict[str, Any] = {"name": "Company directory (AD / LDAP)", "id": "directory", "latency_ms": 0.0}
    if not config.SWG_SSO_ENABLED:
        row.update(status="not_configured", detail="single sign-on is off")
        return row
    state = await reachability.read_state()
    if state is None:
        row.update(status="unknown", detail="the directory check result cannot be read")
        _record_system_health_metrics("directory", "unknown", 0.0)
        return row
    checked = float(state.get("checked_at") or 0.0)
    name = state.get("state")
    if name == "not_configured":
        row.update(status="not_configured", detail="no company directory is connected")
        return row
    if reachability._now() - checked > reachability.STALE_AFTER_SECONDS:
        row.update(status="unknown", detail="the directory check has not run for several minutes")
    elif name == "reachable":
        row.update(status="healthy", detail="the directory answered the last check")
    elif name == "unreachable":
        row.update(
            status="unhealthy",
            detail=str(state.get("detail") or "the directory does not answer"),
            unreachable_since=state.get("unreachable_since_iso"),
        )
    else:
        row.update(status="unknown", detail=str(state.get("detail") or "the directory check could not tell"))
    row["checked_at"] = state.get("checked_at_iso")
    _record_system_health_metrics("directory", row["status"], 0.0)
    return row


# --- W6F-AI-WEIGHTS (P1): the Triton row of system-health ----------------------------------------
# Kept at the end of the file so the line cites of earlier code stay valid.
# Triton "ready" only says each model scored once at start (ai-lite warm-up). lab1 had every page-model
# call fail (HTTP 500) under a green row. The row is not green while most AI checks fail: the share the
# AiChecksFailing alert reads (monitoring/prometheus/alert-rules.yml). Two bars on purpose: the alert is
# the early warning (over 10 % for 10 min); Health means "most checks failing" (over 50 % over the last
# 5 min). no_gpu_slot and ai_busy (ai-lite 429) are capacity, left out of both (AiPageModelBusy).
# W6F AI-WEIGHTS R3: Prometheus unanswered -> the row is "unknown" (ai_checks_not_measured), never green.
_AI_CHECKS_FAILING_SHARE_EXPR = (
    'sum(rate(swg_triton_unavailable_total{reason!~"no_gpu_slot|ai_busy"}[5m]))'
    ' / clamp_min(sum(rate(swg_classify_path_total{path="ml_path"}[5m])), 0.0001)'
)
_AI_CHECKS_FAILING_HEALTH_SHARE = 0.5


async def _ai_checks_failing_detail(client: Any) -> str | None:
    """``ai_checks_failing`` when most AI checks failed in the last 5 min, ``ai_checks_not_measured``
    when Prometheus gave no answer (never read as "fine"), else None. Never raises."""
    try:
        from .dashboard_trends import _prom_instant

        state, share = await _prom_instant(client, _AI_CHECKS_FAILING_SHARE_EXPR)
    except Exception:
        logger.warning("AI checks share query failed", exc_info=True)
        return "ai_checks_not_measured"
    if state != "ok":
        return "ai_checks_not_measured"
    if share is not None and share > _AI_CHECKS_FAILING_HEALTH_SHARE:
        return "ai_checks_failing"
    return None


async def _ai_checks_row_state(client: Any, cid: str, status: str) -> tuple[str, str | None]:
    """(status, detail) of a system-health HTTP row: only a Triton row that answered ready is checked.
    Most checks failing -> unhealthy; share not measured -> unknown (the console says both in words)."""
    if cid != "triton" or status != "healthy":
        return status, None
    detail = await _ai_checks_failing_detail(client)
    return {"ai_checks_failing": "unhealthy", "ai_checks_not_measured": "unknown"}.get(detail, status), detail


# --- W6F AI-WEIGHTS R3e: the models flag follows a Triton row that is not green ------------------------
# The Overview strip reads models_ready. A Triton row that could not measure the AI checks (Prometheus did
# not answer) is "unknown"; the flag then says not measured (None), never "ready".


def _ai_models_flag_applies(triton_row: dict[str, Any]) -> bool:
    return triton_row.get("status") == "unhealthy" or (
        triton_row.get("status") == "unknown" and triton_row.get("detail") == "ai_checks_not_measured"
    )


def _ai_models_flag(triton_row: dict[str, Any], models_state: str) -> tuple[bool | None, str, str]:
    """(models_ready, models_detail, models_state) for a Triton row ``_ai_models_flag_applies`` accepts."""
    if triton_row.get("status") == "unhealthy":
        return False, "ai_service_unreachable", "not_ready" if models_state == "ready" else models_state
    return None, "ai_checks_not_measured", "not_measured" if models_state == "ready" else models_state


# ---------- W9-1e §13.11: SIEM export path on Health ----------

_SIEM_EXPORT_PATH_DETAIL = {
    "exporter_down": "The SIEM exporter is not running: nothing leaves the box; events wait on it.",
    "status_unreadable": "The SIEM exporter status cannot be read.",
}


async def _siem_export_path_row() -> dict[str, Any]:
    """W9-1e §13.11: the SIEM export path, from the exporter heartbeat (the effective gate).

    ``not_configured`` while export is off; never green on missing, stale or malformed data;
    ``degraded`` (under 60 s of not-ready, still sending) is unhealthy too. Never gates edge_ready."""
    from .integrations.log_export import EXPORTER_STATUS_KEY, export_path_from_heartbeat

    row: dict[str, Any] = {"name": "SIEM export path", "id": "siem_export_path"}
    r = database.redis_client
    try:
        if r is None:
            raise RuntimeError("redis not available")
        raw_cfg = await r.get("swg:integrations:log_export")
        cfg = json.loads(raw_cfg) if raw_cfg else {}
        if not isinstance(cfg, dict):
            raise ValueError("log export config is not an object")
    except Exception:  # noqa: BLE001 - the config cannot be read: say so, never green
        logger.warning("SIEM export path: config unreadable", exc_info=True)
        return {**row, "status": "unknown", "reason": "status_unreadable", "detail": _SIEM_EXPORT_PATH_DETAIL["status_unreadable"]}
    if not (cfg.get("enabled") and str(cfg.get("destination_type") or "none") in ("syslog", "webhook")):
        return {**row, "status": "not_configured"}
    try:
        raw: Any = await r.get(EXPORTER_STATUS_KEY)
    except Exception as exc:  # noqa: BLE001
        raw = exc
    view = export_path_from_heartbeat(raw, time.time())
    state, reason = view.get("state"), view.get("reason")
    if state == "ready":
        return {**row, "status": "healthy", "detail": "Events leave by the management address."}
    if state == "exporter_down":
        return {**row, "status": "unhealthy", "reason": "exporter_down", "detail": _SIEM_EXPORT_PATH_DETAIL["exporter_down"]}
    if state == "degraded":
        return {
            **row,
            "status": "unhealthy",
            "reason": f"egress_degraded:{reason or 'unknown'}",
            "closes_in_sec": int(view.get("closes_in_sec") or 0),
            "detail": "The management egress is failing; exports still leave and stop if it does not recover.",
        }
    if state == "not_ready":
        return {
            **row,
            "status": "unhealthy",
            "reason": f"egress_not_ready:{reason or 'unknown'}",
            "detail": "The management egress is closed: exports are held on the box.",
        }
    return {**row, "status": "unknown", "reason": "status_unreadable", "detail": _SIEM_EXPORT_PATH_DETAIL["status_unreadable"]}


async def _siem_export_path_health() -> dict[str, Any]:
    """The row for dashboard_system_health: never raises (unknown on error), records the gauge.
    Defined at the end of the file so the line cites in admin-ui role-views do not move."""
    try:
        row = await _siem_export_path_row()
    except Exception:  # noqa: BLE001
        logger.warning("SIEM export path health row failed", exc_info=True)
        row = {"name": "SIEM export path", "id": "siem_export_path", "status": "unknown", "reason": "status_unreadable"}
    _record_system_health_metrics("siem_export_path", str(row.get("status") or "unknown"), 0.0)
    return row


# --- W9-6: "Use my monitoring" (docs/design/w9-6-use-my-monitoring.md §5.3) -------------------------------
# Kept at the end of the file so the handler and the routes above keep their line numbers (console cites,
# sidecar/tests/test_w6f_console_metrics_cites.py).

_GRAFANA_NOT_IN_EDITION_HONESTY = (
    "The extra charts tool (Grafana) is not part of this edition: not a problem. "
    "Service status and alerts keep working."
)
_OFF_BY_CHOICE_HONESTY = (
    "Off by your choice: you use your own monitoring. Service status and alerts on the appliance keep working."
)


def _off_by_choice_row(name: str, cid: str, *, group: str | None = None) -> dict[str, Any]:
    """Stopped by the switch. ``not_configured``: never red, and OK for the W9-3 Nagios/Zabbix checks
    (they read any other new status as "not verified"); ``detail`` says why."""
    row: dict[str, Any] = {
        "name": name,
        "id": cid,
        "status": "not_configured",
        "latency_ms": 0.0,
        "detail": "off_by_choice",
        "reason": "own_monitoring",
        "honesty": _OFF_BY_CHOICE_HONESTY,
    }
    if group:
        row["group"] = group
    return row


_NOT_APPLIED_HONESTY = (
    "Use my monitoring is on, but this service still runs: it is not applied. The last deploy or "
    "switch change could not stop it; re-run the deploy or switch it off and on, and read the error."
)


def _not_applied_row(name: str, cid: str, ms: float, *, group: str | None = None) -> dict[str, Any]:
    """W9-6 P3-FOLD: the switch is on but the service still answers. Red: something failed to stop it."""
    row: dict[str, Any] = {
        "name": name,
        "id": cid,
        "status": "unhealthy",
        "latency_ms": round(ms, 2),
        "detail": "own_monitoring_not_applied",
        "reason": "own_monitoring",
        "honesty": _NOT_APPLIED_HONESTY,
    }
    if group:
        row["group"] = group
    return row


async def _own_monitoring_row(
    name: str, cid: str, client: httpx.AsyncClient, url: str, *, group: str | None = None
) -> dict[str, Any] | None:
    """The Grafana or Loki row when the switch is on and this edition runs them; else None (probe it).

    Where the edition does not run them, the edition row stays (founder D9: never pretend to stop).
    The switch read never raises (``own_monitoring.health_state``: Mongo with a 1 s limit, then the seed).
    P3-FOLD: "off by your choice" only once the service is gone (``url``, the URL Health probes, gives
    no answer); while it still answers, the row is red "not applied" (a failed prune or switch change).
    """
    if _module_edition_probe("obs_full")[0] != "in":
        return None
    from .own_monitoring import answers, health_state

    if not (await health_state()).get("on"):
        return None
    t0 = time.perf_counter()
    if await answers(client, url):
        return _not_applied_row(name, cid, (time.perf_counter() - t0) * 1000.0, group=group)
    return _off_by_choice_row(name, cid, group=group)


# ---------- W9-5b part 4 round 2: the alert notices path on Health (FINDING W9-AM-NOTIFY-SILENT-DROP) ----------
# Kept at the end of the file so the handler and the routes above keep their line numbers (console cites).
# The judgement is notifications/notify_path.py (rulings R1-R8, team/briefs/w9-5b-notify-signal.md).

_ALERTS_NOTIFY_PATH_STATUS = {"ready": "healthy", "egress_not_used": "not_configured", "no_outbound_receiver": "not_configured"}


async def _alerts_notify_path_rows() -> list[dict[str, Any]]:
    """The row for dashboard_system_health, as a list: empty where Alertmanager cannot be on the egress
    (no PagerDuty volume and no marker: the Lite pack, lab layout lite; ruling R7). Never raises: a
    failure is ``unhealthy`` ``cannot_tell:egress`` (R5). Never gates edge_ready; records the gauge."""
    row: dict[str, Any] = {"name": "Alert notices path", "id": "alerts_notify_path"}
    try:
        from .notifications.notify_path import view

        v = await view()
    except Exception:  # noqa: BLE001 - cannot tell: say so, never green, never hidden
        logger.warning("alert notices path health row failed", exc_info=True)
        v = {"state": "cannot_tell", "reason": "cannot_tell:egress", "receiver": None}
    if v is None:
        return []
    state, reason = str(v.get("state")), v.get("reason")
    status = _ALERTS_NOTIFY_PATH_STATUS.get(state, "unhealthy")
    detail_key = str(reason) if state == "cannot_tell" else state
    from .notifications.notify_path import DETAIL

    row.update(status=status, detail=DETAIL.get(detail_key, DETAIL["cannot_tell:egress"]))
    if reason:
        row["reason"] = str(reason)
    if v.get("receiver"):
        row["receiver"] = str(v["receiver"])
    _record_system_health_metrics("alerts_notify_path", status, 0.0)
    return [row]

async def _endpoint_activity_trail_health() -> dict[str, Any]:
    """W7 AS-2, the Health page row: an endpoint activity off applied while the admin trail was down
    ("change recorded late" until its trail row is written). Counts only; unknown (``None``), never
    green, when the kept rows cannot be read. Kept at the end of the file: the console cites lines above."""
    try:
        from .endpoint_activity import trail as activity_trail

        late = await asyncio.wait_for(asyncio.to_thread(activity_trail.status), timeout=2.0)
        count = late["recorded_late"]
        return {
            "healthy": None if count is None else count == 0,
            "recorded_late": count,
            **({"message": late["message"]} if late["message"] else {}),
        }
    except Exception as exc:  # noqa: BLE001 - never 500 the Health page
        logger.warning("endpoint activity trail health unreadable: %s", type(exc).__name__)
        return {"healthy": None, "recorded_late": None, "message": "check_stale"}


async def _endpoint_activity_health_row() -> dict[str, Any]:
    """W7 rule 7: the "Endpoint activity" row of dashboard_system_health (group ``sensor``: never gates
    edge_ready). A deletion an off asked for and still pending (count, age; ``fail`` past the 10-minute grace),
    lost trail rows, a retention that cannot be applied, or plainly off (``endpoint_activity.signals``). Never
    raises: unknown on error. Records the gauge. Kept at the end of the file: the console cites lines above."""
    try:
        from .endpoint_activity import signals as activity_signals

        row = await asyncio.wait_for(activity_signals.health_row(), timeout=3.0)
    except Exception as exc:  # noqa: BLE001 - never 500 Service status, never green on error
        logger.warning("endpoint activity health row failed: %s", type(exc).__name__)
        row = {"name": "Endpoint activity", "id": "endpoint_activity", "group": "sensor", "status": "unknown",
               "latency_ms": 0.0, "detail": "check_stale", "reason": "status_unreadable"}
    _record_system_health_metrics("endpoint_activity", str(row.get("status") or "unknown"), 0.0)
    return row
