"""Leader-only correlator: consume ``amastan:events`` → upsert investigation_cases."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any

from .. import config, database
from ..ai_pack import without_preview_or_exception
from ..redis_call import redis_call_or_none
from . import events, metrics, store

logger = logging.getLogger(__name__)

GROUP = "amastan-correlator"
CONSUMER = "sidecar"


def _decode_fields(raw: dict[Any, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in raw.items():
        key = k.decode() if isinstance(k, bytes) else str(k)
        if isinstance(v, bytes):
            v = v.decode("utf-8", errors="replace")
        if key in ("ts",) and isinstance(v, str):
            try:
                out[key] = float(v)
                continue
            except ValueError:
                pass
        if key == "extra" and isinstance(v, str):
            try:
                out[key] = json.loads(v)
                continue
            except json.JSONDecodeError:
                pass
        out[key] = v
    return out


async def _ensure_group() -> None:
    if database.redis_client is None:
        return
    try:
        await database.redis_client.xgroup_create(events.STREAM, GROUP, id="0", mkstream=True)
    except Exception as exc:
        # BUSYGROUP is fine
        if "BUSYGROUP" not in str(exc):
            logger.debug("xgroup_create: %s", exc)


async def _ingest_dlp_recent() -> int:
    """Join recent DLP events into cases without touching dlp-worker (poll)."""
    if database.dlp_events_collection is None:
        return 0
    n = 0
    # AI preview and exception rows are not violations; filtered in the query so that busy preview
    # rules cannot push real violations out of this poll window.
    cursor = (
        database.dlp_events_collection.find(without_preview_or_exception())
        .sort("timestamp", -1)
        .limit(int(config.CORRELATOR_DLP_POLL_LIMIT))
    )
    async for doc in cursor:
        corr = str(doc.get("correlation_id") or doc.get("trace_id") or "").strip()
        if not corr:
            continue
        tenant = str(doc.get("tenant_id") or "global").strip() or "global"
        existing = await store.get_by_trace(tenant, corr)
        # Skip if already has a dlp timeline entry recently
        if existing:
            timeline = existing.get("timeline") or []
            if any(str(e.get("kind") or "").startswith("dlp") for e in timeline[-20:]):
                continue
        await events.emit_event(
            kind="dlp.violation",
            tenant_id=tenant,
            trace_id=corr,
            person=str(doc.get("user_id") or "") or None,
            device_id=str(doc.get("device_id") or "") or None,
            host=str(doc.get("dest_host") or doc.get("url_host") or "") or None,
            sha256=str(doc.get("file_hash") or "") or None,
            dlp_event_id=str(doc.get("_id") or "") or None,
            site=getattr(config, "CASE_ASSEMBLY_SITE_ID", None),
            summary=f"DLP {doc.get('triggered_rule') or doc.get('risk_action') or 'event'}",
            source_type="live",
            extra={"event_id": str(doc.get("_id")), "scan_path": doc.get("scan_path")},
        )
        n += 1
    return n


def _host_from_target_url(url: str | None) -> str | None:
    from urllib.parse import urlparse

    if not url:
        return None
    raw = str(url).strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "https://" + raw
    try:
        return (urlparse(raw).hostname or "").strip().lower().rstrip(".") or None
    except Exception:
        return None


async def _ingest_rbi_recent() -> int:
    """PR18: join recent Goblin hop RBI sessions into investigation cases (correlator emit)."""
    coll = getattr(database, "rbi_sessions_collection", None)
    if coll is None:
        return 0
    n = 0
    cursor = coll.find({}).sort("created_at", -1).limit(int(config.CORRELATOR_DLP_POLL_LIMIT))
    async for doc in cursor:
        kid = str(doc.get("kasm_id") or "").strip()
        if not kid:
            continue
        tenant = str(doc.get("tenant_id") or "global").strip() or "global"
        host = _host_from_target_url(doc.get("target_url"))
        person = str(doc.get("requester_user_id") or "") or None
        # Prefer open case that already lists this host
        trace_id = None
        if host and database.investigation_cases_collection is not None:
            open_doc = await database.investigation_cases_collection.find(
                {"tenant_id": tenant, "hosts": host, "status": {"$in": ["open", "investigating"]}}
            ).sort("updated_at", -1).limit(1).to_list(1)
            open_doc = open_doc[0] if open_doc else None
            if open_doc:
                timeline = open_doc.get("timeline") or []
                if any(
                    str(e.get("kind") or "") == "proxy.rbi" and str(e.get("kasm_id") or "") == kid
                    for e in timeline[-40:]
                ):
                    continue
                trace_id = str(open_doc.get("trace_id") or "") or None
        if not trace_id:
            # Stable-ish trace per rbi session so re-polls upsert same case
            trace_id = f"rbi-{kid}"
            existing = await store.get_by_trace(tenant, trace_id)
            if existing:
                timeline = existing.get("timeline") or []
                if any(str(e.get("kind") or "") == "proxy.rbi" for e in timeline[-20:]):
                    continue
        await events.emit_event(
            kind="proxy.rbi",
            tenant_id=tenant,
            trace_id=trace_id,
            person=person,
            host=host,
            site=getattr(config, "CASE_ASSEMBLY_SITE_ID", None),
            summary=f"RBI session {kid[:12]}… → {host or 'unknown'}",
            source_type="live",
            extra={
                "kasm_id": kid,
                "connect_url": doc.get("connect_url"),
                "target_url": doc.get("target_url"),
                "purpose": doc.get("purpose"),
            },
        )
        n += 1
    return n


async def correlator_task() -> None:
    """Background loop (leader only)."""
    if not config.FF_CORRELATOR_ENABLED:
        logger.info("FF_CORRELATOR_ENABLED=0 — correlator not started")
        return
    metrics.amastan_correlator_up.set(1)
    await _ensure_group()
    last_dlp_poll = 0.0
    try:
        while True:
            if database.shutdown_event is not None and database.shutdown_event.is_set():
                break
            if database.redis_client is None:
                await asyncio.sleep(2.0)
                continue
            try:
                rows = await database.redis_client.xreadgroup(
                    GROUP,
                    CONSUMER,
                    streams={events.STREAM: ">"},
                    count=50,
                    block=2000,
                )
            except Exception as exc:
                if "NOGROUP" in str(exc):
                    await _ensure_group()
                else:
                    logger.debug("xreadgroup: %s", exc)
                await asyncio.sleep(1.0)
                continue

            if rows:
                for _stream, messages in rows:
                    for msg_id, fields in messages:
                        event = _decode_fields(fields)
                        mid = msg_id.decode() if isinstance(msg_id, bytes) else str(msg_id)
                        try:
                            await store.upsert_from_event(event)
                            metrics.amastan_cases_upsert_total.labels(
                                kind=str(event.get("kind") or "unknown")
                            ).inc()
                            ts = event.get("ts")
                            if isinstance(ts, (int, float)):
                                metrics.amastan_correlator_lag.set(max(0.0, time.time() - float(ts)))
                        except Exception as exc:
                            logger.warning("case upsert failed: %s", exc)
                        await redis_call_or_none(database.redis_client.xack, events.STREAM, GROUP, mid)

            now = time.time()
            if now - last_dlp_poll >= float(config.CORRELATOR_DLP_POLL_SECONDS):
                last_dlp_poll = now
                try:
                    await _ingest_dlp_recent()
                except Exception as exc:
                    logger.debug("dlp poll: %s", exc)
                try:
                    await _ingest_rbi_recent()
                except Exception as exc:
                    logger.debug("rbi poll: %s", exc)
    finally:
        metrics.amastan_correlator_up.set(0)
