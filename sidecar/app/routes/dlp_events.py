"""Admin API: DLP compliance ledger (MongoDB ``dlp_events``) + queue stats."""

from __future__ import annotations

import asyncio
import csv
import io
import logging
import math
from datetime import datetime, timedelta, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from ..csv_safe import csv_safe_row
from .. import config, database
from ..admin_audit_chain import guarded_admin_change
from ..classifier_utils import canonical_scan_path
from ..auth import Identity
from ..dlp import exceptions as dlp_exceptions
from ..dlp.events_query import build_dlp_events_match
from ..licensing.guard import require_feature
from ..licensing.schema import Feature, LicenseContext
from ..metrics_api import _mongo_tenant_filter
from ..rbac import require_role
from ..modules import require_module
from ..redis_call import redis_call_or_none

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/admin/dlp",
    tags=["dlp"],
    dependencies=[require_module("dlp")],
)

_DLP_IO_TIMEOUT_SEC = 8.0


def _serialize_timestamp(value: Any) -> str | None:
    if value is None:
        return None
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _estimate_chunks(content_length: int) -> int:
    chunk = max(1, int(getattr(config, "DLP_CHUNK_SIZE", 65536)))
    return max(1, math.ceil(max(0, content_length) / chunk))


def _serialize_event(doc: dict[str, Any]) -> dict[str, Any]:
    content_length = int(doc.get("content_length") or 0)
    evidence_uri = doc.get("evidence_uri") or doc.get("evidence_object_key")
    from ..dlp.evidence_store import evidence_status_for_uri

    evidence_meta = evidence_status_for_uri(evidence_uri if isinstance(evidence_uri, str) else None)
    out = {
        "id": str(doc.get("_id", "")),
        "correlation_id": doc.get("correlation_id"),
        "tenant_id": doc.get("tenant_id"),
        "lic_id": doc.get("lic_id"),
        "timestamp": _serialize_timestamp(doc.get("timestamp")),
        "user_id": doc.get("user_id") or "anonymous",
        "channel": doc.get("channel") or "web",
        "triggered_rule": doc.get("triggered_rule"),
        "risk_action": doc.get("risk_action") or "log",
        "verdict": doc.get("verdict") or "ALLOW",
        "filename_meta": doc.get("filename_meta"),
        "dest_host": doc.get("dest_host"),
        "message_id": doc.get("message_id"),
        "content_length": content_length,
        "match_count": int(doc.get("match_count") or 0),
        "masked_samples": list(doc.get("masked_samples") or []),
        "scan_duration_ms": int(doc.get("scan_duration_ms") or 0),
        "scan_path": canonical_scan_path(doc.get("scan_path") or "sync"),
        "client_ip": doc.get("client_ip"),
        "chunks_scanned": _estimate_chunks(content_length),
        "file_hash": doc.get("file_hash"),
        "file_size": doc.get("file_size"),
        "dest_class": doc.get("dest_class"),
        "dest_label": doc.get("dest_label"),
        "sensitivity_class": doc.get("sensitivity_class"),
        "sensitivity_signals": list(doc.get("sensitivity_signals") or []),
        "device_id": doc.get("device_id"),
        "action": doc.get("action"),
        "justification": doc.get("justification"),
        "severity": doc.get("severity"),
        "partner_source": doc.get("partner_source"),
        "source_type": (str(doc.get("source_type") or "").strip().lower() or None),
        # Wave 1b-cases / Wave 3 MinIO: honest empty / pending / available.
        "evidence_uri": evidence_meta["evidence_uri"],
        "evidence_configured": evidence_meta["evidence_configured"],
        "evidence_status": evidence_meta["evidence_status"],
    }
    if out["channel"] == "ai_prompt":
        # The only thing the AI guard's `extra` shows the UI: what a preview row would have done.
        extra = doc.get("extra")
        would = extra.get("would") if isinstance(extra, dict) else None
        out["ai_would"] = would if would in ("block", "record") else None
    return out


def _detect_only_badge(scan_path: str | None, risk_action: str | None) -> dict[str, Any]:
    path = (scan_path or "").strip().lower()
    risk = (risk_action or "").strip().lower()
    detect_only = path == "tap_stream"
    return {
        "detect_only": detect_only,
        "scan_path": path or None,
        "risk_action": risk or None,
        "badge": "Detect-only" if detect_only else None,
        "honesty": (
            "tap_stream is detect-and-alert (A-002) — upload was recorded, not mid-upload killed."
            if detect_only
            else None
        ),
    }


class ExceptionBody(BaseModel):
    indicator: str | None = Field(None, max_length=512)
    rule_id: str | None = Field(None, max_length=128)
    reason: str = Field("", max_length=512)


@router.get("/events")
async def list_dlp_events(
    limit: int = Query(50, ge=1, le=200),
    hours: int = Query(168, ge=1, le=720),
    view: str = Query(
        "violations",
        description="violations (default: block/justify/alert) | all",
    ),
    verdict: str | None = Query(None, description="BLOCK | ALLOW | all"),
    channel: str | None = Query(None, description="web | email | endpoint | partner"),
    rule: str | None = Query(None, description="triggered_rule id filter"),
    scan_path: str | None = Query(None, description="tap_stream | tap | endpoint | sync | …"),
    user_id: str | None = Query(None, max_length=256),
    device_id: str | None = Query(None, max_length=256),
    dest_class: str | None = Query(None, description="usb | cloud | print | …"),
    sensitivity_class: str | None = Query(None),
    risk_action: str | None = Query(None, description="block | justify | alert | log"),
    after_id: str | None = Query(None, max_length=32),
    all_tenants: bool = Query(False),
    principal: Identity = Depends(require_role("soc_reader")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    """Paginated DLP compliance ledger for the authenticated tenant."""
    if database.dlp_events_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")

    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    base: dict[str, Any] = {"timestamp": {"$gte": since}}
    base.update(_mongo_tenant_filter(principal, all_tenants=all_tenants))
    q = build_dlp_events_match(
        base=base,
        view=view,
        verdict=verdict,
        channel=channel,
        rule=rule,
        scan_path=scan_path,
        user_id=user_id,
        device_id=device_id,
        dest_class=dest_class,
        sensitivity_class=sensitivity_class,
        risk_action=risk_action,
    )

    if after_id and after_id.strip():
        try:
            oid = ObjectId(after_id.strip())
        except InvalidId as exc:
            raise HTTPException(status_code=400, detail="after_id must be a valid ObjectId hex") from exc
        q["_id"] = {"$lt": oid}

    cursor = database.dlp_events_collection.find(q).sort("_id", -1).limit(limit + 1)
    raw: list[dict[str, Any]] = []
    try:
        async def _collect() -> None:
            async for doc in cursor:
                raw.append(doc)

        await asyncio.wait_for(_collect(), timeout=_DLP_IO_TIMEOUT_SEC)
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=504, detail="DLP events query timed out") from exc
    finally:
        closer = getattr(cursor, "close", None) or getattr(cursor, "aclose", None)
        if closer is not None:
            await closer()

    has_more = len(raw) > limit
    page = raw[:limit]
    next_after_id = str(page[-1]["_id"]) if has_more and page else None
    items = [_serialize_event(doc) for doc in page]

    return {
        "items": items,
        "has_more": has_more,
        "next_after_id": next_after_id,
        "view": (view or "violations").strip().lower() or "violations",
        "tenant_id": (principal.tenant_id or "global").strip() or "global",
    }


@router.get("/events/export")
async def export_dlp_events_csv(
    hours: int = Query(168, ge=1, le=720),
    view: str = Query("violations"),
    channel: str | None = Query(None),
    scan_path: str | None = Query(None),
    all_tenants: bool = Query(False),
    principal: Identity = Depends(require_role("soc_reader")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> StreamingResponse:
    """CSV export of masked DLP event metadata (no raw samples beyond masks)."""
    if database.dlp_events_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")

    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    base: dict[str, Any] = {"timestamp": {"$gte": since}}
    base.update(_mongo_tenant_filter(principal, all_tenants=all_tenants))
    q = build_dlp_events_match(
        base=base,
        view=view,
        channel=channel,
        scan_path=scan_path,
    )

    cursor = database.dlp_events_collection.find(q).sort("_id", -1).limit(5000)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "timestamp",
            "tenant_id",
            "user_id",
            "channel",
            "verdict",
            "triggered_rule",
            "risk_action",
            "scan_path",
            "filename",
            "dest_host",
            "dest_class",
            "file_hash",
            "sensitivity_class",
            "device_id",
            "severity",
        ]
    )

    async for doc in cursor:
        # File names and destinations are user-controlled: neutralise formulas (CTO Wave 3 self-audit).
        writer.writerow(
            csv_safe_row([
                _serialize_timestamp(doc.get("timestamp")) or "",
                doc.get("tenant_id") or "",
                doc.get("user_id") or "",
                doc.get("channel") or "",
                doc.get("verdict") or "",
                doc.get("triggered_rule") or "",
                doc.get("risk_action") or "",
                doc.get("scan_path") or "",
                doc.get("filename_meta") or "",
                doc.get("dest_host") or "",
                doc.get("dest_class") or "",
                doc.get("file_hash") or "",
                doc.get("sensitivity_class") or "",
                doc.get("device_id") or "",
                doc.get("severity") or "",
            ])
        )

    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=dlp_events.csv"},
    )


class CasePatchBody(BaseModel):
    case_status: str | None = Field(None, max_length=32)
    assignee: str | None = Field(None, max_length=256)
    notes: str | None = Field(None, max_length=4000)
    # ff_15: mark false alarm → dismissed with required notes (not CRM).
    false_alarm: bool | None = None


class QueueSeedBody(BaseModel):
    triggered_rule: str = Field("pr20.queue.seed", max_length=128)
    dest_host: str = Field("seed.pr20.lab", max_length=256)
    user_id: str = Field("pr20-seed-user", max_length=256)
    notes: str = Field("PR20 queue seed", max_length=512)


@router.get("/queue/status")
async def dlp_queue_status(
    principal: Identity = Depends(require_role("soc_reader")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    """PR20: DLP compliance to-do queue readiness (FF_DLP_QUEUE; not CRM)."""
    from ..dlp import cases as dlp_cases
    from ..dlp.mime_honesty import coverage_ledger

    payload = dlp_cases.queue_status_payload()
    payload["tenant_id"] = (principal.tenant_id or "global").strip() or "global"
    payload["coverage_ledger"] = coverage_ledger()
    return payload


@router.get("/queue")
async def list_dlp_queue(
    limit: int = Query(50, ge=1, le=200),
    hours: int = Query(168, ge=1, le=720),
    status: str | None = Query(
        None,
        description="Filter case_status (open|under_review|dismissed|resolved). Default: open+under_review",
    ),
    all_tenants: bool = Query(False),
    principal: Identity = Depends(require_role("soc_reader")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    """PR20: operator to-do list joining dlp_cases ↔ ledger (immutable events)."""
    from ..dlp import cases as dlp_cases

    if not dlp_cases.queue_enabled():
        return {
            **dlp_cases.queue_status_payload(),
            "items": [],
            "tenant_id": (principal.tenant_id or "global").strip() or "global",
        }
    if database.dlp_cases_collection is None or database.dlp_events_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")

    tenant_f = _mongo_tenant_filter(principal, all_tenants=all_tenants)
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    if status and status.strip():
        try:
            want = [dlp_cases.normalize_case_status(status.strip())]
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    else:
        want = ["open", "under_review"]

    # Include legacy aliases still stored in Mongo.
    legacy = []
    for s in want:
        if s == "open":
            legacy.append("new")
        elif s == "under_review":
            legacy.append("assigned")
        elif s == "dismissed":
            legacy.append("false_positive")
    status_in = list({*want, *legacy})

    q: dict[str, Any] = {
        **tenant_f,
        "case_status": {"$in": status_in},
        "updated_at": {"$gte": since},
    }
    cursor = database.dlp_cases_collection.find(q).sort("updated_at", -1).limit(limit)
    items: list[dict[str, Any]] = []
    async for case_doc in cursor:
        corr = str(case_doc.get("correlation_id") or "").strip()
        event_id = str(case_doc.get("event_id") or "").strip()
        event_doc = None
        if event_id:
            try:
                event_doc = await database.dlp_events_collection.find_one({"_id": ObjectId(event_id)})
            except (InvalidId, TypeError):
                event_doc = None
        if event_doc is None and corr:
            event_doc = await database.dlp_events_collection.find_one(
                {**tenant_f, "correlation_id": corr},
                sort=[("_id", -1)],
            )
        event_ser = _serialize_event(event_doc) if event_doc else {}
        case_ser = dlp_cases.serialize_case(case_doc)
        scan_path = event_ser.get("scan_path") or case_doc.get("scan_path")
        risk_action = event_ser.get("risk_action") or case_doc.get("risk_action")
        items.append(
            {
                **case_ser,
                "event_id": event_ser.get("id") or event_id or None,
                "triggered_rule": event_ser.get("triggered_rule"),
                "scan_path": scan_path,
                "risk_action": risk_action,
                "source_type": event_ser.get("source_type") or case_doc.get("source_type"),
                "dest_host": event_ser.get("dest_host"),
                "user_id": event_ser.get("user_id"),
                "verdict": event_ser.get("verdict"),
                "detect_only": _detect_only_badge(scan_path, risk_action),
            }
        )

    return {
        **dlp_cases.queue_status_payload(),
        "items": items,
        "count": len(items),
        "tenant_id": (principal.tenant_id or "global").strip() or "global",
    }


@router.post("/queue/seed")
async def seed_dlp_queue_row(
    body: QueueSeedBody,
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    """Lab/verify: insert a tap_stream alert ledger row + open queue case (source_type=seed)."""
    from ..dlp import cases as dlp_cases

    if not dlp_cases.queue_enabled():
        raise HTTPException(
            status_code=503,
            detail="FF_DLP_QUEUE is false — DLP compliance queue disabled",
        )
    if database.dlp_events_collection is None or database.dlp_cases_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")

    tenant_id = (principal.tenant_id or "global").strip() or "global"
    started = {
        "triggered_rule": body.triggered_rule.strip() or "pr20.queue.seed",
        "dest_host": body.dest_host.strip() or "seed.pr20.lab",
        "user_id_seed": body.user_id.strip() or "pr20-seed-user",
    }

    async def perform() -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        corr = f"pr20-seed-{now.strftime('%Y%m%dT%H%M%SZ')}-{ObjectId()}"
        doc = {
            "tenant_id": tenant_id,
            "correlation_id": corr,
            "timestamp": now,
            "user_id": body.user_id.strip() or "pr20-seed-user",
            "channel": "web",
            "triggered_rule": body.triggered_rule.strip() or "pr20.queue.seed",
            "risk_action": "alert",
            "verdict": "ALLOW",
            "scan_path": "tap_stream",
            "source_type": "seed",
            "dest_host": body.dest_host.strip() or "seed.pr20.lab",
            "filename_meta": "pr20-seed.txt",
            "content_length": 0,
            "match_count": 1,
            "masked_samples": ["[REDACTED]"],
            "scan_duration_ms": 0,
        }
        ins = await database.dlp_events_collection.insert_one(doc)
        event_id = str(ins.inserted_id)
        case_doc = await dlp_cases.upsert_case(
            tenant_id=tenant_id,
            correlation_id=corr,
            event_id=event_id,
            case_status="open",
            notes=body.notes,
            actor=principal.user_id or "admin",
            require_notes_on_close=False,
        )
        event_ser = _serialize_event({**doc, "_id": ins.inserted_id})
        return {
            "item": event_ser,
            "case": dlp_cases.serialize_case(case_doc),
            "source_type": "seed",
            "detect_only": _detect_only_badge("tap_stream", "alert"),
            **dlp_cases.queue_status_payload(),
            "tenant_id": tenant_id,
            "correlation_id": corr,
        }

    return await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant_id,
        action="dlp_queue_seed",
        started_details=started,
        perform=perform,
        completed_details=lambda out: {
            **started,
            "correlation_id": out.get("correlation_id"),
        },
    )


@router.get("/events/{event_id}")
async def get_dlp_event(
    event_id: str,
    all_tenants: bool = Query(False),
    principal: Identity = Depends(require_role("soc_reader")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    """Single DLP ledger row for Compliance case drawer (Wave 1b-cases + E2)."""
    if database.dlp_events_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")
    try:
        oid = ObjectId(event_id.strip())
    except InvalidId as exc:
        raise HTTPException(status_code=400, detail="event_id must be a valid ObjectId hex") from exc

    q: dict[str, Any] = {"_id": oid}
    q.update(_mongo_tenant_filter(principal, all_tenants=all_tenants))
    doc = await database.dlp_events_collection.find_one(q)
    if doc is None:
        raise HTTPException(status_code=404, detail="DLP event not found")
    item = _serialize_event(doc)
    tenant_id = str(doc.get("tenant_id") or (principal.tenant_id or "global")).strip() or "global"
    corr = str(item.get("correlation_id") or "").strip()
    from ..dlp import cases as dlp_cases

    case_doc = await dlp_cases.get_case_for_correlation(tenant_id, corr) if corr else None
    case_workflow = dlp_cases.serialize_case(
        case_doc,
        fallback=dlp_cases.default_case(
            tenant_id=tenant_id, correlation_id=corr, event_id=item.get("id")
        ),
    )
    return {
        "item": item,
        "case": {
            "correlation_id": item.get("correlation_id"),
            "user_id": item.get("user_id"),
            "device_id": item.get("device_id"),
            "sensitivity_class": item.get("sensitivity_class"),
            "justification": item.get("justification"),
            "scan_path": item.get("scan_path"),
            "risk_action": item.get("risk_action"),
            "evidence_status": item.get("evidence_status"),
            "evidence_uri": item.get("evidence_uri"),
            **case_workflow,
        },
        "tenant_id": tenant_id,
    }


@router.patch("/events/{event_id}/case")
async def patch_dlp_event_case(
    event_id: str,
    body: CasePatchBody,
    all_tenants: bool = Query(False),
    request: Request = None,
    principal: Identity = Depends(require_role("admin_or_soc")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    """E2: upsert SOC case workflow without mutating immutable ``dlp_events``."""
    if database.dlp_events_collection is None or database.dlp_cases_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")
    try:
        oid = ObjectId(event_id.strip())
    except InvalidId as exc:
        raise HTTPException(status_code=400, detail="event_id must be a valid ObjectId hex") from exc

    q: dict[str, Any] = {"_id": oid}
    q.update(_mongo_tenant_filter(principal, all_tenants=all_tenants))
    doc = await database.dlp_events_collection.find_one(q)
    if doc is None:
        raise HTTPException(status_code=404, detail="DLP event not found")
    corr = str(doc.get("correlation_id") or "").strip()
    if not corr:
        raise HTTPException(status_code=400, detail="event has no correlation_id")
    tenant_id = str(doc.get("tenant_id") or (principal.tenant_id or "global")).strip() or "global"
    from ..dlp import cases as dlp_cases

    status = body.case_status
    notes = body.notes
    if body.false_alarm is True:
        status = "dismissed"
        if not (notes or "").strip():
            raise HTTPException(
                status_code=400,
                detail="notes required when false_alarm=true (operator justification)",
            )
        notes = f"[false_alarm] {notes.strip()}"
    started = {
        "event_id": event_id,
        "correlation_id": corr,
        "case_status": status,
    }

    async def perform() -> dict[str, Any]:
        try:
            case_doc = await dlp_cases.upsert_case(
                tenant_id=tenant_id,
                correlation_id=corr,
                event_id=str(doc.get("_id")),
                case_status=status,
                assignee=body.assignee,
                notes=notes,
                actor=principal.user_id or "admin",
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        ser = dlp_cases.serialize_case(case_doc)
        return {
            "case": ser,
            "tenant_id": tenant_id,
            "false_alarm": bool(body.false_alarm),
            "detect_only": _detect_only_badge(doc.get("scan_path"), doc.get("risk_action")),
            "honesty": ser.get("honesty"),
            "claims": ser.get("claims"),
            "correlation_id": corr,
            "case_status": ser.get("case_status") or status,
        }

    return await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant_id,
        action="dlp_case_update",
        started_details=started,
        perform=perform,
        completed_details=lambda out: {
            "correlation_id": out.get("correlation_id") or corr,
            "case_status": out.get("case_status") or status,
            "event_id": event_id,
        },
    )


@router.get("/stats")
async def dlp_compliance_stats(
    hours: int = Query(24, ge=1, le=720),
    all_tenants: bool = Query(False),
    principal: Identity = Depends(require_role("soc_reader")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    """Summary KPIs for the DLP compliance dashboard."""
    if database.dlp_events_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")

    tenant_f = _mongo_tenant_filter(principal, all_tenants=all_tenants)
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    base_q: dict[str, Any] = {"timestamp": {"$gte": since}, **tenant_f}
    block_q = {**base_q, "verdict": {"$in": ["BLOCK", "block", "Block"]}}

    violations_coll = database.authenticated_collection("dlp_events")
    if violations_coll is None:
        violations_coll = database.dlp_events_collection

    async def _violations_count() -> int:
        return int(await violations_coll.count_documents(block_q))

    async def _top_rule_agg() -> str:
        pipeline = [
            {"$match": block_q},
            {"$group": {"_id": "$triggered_rule", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
            {"$limit": 1},
        ]
        agg_rows = await database.authenticated_aggregate("dlp_events", pipeline)
        for row in agg_rows:
            rule = row.get("_id")
            if rule:
                return str(rule)
        return "—"

    async def _streaming_len() -> int:
        if database.redis_client is None:
            return 0
        return int(
            await redis_call_or_none(database.redis_client.xlen, config.DLP_JOBS_STREAM_NAME) or 0
        )

    try:
        violations_r, top_rule_r, streaming_r = await asyncio.wait_for(
            asyncio.gather(
                _violations_count(),
                _top_rule_agg(),
                _streaming_len(),
                return_exceptions=True,
            ),
            timeout=_DLP_IO_TIMEOUT_SEC,
        )
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=504, detail="DLP stats query timed out") from exc

    if isinstance(violations_r, asyncio.CancelledError):
        raise violations_r
    if isinstance(top_rule_r, asyncio.CancelledError):
        raise top_rule_r
    if isinstance(streaming_r, asyncio.CancelledError):
        raise streaming_r

    if isinstance(violations_r, BaseException):
        raise HTTPException(status_code=503, detail="MongoDB count unavailable") from violations_r
    if isinstance(top_rule_r, BaseException):
        logger.warning("DLP stats aggregate failed token=%s", type(top_rule_r).__name__, exc_info=top_rule_r)
        raise HTTPException(status_code=503, detail="MongoDB aggregation unavailable") from top_rule_r

    violations = int(violations_r)
    top_rule = str(top_rule_r) if top_rule_r else "—"
    active_streaming = 0 if isinstance(streaming_r, BaseException) else int(streaming_r)
    if isinstance(streaming_r, BaseException):
        logger.warning("DLP stats redis xlen failed token=%s", type(streaming_r).__name__)

    return {
        "violations_intercepted": violations,
        "active_streaming_scans": active_streaming,
        "top_critical_trigger_rule": top_rule,
        "window_hours": hours,
        "tenant_id": (principal.tenant_id or "global").strip() or "global",
    }


@router.get("/exceptions")
async def list_dlp_exceptions(
    principal: Identity = Depends(require_role("soc_reader")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    tenant_id = (principal.tenant_id or "global").strip() or "global"
    items = await dlp_exceptions.list_exceptions(tenant_id)
    return {"items": items, "tenant_id": tenant_id}


@router.post("/exceptions")
async def create_dlp_exception(
    body: ExceptionBody,
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    tenant_id = (principal.tenant_id or "global").strip() or "global"
    started = {
        "indicator": body.indicator,
        "rule_id": body.rule_id,
        "reason": (body.reason or "")[:128],
    }

    async def perform() -> dict[str, Any]:
        try:
            return await dlp_exceptions.create_exception(
                tenant_id=tenant_id,
                indicator=body.indicator,
                rule_id=body.rule_id,
                reason=body.reason,
                created_by=principal.user_id or "admin",
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    return await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant_id,
        action="dlp_exception_create",
        started_details=started,
        perform=perform,
        completed_details=lambda saved: {
            "exception_id": saved.get("id") if isinstance(saved, dict) else None,
            "indicator": (saved or {}).get("indicator") if isinstance(saved, dict) else body.indicator,
            "rule_id": (saved or {}).get("rule_id") if isinstance(saved, dict) else body.rule_id,
        },
    )


@router.delete("/exceptions/{exception_id}")
async def delete_dlp_exception(
    exception_id: str,
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    tenant_id = (principal.tenant_id or "global").strip() or "global"
    started = {"exception_id": exception_id}

    async def perform() -> bool:
        ok = await dlp_exceptions.deactivate_exception(tenant_id=tenant_id, exception_id=exception_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Exception not found")
        return ok

    await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant_id,
        action="dlp_exception_delete",
        started_details=started,
        perform=perform,
        completed_details=lambda _ok: started,
    )
    return {"status": "deactivated", "exception_id": exception_id}
