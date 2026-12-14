"""Leader-only SIEM: tail high-value Mongo inserts and POST normalized JSON to SIEM_WEBHOOK_URL."""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

import httpx
from bson import ObjectId
from pymongo.errors import OperationFailure, PyMongoError

from .. import config, database
from ..async_runtime import create_tracked_task
from ..integrations.log_export import get_log_export_config, normalize_format, save_log_export_config
from ..integrations.export_buffer import drain_spill_batch, export_buffer_stats, spill_export_event
from ..integrations.siem_format import format_event_line, syslog_frame

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class _SiemWorkItem:
    """Change-stream event queued for non-blocking webhook delivery."""

    label: str
    resume_token: dict[str, Any]
    event: dict[str, Any]


def _resume_redis_key(label: str) -> str:
    return f"swg:siem:resume:{label}"


async def _load_resume_token(label: str) -> dict[str, Any] | None:
    """Load Mongo change-stream ``resume_after`` token from Redis (best-effort)."""
    r = database.redis_client
    if r is None:
        return None
    try:
        raw = await r.get(_resume_redis_key(label))
        if not raw:
            return None
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        logger.warning("SIEM resume token load failed for %s", label, exc_info=True)
        return None


async def _save_resume_token(label: str, token: dict[str, Any]) -> None:
    """Persist last successfully delivered change-stream ``_id`` for ``resume_after``."""
    if not token:
        return
    r = database.redis_client
    if r is None:
        return
    try:
        await r.set(_resume_redis_key(label), json.dumps(_json_safe(token)))
    except Exception:
        logger.warning("SIEM resume token save failed for %s", label, exc_info=True)


async def _clear_resume_token(label: str) -> None:
    """Drop a resume token that the oplog no longer has (HistoryLost)."""
    r = database.redis_client
    if r is None:
        return
    try:
        await r.delete(_resume_redis_key(label))
    except Exception:
        logger.warning("SIEM resume token clear failed for %s", label, exc_info=True)


SIEM_SCHEMA_VERSION = 1
_HISTORY_LOST_CODES = frozenset({286, 280})  # ChangeStreamHistoryLost / InvalidResumeToken
_audit_checkpoint_hook_installed = False

# URLs/hostnames we never forward to customer SIEM (platform/docker noise).
_EXPORT_NOISE_SUBSTRINGS = (
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "docker.internal",
    "kubernetes",
    "grafana",
    "prometheus",
    "loki",
    "tempo",
    "sidecar-a",
    "sidecar-b",
    "envoy-a",
    "envoy-b",
    "mongo",
    "redis",
    "haproxy",
    ":9100",
    ":9090",
)


def _is_customer_export_noise(event: dict[str, Any]) -> bool:
    """Drop platform health / internal URLs from customer export plane."""
    url = str(event.get("url") or "").lower()
    if not url:
        return False
    return any(n in url for n in _EXPORT_NOISE_SUBSTRINGS)

ADMIN_INSERT_PIPELINE: list[dict[str, Any]] = [
    {"$match": {"operationType": "insert"}},
]
REQUEST_BLOCK_PIPELINE: list[dict[str, Any]] = [
    {
        "$match": {
            "operationType": "insert",
            "fullDocument.verdict": "block",
        }
    }
]
OFFLINE_BLOCK_PIPELINE: list[dict[str, Any]] = [
    {
        "$match": {
            "operationType": "insert",
            "fullDocument.action": "blocked",
        }
    }
]
DLP_INSERT_PIPELINE: list[dict[str, Any]] = [
    {"$match": {"operationType": "insert"}},
]
DLP_CASE_PIPELINE: list[dict[str, Any]] = [
    {"$match": {"operationType": {"$in": ["insert", "update", "replace"]}}},
]
INVESTIGATION_CASE_PIPELINE: list[dict[str, Any]] = [
    {"$match": {"operationType": {"$in": ["insert", "update", "replace"]}}},
]
# Notifications inbox: the row is rewritten on every 30 s sync (last_seen), so forward only real
# state changes — a new problem, a re-open (count), acknowledged, resolved.
NOTIFICATION_PIPELINE: list[dict[str, Any]] = [
    {
        "$match": {
            "$or": [
                {"operationType": "insert"},
                {"updateDescription.updatedFields.state": {"$exists": True}},
                {"updateDescription.updatedFields.count": {"$exists": True}},
            ]
        }
    }
]


def _json_safe(value: Any) -> Any:
    """Recursively convert BSON/ObjectId/datetime values for JSON serialization."""
    if isinstance(value, ObjectId):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_safe(v) for v in value]
    return value


def _iso_utc(ts: Any) -> str:
    """Format a timestamp as an ISO-8601 UTC string (naive datetimes assumed UTC)."""
    if isinstance(ts, datetime):
        if ts.tzinfo is None:
            return ts.replace(tzinfo=timezone.utc).isoformat()
        return ts.isoformat()
    return str(ts)


def _mongo_id(doc: dict[str, Any]) -> str:
    """Return the string form of a MongoDB document ``_id``, or empty if missing."""
    _id = doc.get("_id")
    return str(_id) if _id is not None else ""


def _url_from_admin_details(details: dict[str, Any] | None) -> str | None:
    """Derive a display URL from admin audit ``details`` (``raw_url`` or ``domain``)."""
    if not details:
        return None
    raw = details.get("raw_url")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    dom = details.get("domain")
    if isinstance(dom, str) and dom.strip():
        return f"https://{dom.strip()}/"
    return None


def siem_event_from_admin_audit(fd: dict[str, Any]) -> dict[str, Any]:
    """Map an ``admin_audit`` insert document to the normalized SIEM event schema."""
    details = dict(fd.get("details") or {})
    return {
        "schema_version": SIEM_SCHEMA_VERSION,
        "timestamp": _iso_utc(fd.get("timestamp")),
        "event_type": "admin_action",
        "url": _url_from_admin_details(details),
        "tenant_id": str(fd.get("tenant_id") or "global"),
        "user_id": str(fd.get("user_id") or "unknown"),
        "score": None,
        "verdict": None,
        "admin_user": str(fd.get("user_id") or "unknown"),
        "details": {"action": fd.get("action"), **_json_safe(details)},
        "audit_seq": fd.get("seq"),
        "source": {"collection": "admin_audit", "mongo_id": _mongo_id(fd)},
    }


def siem_event_from_request(fd: dict[str, Any]) -> dict[str, Any] | None:
    """Map a blocked ``requests`` insert to a SIEM block event, or ``None`` if not blocked."""
    if fd.get("verdict") != "block":
        return None
    details: dict[str, Any] = {}
    for k in ("edge_score", "heavy_score", "ja3_hash", "client_ip", "decided_by", "device_id"):
        if k in fd and fd[k] is not None and str(fd[k]).strip() != "":
            details[k] = fd[k]
    pt = fd.get("page_text")
    if isinstance(pt, str) and pt:
        details["page_text_excerpt"] = pt[:2000]
    client_ip = str(fd.get("client_ip") or "").strip() or None
    decided_by = str(fd.get("decided_by") or "").strip() or None
    device_id = str(fd.get("device_id") or "").strip() or None
    return {
        "schema_version": SIEM_SCHEMA_VERSION,
        "timestamp": _iso_utc(fd.get("timestamp")),
        "event_type": "block",
        "url": fd.get("url"),
        "tenant_id": str(fd.get("tenant_id") or "global"),
        "user_id": str(fd.get("user_id") or "anonymous"),
        "score": fd.get("final_score"),
        "verdict": "block",
        "admin_user": None,
        "client_ip": client_ip,
        "decided_by": decided_by,
        "device_id": device_id,
        "details": _json_safe(details),
        "audit_seq": None,
        "channel": str(fd.get("channel") or "web"),
        "source": {"collection": "requests", "mongo_id": _mongo_id(fd)},
    }


def siem_event_from_audit_checkpoint(
    doc: dict[str, Any], *, box_public_pem: str = ""
) -> dict[str, Any]:
    """Map a signed admin-trail checkpoint to a SIEM ``audit_checkpoint`` event (F-114)."""
    cp = doc.get("checkpoint") if isinstance(doc.get("checkpoint"), dict) else {}
    return {
        "schema_version": SIEM_SCHEMA_VERSION,
        "timestamp": _iso_utc(doc.get("timestamp") or datetime.now(timezone.utc)),
        "event_type": "audit_checkpoint",
        "url": None,
        "tenant_id": "global",
        "user_id": "system",
        "score": None,
        "verdict": None,
        "admin_user": None,
        "details": _json_safe(
            {
                "seq_from": cp.get("seq_from"),
                "seq_to": cp.get("seq_to") or doc.get("_id"),
                "rows": cp.get("rows"),
                "head_hash": cp.get("head_hash") or cp.get("hash"),
                "prev_checkpoint": cp.get("prev_checkpoint"),
                "signature_b64": doc.get("signature_b64"),
                "box_public_pem": (box_public_pem or "")[:4096],
                "how_to_verify": (
                    "Hold this event's signature_b64 and box_public_pem. Later, re-hash the "
                    "checkpoint fields (seq_from/seq_to/rows/head_hash/prev_checkpoint) with the "
                    "same canonical bytes the box signs, and verify the signature with the PEM. "
                    "A later trail that still chains to this head_hash matches this SIEM anchor."
                ),
            }
        ),
        "audit_seq": cp.get("seq_to") or doc.get("_id"),
        "source": {"collection": "admin_audit_checkpoints", "mongo_id": str(doc.get("_id") or "")},
    }


def siem_event_gap(*, label: str, gap_from: str | None = None) -> dict[str, Any]:
    """Oplog HistoryLost gap marker: time range known, count unknown (F-039)."""
    now = datetime.now(timezone.utc).isoformat()
    return {
        "schema_version": SIEM_SCHEMA_VERSION,
        "timestamp": now,
        "event_type": "gap",
        "url": None,
        "tenant_id": "global",
        "user_id": "system",
        "score": None,
        "verdict": None,
        "admin_user": None,
        "details": {
            "label": label,
            "time_range": {"from": gap_from, "to": now},
            "from": gap_from,
            "to": now,
            "count": "unknown",
            "count_unknown": True,
            "reason": "ChangeStreamHistoryLost",
        },
        "audit_seq": None,
        "source": {"collection": "siem_gap", "mongo_id": label},
    }


def siem_event_from_offline_heavy(fd: dict[str, Any]) -> dict[str, Any] | None:
    """Map an offline heavy ``action=blocked`` row to a SIEM event, or ``None`` otherwise."""
    if fd.get("action") != "blocked":
        return None
    return {
        "schema_version": SIEM_SCHEMA_VERSION,
        "timestamp": _iso_utc(fd.get("timestamp")),
        "event_type": "offline_block",
        "url": fd.get("url"),
        "tenant_id": str(fd.get("tenant_id") or "global"),
        "user_id": str(fd.get("user_id") or "anonymous"),
        "score": fd.get("final_score"),
        "verdict": "block",
        "admin_user": None,
        "details": _json_safe(
            {
                "heavy_score": fd.get("heavy_score"),
                "milvus_sim": fd.get("milvus_sim"),
                "final_score": fd.get("final_score"),
                "action": fd.get("action"),
            }
        ),
        "audit_seq": None,
        "source": {"collection": "offline_heavy_actions", "mongo_id": _mongo_id(fd)},
    }


def siem_event_from_dlp(fd: dict[str, Any]) -> dict[str, Any] | None:
    """Map a ``dlp_events`` insert (web/email/endpoint/partner) to a SIEM event."""
    channel = str(fd.get("channel") or "web").lower()
    verdict = str(fd.get("verdict") or "ALLOW").upper()
    # Forward blocks always; endpoint/partner visibility always; web allows only when match_count>0.
    if verdict not in ("BLOCK",) and channel not in ("endpoint", "partner"):
        if int(fd.get("match_count") or 0) <= 0:
            return None
    return {
        "schema_version": SIEM_SCHEMA_VERSION,
        "timestamp": _iso_utc(fd.get("timestamp")),
        "event_type": "dlp",
        "url": fd.get("dest_host") or fd.get("dest_label"),
        "tenant_id": str(fd.get("tenant_id") or "global"),
        "user_id": str(fd.get("user_id") or "anonymous"),
        "score": None,
        "verdict": verdict.lower(),
        "admin_user": None,
        "details": _json_safe(
            {
                "channel": channel,
                "triggered_rule": fd.get("triggered_rule"),
                "filename_meta": fd.get("filename_meta"),
                "file_hash": fd.get("file_hash"),
                "dest_class": fd.get("dest_class"),
                "sensitivity_class": fd.get("sensitivity_class"),
                "device_id": fd.get("device_id"),
                "severity": fd.get("severity"),
                "partner_source": fd.get("partner_source"),
                "risk_action": fd.get("risk_action"),
                # Append-only case context for SOC deep-links (shared SIEM envelope).
                "evidence_uri": fd.get("evidence_uri"),
                "correlation_id": fd.get("correlation_id"),
                "scan_path": fd.get("scan_path"),
                # E2/E6: optional case fields when joined onto the ledger row.
                "case_id": fd.get("case_id"),
                "case_status": fd.get("case_status"),
                "case_assignee": fd.get("case_assignee") or fd.get("assignee"),
            }
        ),
        "audit_seq": None,
        "source": {"collection": "dlp_events", "mongo_id": _mongo_id(fd)},
    }


def siem_event_from_dlp_case(fd: dict[str, Any]) -> dict[str, Any] | None:
    """E6: map ``dlp_cases`` upsert/insert to a SIEM case-update event (shared envelope)."""
    corr = fd.get("correlation_id")
    if not corr:
        return None
    status = str(fd.get("case_status") or "new").lower()
    return {
        "schema_version": SIEM_SCHEMA_VERSION,
        "timestamp": _iso_utc(fd.get("updated_at") or fd.get("created_at")),
        "event_type": "dlp_case",
        "url": None,
        "tenant_id": str(fd.get("tenant_id") or "global"),
        "user_id": str(fd.get("assignee") or "unassigned"),
        "score": None,
        "verdict": status,
        "admin_user": fd.get("assignee"),
        "details": _json_safe(
            {
                "correlation_id": corr,
                "event_id": fd.get("event_id"),
                "case_status": status,
                "assignee": fd.get("assignee"),
                "notes": (fd.get("notes") or "")[:500] or None,
            }
        ),
        "audit_seq": None,
        "source": {"collection": "dlp_cases", "mongo_id": _mongo_id(fd)},
    }


def siem_event_from_notification(fd: dict[str, Any]) -> dict[str, Any] | None:
    """Notifications inbox → SIEM: one event per state change (open / acknowledged / resolved).

    Appliance health and security problems with category, occurrence count and what to do. No browsing
    URLs or personal data beyond the acknowledging admin's id."""
    key = fd.get("_id")
    state = str(fd.get("state") or "")
    if not key or state not in ("open", "acknowledged", "resolved"):
        return None
    when = {"resolved": fd.get("resolved_at"), "acknowledged": fd.get("acked_at")}.get(state) or fd.get("opened_at") or fd.get("last_seen")
    return {
        "schema_version": SIEM_SCHEMA_VERSION,
        "timestamp": _iso_utc(when),
        "event_type": "notification",
        "url": None,
        "tenant_id": "global",
        "user_id": "system",
        "score": None,
        "verdict": state,
        "admin_user": fd.get("acked_by") if state == "acknowledged" else None,
        "details": _json_safe(
            {
                "problem_id": str(key),
                "name": fd.get("name"),
                "title": fd.get("title"),
                "category": fd.get("category"),
                "severity": fd.get("severity"),
                "state": state,
                "occurrence": int(fd.get("count") or 1),
                "what_to_do": (fd.get("what_to_do") or "")[:500] or None,
                "source": fd.get("source"),
            }
        ),
        "audit_seq": None,
        "source": {"collection": "notifications_inbox", "mongo_id": str(key)},
    }


def siem_event_from_investigation_case(fd: dict[str, Any]) -> dict[str, Any] | None:
    """PR16: map ``investigation_cases`` to a One Story SIEM event (CEF/LEEF/JSON)."""
    case_id = _mongo_id(fd)
    if not case_id:
        return None
    hosts = list(fd.get("hosts") or [])
    files = list(fd.get("files") or [])
    return {
        "schema_version": SIEM_SCHEMA_VERSION,
        "timestamp": _iso_utc(fd.get("updated_at") or fd.get("created_at")),
        "event_type": "investigation_case",
        "url": hosts[0] if hosts else None,
        "tenant_id": str(fd.get("tenant_id") or "global"),
        "user_id": str(fd.get("person") or "unattributed"),
        "score": None,
        "verdict": str(fd.get("status") or "open"),
        "admin_user": None,
        "details": _json_safe(
            {
                "case_id": case_id,
                "trace_id": fd.get("trace_id"),
                "device_id": fd.get("device_id"),
                "hostname": fd.get("hostname"),
                "person": fd.get("person"),
                "site": fd.get("site"),
                "hosts": hosts,
                "qnames": list(fd.get("qnames") or []),
                "files": files,
                "sources": list(fd.get("sources") or []),
                "status": fd.get("status"),
            }
        ),
        "audit_seq": None,
        "source": {"collection": "investigation_cases", "mongo_id": case_id},
        "honesty": (
            "Sends to your SIEM — does not replace SIEM. "
            "Off-box CEF/LEEF/JSON only; not WORM/HSM storage."
        ),
    }


async def send_syslog_lines(lines: list[str], *, host: str, port: int) -> bool:
    """UDP syslog send (best-effort). Returns True if all datagrams were queued."""
    if not host or not lines:
        return False
    try:
        loop = asyncio.get_running_loop()
        transport, _protocol = await loop.create_datagram_endpoint(
            asyncio.DatagramProtocol, remote_addr=(host, int(port))
        )
        try:
            for line in lines:
                transport.sendto(syslog_frame(line))
            return True
        finally:
            transport.close()
    except Exception:
        logger.warning("syslog send failed host=%s port=%s", host, port, exc_info=True)
        return False


async def _destination_ready() -> bool:
    """True when webhook env or admin log-export (webhook/syslog) is configured."""
    cfg = await get_log_export_config()
    if cfg.get("enabled"):
        dest = str(cfg.get("destination_type") or "none")
        if dest == "webhook" and str(cfg.get("webhook_url") or "").strip():
            return True
        if dest == "syslog" and str(cfg.get("syslog_host") or "").strip():
            return True
    return bool((config.SIEM_WEBHOOK_URL or "").strip())


async def _siem_redis_mirror(success: bool, correlation: Any) -> None:
    """Lightweight NOC signals (best-effort; never raises)."""
    try:
        r = database.redis_client
        ts = datetime.now(timezone.utc).isoformat()
        if success:
            await r.set("swg:siem:last_success_ts", ts)
            if correlation is not None:
                await r.set("swg:siem:last_success_seq", str(correlation))
            await r.incr("swg:siem:delivery_success_total")
        else:
            await r.set("swg:siem:last_failure_ts", ts)
            await r.incr("swg:siem:delivery_failure_total")
    except Exception:
        pass


async def _resolve_webhook_url() -> str | None:
    """Customer log-export webhook overrides SIEM_WEBHOOK_URL when enabled."""
    cfg = await get_log_export_config()
    if cfg.get("enabled") and cfg.get("destination_type") == "webhook":
        url = str(cfg.get("webhook_url") or "").strip()
        if url:
            return url
    fallback = (config.SIEM_WEBHOOK_URL or "").strip()
    return fallback or None


async def _deliver_siem_events(client: httpx.AsyncClient, events: list[dict[str, Any]]) -> bool:
    """Route batch to syslog (CEF/LEEF/JSON) or webhook based on log-export config."""
    if not events:
        return True
    cfg = await get_log_export_config()
    if cfg.get("enabled") and str(cfg.get("destination_type") or "") == "syslog":
        host = str(cfg.get("syslog_host") or "").strip()
        port = int(cfg.get("syslog_port") or 514)
        fmt = normalize_format(str(cfg.get("format") or "json"))
        if not host:
            return False
        lines = [format_event_line(e, fmt) for e in events]
        ok = await send_syslog_lines(lines, host=host, port=port)
        if ok:
            await _siem_redis_mirror(True, len(events))
            with contextlib.suppress(Exception):
                await save_log_export_config({"circuit_state": "closed", "last_error": ""})
        else:
            await _siem_redis_mirror(False, len(events))
            for event in events:
                await spill_export_event(event)
            await _trip_circuit(f"syslog_send_failed:{host}:{port}")
        return ok
    return await _post_siem_batch(client, events)


async def _circuit_open() -> bool:
    cfg = await get_log_export_config()
    return str(cfg.get("circuit_state") or "closed") == "open"


async def _trip_circuit(last_error: str) -> None:
    try:
        await save_log_export_config(
            {"circuit_state": "open", "last_error": (last_error or "")[:500]}
        )
    except Exception:
        logger.warning("SIEM circuit trip persist failed", exc_info=True)


async def _batch_settings() -> tuple[int, float]:
    """In-memory batch size and flush interval from admin log-export config."""
    cfg = await get_log_export_config()
    size = max(1, min(500, int(cfg.get("batch_size") or 100)))
    interval = max(0.5, min(120.0, float(cfg.get("batch_interval_sec") or 5)))
    return size, interval


def _encode_batch_payload(events: list[dict[str, Any]]) -> tuple[bytes, dict[str, str]]:
    """Build gzip-compressed JSON batch body and HTTP headers."""
    envelope = {
        "schema_version": SIEM_SCHEMA_VERSION,
        "batch": True,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "count": len(events),
        "events": events,
    }
    raw = json.dumps(envelope, separators=(",", ":"), default=str).encode("utf-8")
    compressed = gzip.compress(raw, compresslevel=6)
    headers = {
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
        "X-SWG-Export-Count": str(len(events)),
    }
    return compressed, headers


async def _post_siem_batch(client: httpx.AsyncClient, events: list[dict[str, Any]]) -> bool:
    """POST a gzip-compressed event batch with retries; spill + circuit on exhaustion."""
    if not events:
        return True
    if await _circuit_open():
        logger.warning("SIEM batch delivery skipped — log export circuit open")
        return False
    if len(events) == 1:
        return await _post_siem_event(client, events[0])

    max_a = config.SIEM_WEBHOOK_MAX_ATTEMPTS
    base = max(0.05, float(config.SIEM_WEBHOOK_BACKOFF_BASE_SEC))
    cap = max(base, float(config.SIEM_WEBHOOK_BACKOFF_CAP_SEC))
    url = await _resolve_webhook_url()
    if not url:
        return False

    body_bytes, headers = _encode_batch_payload(events)
    last_exc: BaseException | None = None
    last_status: int | None = None
    for attempt in range(max_a):
        try:
            r = await client.post(url, content=body_bytes, headers=headers, timeout=30.0)
            last_status = r.status_code
            if 200 <= r.status_code < 300:
                await _siem_redis_mirror(True, len(events))
                with contextlib.suppress(Exception):
                    await save_log_export_config({"circuit_state": "closed", "last_error": ""})
                return True
            logger.warning(
                "SIEM batch webhook non-success attempt=%s/%s status=%s count=%s",
                attempt + 1,
                max_a,
                r.status_code,
                len(events),
            )
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            logger.warning(
                "SIEM batch webhook POST failed attempt=%s/%s err=%s count=%s",
                attempt + 1,
                max_a,
                exc,
                len(events),
            )
        if attempt < max_a - 1:
            delay = min(cap, base * (2**attempt))
            await asyncio.sleep(delay)

    err_s = repr(last_exc) if last_exc else f"http_status={last_status}"
    logger.error(
        "SIEM batch webhook exhausted attempts=%s count=%s last_error=%s",
        max_a,
        len(events),
        err_s,
    )
    await _siem_redis_mirror(False, len(events))
    for event in events:
        await spill_export_event(event)
    await _dead_letter_enqueue(
        siem_event={"batch": True, "count": len(events), "events": events[:5]},
        attempts=max_a,
        last_status_code=last_status,
        last_error=err_s,
    )
    await _trip_circuit(err_s)
    return False


async def _flush_siem_batch(http_client: httpx.AsyncClient, items: list[_SiemWorkItem]) -> None:
    """Deliver one in-memory batch and advance resume tokens for successful events."""
    if not items:
        return
    deliverable = [it for it in items if not _is_customer_export_noise(it.event)]
    skipped = [it for it in items if _is_customer_export_noise(it.event)]
    for it in skipped:
        await _save_resume_token(it.label, it.resume_token)

    if not deliverable:
        return

    events = [it.event for it in deliverable]
    ok = await _deliver_siem_events(http_client, events)
    if ok:
        for it in deliverable:
            await _save_resume_token(it.label, it.resume_token)


async def _dead_letter_enqueue(
    *,
    siem_event: dict[str, Any],
    attempts: int,
    last_status_code: int | None,
    last_error: str | None,
) -> None:
    """Persist a failed webhook delivery to the SIEM dead-letter collection."""
    coll = database.siem_dead_letter_collection
    if coll is None:
        return
    try:
        await coll.insert_one(
            {
                "failed_at": datetime.now(timezone.utc),
                "attempts": attempts,
                "last_status_code": last_status_code,
                "last_error": (last_error or "")[:4000],
                "siem_event": siem_event,
                "webhook_url_host": (config.SIEM_WEBHOOK_URL or "")[:256],
            }
        )
    except Exception:
        logger.exception("SIEM dead-letter insert failed")


async def _post_siem_event(client: httpx.AsyncClient, body: dict[str, Any]) -> bool:
    """POST one SIEM event with exponential backoff; mirror metrics and DLQ on failure."""
    if await _circuit_open():
        logger.warning("SIEM delivery skipped — log export circuit open")
        return False
    max_a = config.SIEM_WEBHOOK_MAX_ATTEMPTS
    base = max(0.05, float(config.SIEM_WEBHOOK_BACKOFF_BASE_SEC))
    cap = max(base, float(config.SIEM_WEBHOOK_BACKOFF_CAP_SEC))
    url = await _resolve_webhook_url()
    if not url:
        return False
    last_exc: BaseException | None = None
    last_status: int | None = None
    for attempt in range(max_a):
        try:
            r = await client.post(url, json=body, timeout=30.0)
            last_status = r.status_code
            if 200 <= r.status_code < 300:
                corr = body.get("audit_seq")
                if corr is None:
                    corr = body.get("source", {}).get("mongo_id")
                await _siem_redis_mirror(True, corr)
                with contextlib.suppress(Exception):
                    await save_log_export_config({"circuit_state": "closed", "last_error": ""})
                return True
            logger.warning(
                "SIEM webhook non-success attempt=%s/%s status=%s audit_seq=%s mongo_id=%s",
                attempt + 1,
                max_a,
                r.status_code,
                body.get("audit_seq"),
                (body.get("source") or {}).get("mongo_id"),
            )
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            logger.warning(
                "SIEM webhook POST failed attempt=%s/%s err=%s",
                attempt + 1,
                max_a,
                exc,
            )
        if attempt < max_a - 1:
            delay = min(cap, base * (2**attempt))
            await asyncio.sleep(delay)
    err_s = repr(last_exc) if last_exc else f"http_status={last_status}"
    logger.error(
        "SIEM webhook exhausted attempts=%s last_status=%s last_error=%s",
        max_a,
        last_status,
        err_s,
    )
    corr = body.get("audit_seq")
    if corr is None:
        corr = body.get("source", {}).get("mongo_id")
    await _siem_redis_mirror(False, corr)
    await spill_export_event(body)
    await _dead_letter_enqueue(
        siem_event=body,
        attempts=max_a,
        last_status_code=last_status,
        last_error=err_s,
    )
    await _trip_circuit(err_s)
    return False


def _siem_stop_requested() -> bool:
    """Return True when shutdown was signaled or background leadership was lost."""
    ev = database.shutdown_event
    if ev is not None and ev.is_set():
        return True
    return not database.background_leader


async def _siem_batch_delivery_worker(
    queue: asyncio.Queue[_SiemWorkItem | None],
    http_client: httpx.AsyncClient,
) -> None:
    """Accumulate change-stream events in memory; flush gzip batch on size or interval."""
    batch: list[_SiemWorkItem] = []
    while True:
        if _siem_stop_requested():
            if batch:
                await _flush_siem_batch(http_client, batch)
            return

        batch_size, batch_interval = await _batch_settings()
        try:
            if batch:
                item = await asyncio.wait_for(queue.get(), timeout=batch_interval)
            else:
                item = await queue.get()
        except asyncio.TimeoutError:
            await _flush_siem_batch(http_client, batch)
            batch.clear()
            continue

        try:
            if item is None:
                if batch:
                    await _flush_siem_batch(http_client, batch)
                return
            if _siem_stop_requested():
                batch.append(item)
                await _flush_siem_batch(http_client, batch)
                return
            batch.append(item)
            if len(batch) >= batch_size:
                await _flush_siem_batch(http_client, batch)
                batch.clear()
        finally:
            queue.task_done()


async def _enqueue_siem_event(
    queue: asyncio.Queue[_SiemWorkItem | None],
    *,
    label: str,
    resume_token: dict[str, Any],
    event: dict[str, Any],
) -> None:
    """Enqueue one SIEM event; spill to disk when queue is full."""
    if _is_customer_export_noise(event):
        return
    work = _SiemWorkItem(label=label, resume_token=resume_token, event=event)
    timeout = config.SIEM_QUEUE_PUT_TIMEOUT_SECONDS
    try:
        await asyncio.wait_for(queue.put(work), timeout=timeout)
    except asyncio.TimeoutError:
        logger.error(
            "SIEM delivery queue full (%s); spilling event label=%s mongo_id=%s",
            config.SIEM_DELIVERY_QUEUE_SIZE,
            label,
            (event.get("source") or {}).get("mongo_id"),
        )
        await spill_export_event(event)


def _is_history_lost(exc: BaseException) -> bool:
    if isinstance(exc, OperationFailure):
        return int(getattr(exc, "code", 0) or 0) in _HISTORY_LOST_CODES
    if isinstance(exc, PyMongoError):
        name = type(exc).__name__
        return "HistoryLost" in name or "InvalidResumeToken" in name
    return False


async def _record_history_lost_gap(
    queue: asyncio.Queue[_SiemWorkItem | None],
    *,
    label: str,
    gap_from: str | None,
) -> None:
    """Emit a SIEM gap event and an inbox warning, then continue from now."""
    event = siem_event_gap(label=label, gap_from=gap_from)
    await _enqueue_siem_event(
        queue,
        label=label,
        resume_token={},
        event=event,
    )
    try:
        from ..notifications import inbox as notifications_inbox

        await notifications_inbox.upsert_firing(
            f"siem:oplog_gap:{label}",
            source="siem",
            name="siem.oplog_gap",
            severity="warning",
            summary=f"SIEM change stream {label} lost its resume token; a gap was recorded and the feed resumed from now.",
            labels={"label": label},
        )
    except Exception:
        logger.warning("SIEM gap inbox notify failed for %s", label, exc_info=True)


async def _consume_insert_stream(
    coll,
    pipeline: list[dict[str, Any]],
    map_fn: Callable[[dict[str, Any]], dict[str, Any] | None],
    label: str,
    queue: asyncio.Queue[_SiemWorkItem | None],
    *,
    ops: frozenset[str] | None = None,
) -> None:
    """Watch a MongoDB collection; enqueue SIEM events with ``resume_after`` continuity.

    Reconnects with backoff on stream errors until leadership or shutdown ends.
    Default ops=insert only; pass ops including update/replace for ``dlp_cases``.
    On HistoryLost: record a gap, clear the token, resume from now (never stall).
    """
    allowed = ops or frozenset({"insert"})
    reconnect_backoff = [5.0, 15.0, 45.0]
    err_idx = -1
    skip_resume = False
    gap_from: str | None = None
    while database.background_leader and not (
        database.shutdown_event is not None and database.shutdown_event.is_set()
    ):
        cs = None
        try:
            watch_kwargs: dict[str, Any] = {
                "pipeline": pipeline,
                "full_document": "updateLookup",
            }
            resume_after = None if skip_resume else await _load_resume_token(label)
            if resume_after:
                watch_kwargs["resume_after"] = resume_after
                gap_from = datetime.now(timezone.utc).isoformat()
                logger.info("SIEM change stream %s resuming after stored token", label)
            cs = coll.watch(**watch_kwargs)
            err_idx = -1
            skip_resume = False
            async for change in cs:
                if _siem_stop_requested():
                    return
                if change.get("operationType") not in allowed:
                    continue
                fd = change.get("fullDocument")
                if not fd:
                    continue
                event = map_fn(fd)
                if event is None:
                    continue
                resume_id = change.get("_id")
                if not isinstance(resume_id, dict):
                    continue
                await _enqueue_siem_event(
                    queue,
                    label=label,
                    resume_token=resume_id,
                    event=event,
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if _is_history_lost(exc):
                logger.error(
                    "SIEM change stream %s HistoryLost; recording gap and resuming from now",
                    label,
                    exc_info=True,
                )
                await _clear_resume_token(label)
                await _record_history_lost_gap(queue, label=label, gap_from=gap_from)
                skip_resume = True
                err_idx = -1
                if _siem_stop_requested():
                    return
                await asyncio.sleep(0.05)
                continue
            logger.exception("SIEM change stream %s failed (reconnecting)", label)
            err_idx = min(err_idx + 1, len(reconnect_backoff) - 1)
            if _siem_stop_requested():
                return
            await asyncio.sleep(reconnect_backoff[err_idx])
        finally:
            if cs is not None:
                with contextlib.suppress(Exception):
                    await cs.close()
        if _siem_stop_requested():
            return
        await asyncio.sleep(0.05)


async def _siem_spill_drain_loop(http_client: httpx.AsyncClient) -> None:
    """Retry events from bounded disk spill when webhook delivery is healthy."""
    interval = max(2.0, float(config.SIEM_EXPORT_DRAIN_INTERVAL_SEC))
    while not _siem_stop_requested():
        await asyncio.sleep(interval)
        if await _circuit_open():
            continue
        if not await _destination_ready():
            continue
        batch = await drain_spill_batch()
        if not batch:
            continue
        filtered = [e for e in batch if not _is_customer_export_noise(e)]
        if not filtered:
            continue
        await _deliver_siem_events(http_client, filtered)


async def _parallel_siem_consumers(http_client: httpx.AsyncClient) -> None:
    """Run change-stream readers and bounded webhook delivery workers concurrently."""
    admin = database.admin_audit_collection
    reqs = database.mongo_collection
    offline = database.offline_heavy_actions_collection
    dlp = database.dlp_events_collection
    dlp_cases = database.dlp_cases_collection
    inv_cases = database.investigation_cases_collection
    queue: asyncio.Queue[_SiemWorkItem | None] = asyncio.Queue(maxsize=config.SIEM_DELIVERY_QUEUE_SIZE)

    delivery_tasks = [
        create_tracked_task(_siem_batch_delivery_worker(queue, http_client), name="siem_batch_delivery")
    ]
    drain_task = create_tracked_task(_siem_spill_drain_loop(http_client), name="siem_spill_drain")
    consumer_tasks: list[asyncio.Task[None]] = [
        create_tracked_task(
            _consume_insert_stream(
                admin, ADMIN_INSERT_PIPELINE, siem_event_from_admin_audit, "admin_audit", queue
            ),
            name="siem_consumer_admin_audit",
        ),
        create_tracked_task(
            _consume_insert_stream(
                reqs, REQUEST_BLOCK_PIPELINE, siem_event_from_request, "requests(block)", queue
            ),
            name="siem_consumer_requests",
        ),
        create_tracked_task(
            _consume_insert_stream(
                offline,
                OFFLINE_BLOCK_PIPELINE,
                siem_event_from_offline_heavy,
                "offline_heavy_actions(blocked)",
                queue,
            ),
            name="siem_consumer_offline_heavy",
        ),
    ]
    if dlp is not None:
        consumer_tasks.append(
            create_tracked_task(
                _consume_insert_stream(
                    dlp, DLP_INSERT_PIPELINE, siem_event_from_dlp, "dlp_events", queue
                ),
                name="siem_consumer_dlp_events",
            )
        )
    if dlp_cases is not None:
        consumer_tasks.append(
            create_tracked_task(
                _consume_insert_stream(
                    dlp_cases,
                    DLP_CASE_PIPELINE,
                    siem_event_from_dlp_case,
                    "dlp_cases",
                    queue,
                    ops=frozenset({"insert", "update", "replace"}),
                ),
                name="siem_consumer_dlp_cases",
            )
        )
    # Notifications (appliance problems) → SIEM, gated by the log-export "include notifications" flag.
    if reqs is not None:
        notif = reqs.database["notifications_inbox"]

        async def _gated_notification_consumer() -> None:
            while database.background_leader and not (
                database.shutdown_event is not None and database.shutdown_event.is_set()
            ):
                cfg = await get_log_export_config()
                if cfg.get("enabled") and cfg.get("include_notifications", True):
                    await _consume_insert_stream(
                        notif, NOTIFICATION_PIPELINE, siem_event_from_notification, "notifications", queue,
                        ops=frozenset({"insert", "update", "replace"}),
                    )
                    return
                await asyncio.sleep(5.0)

        consumer_tasks.append(
            create_tracked_task(_gated_notification_consumer(), name="siem_consumer_notifications")
        )
    # PR16: One Story investigation_cases → off-box SIEM (gated by log-export include flag)
    if inv_cases is not None:

        def _map_inv(fd: dict[str, Any]) -> dict[str, Any] | None:
            return siem_event_from_investigation_case(fd)

        async def _gated_inv_consumer() -> None:
            while database.background_leader and not (
                database.shutdown_event is not None and database.shutdown_event.is_set()
            ):
                cfg = await get_log_export_config()
                if cfg.get("enabled") and cfg.get("include_investigation_cases", True):
                    await _consume_insert_stream(
                        inv_cases,
                        INVESTIGATION_CASE_PIPELINE,
                        _map_inv,
                        "investigation_cases",
                        queue,
                        ops=frozenset({"insert", "update", "replace"}),
                    )
                    return
                await asyncio.sleep(5.0)

        consumer_tasks.append(
            create_tracked_task(_gated_inv_consumer(), name="siem_consumer_investigation_cases")
        )
    try:
        await asyncio.gather(*consumer_tasks)
    finally:
        for t in consumer_tasks:
            t.cancel()
        for t in consumer_tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await t
        drain_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await drain_task
        for _ in range(len(delivery_tasks)):
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait(None)
        for t in delivery_tasks:
            t.cancel()
        for t in delivery_tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await t


async def _audit_checkpoint_siem_hook(doc: dict[str, Any], box_public_pem: str) -> None:
    """Export hook: each signed admin trail checkpoint becomes a SIEM event."""
    event = siem_event_from_audit_checkpoint(doc, box_public_pem=box_public_pem)
    # Best-effort off the change-stream path: spill if webhook is down.
    try:
        if await _destination_ready():
            async with httpx.AsyncClient() as client:
                await _deliver_siem_events(client, [event])
        else:
            await spill_export_event(event)
    except Exception:
        logger.exception("SIEM audit_checkpoint export failed; spilling")
        with contextlib.suppress(Exception):
            await spill_export_event(event)


def ensure_audit_checkpoint_siem_hook() -> None:
    """Register the F-114 checkpoint → SIEM export hook once."""
    global _audit_checkpoint_hook_installed
    if _audit_checkpoint_hook_installed:
        return
    from ..admin_audit_chain import register_checkpoint_export_hook

    register_checkpoint_export_hook(_audit_checkpoint_siem_hook)
    _audit_checkpoint_hook_installed = True


async def siem_forwarder_loop() -> None:
    """Wait for leader, then run change streams until leadership or process shutdown ends."""
    shutdown_ev = database.shutdown_event
    logger.info("SIEM forwarder process started (activates when this worker holds the leader lock)")
    ensure_audit_checkpoint_siem_hook()
    stream_error_backoff = [5.0, 15.0, 45.0]
    err_idx = -1

    while True:
        if shutdown_ev is not None and shutdown_ev.is_set():
            break
        # Wait until webhook env or admin syslog/webhook export is configured
        while not await _destination_ready():
            await asyncio.sleep(15.0)
            if shutdown_ev is not None and shutdown_ev.is_set():
                return
        while not database.background_leader:
            await asyncio.sleep(1.0)
            if shutdown_ev is not None and shutdown_ev.is_set():
                logger.info("SIEM worker shutting down (before leader).")
                return
        if shutdown_ev is not None and shutdown_ev.is_set():
            break

        cfg = await get_log_export_config()
        dest = str(cfg.get("destination_type") or "webhook")
        logger.info(
            "SIEM forwarder active dest=%s format=%s (sends to your SIEM — does not replace SIEM)",
            dest,
            normalize_format(str(cfg.get("format") or "json")),
        )
        try:
            async with httpx.AsyncClient() as http_client:
                await _parallel_siem_consumers(http_client)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("SIEM parallel consumers exited with error")
            err_idx = min(err_idx + 1, len(stream_error_backoff) - 1)
            if database.background_leader and not (shutdown_ev and shutdown_ev.is_set()):
                await asyncio.sleep(stream_error_backoff[err_idx])
        else:
            err_idx = -1

        if shutdown_ev is not None and shutdown_ev.is_set():
            break
        if not database.background_leader:
            logger.info("SIEM forwarder paused after leadership change; waiting to resume.")
            continue

    logger.info("SIEM worker shutting down.")


async def siem_forwarder_task() -> None:
    """Entry point started by the background leader; idles until a SIEM destination exists."""
    await siem_forwarder_loop()


# Backwards-compatible names for tests
async def _post_audit_row(client: httpx.AsyncClient, body: dict[str, Any]) -> bool:
    """Legacy test helper: wrap a raw audit row and delegate to :func:`_post_siem_event`."""
    if "event_type" not in body:
        body = {
            "schema_version": SIEM_SCHEMA_VERSION,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "admin_action",
            "url": None,
            "tenant_id": "global",
            "user_id": str(body.get("user_id") or "tester"),
            "score": None,
            "verdict": None,
            "admin_user": str(body.get("user_id") or "tester"),
            "details": _json_safe({k: v for k, v in body.items() if k not in ("_id",)}),
            "audit_seq": body.get("seq"),
            "source": {"collection": "admin_audit", "mongo_id": str(body.get("_id") or "legacy")},
        }
    return await _post_siem_event(client, body)


async def _run_change_stream(cs: Any, http_client: httpx.AsyncClient) -> None:
    """Legacy helper: raw admin_audit-shaped inserts from a fake iterator (tests)."""
    async for change in cs:
        if _siem_stop_requested():
            break
        if change.get("operationType") != "insert":
            continue
        fd = change.get("fullDocument")
        if fd and isinstance(fd, dict):
            if fd.get("event_type") is None and "seq" in fd:
                ev = siem_event_from_admin_audit(fd)
            else:
                ev = fd
            await _post_siem_event(http_client, ev)
