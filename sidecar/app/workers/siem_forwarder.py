"""Leader-only SIEM: tail high-value Mongo inserts and POST normalized JSON to SIEM_WEBHOOK_URL."""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import ipaddress
import json
import logging
import os
import random
import socket
import struct
import time
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit
from datetime import datetime, timezone
from typing import Any, Callable, Sequence

import httpx
from bson import ObjectId
from pymongo.errors import OperationFailure, PyMongoError

from .. import config, database, metrics_custody
from ..async_runtime import create_tracked_task
from ..integrations import siem_tls
from ..integrations.log_export import (
    EXPORTER_STATUS_KEY,
    SIEM_TEST_REQ_KEY,
    SIEM_TEST_RES_PREFIX,
    circuit_closed_fields,
    effective_egress,
    get_log_export_config,
    mask_webhook_url,
    normalize_format,
    open_secret,
    sample_export_event,
    save_log_export_config,
    syslog_transport_of,
    webhook_url_of,
)
from ..integrations.siem_privacy import PrivacyPolicy, apply_privacy
from ..integrations.export_buffer import (
    DEST_EPOCH_KEY,
    drain_spill_batch,
    export_buffer_stats,
    requeue_spill_front,
    spill_export_event,
    spill_waiting_count,
)
from ..integrations.siem_format import syslog_frame, syslog_frame_5425, syslog_line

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
# W9-1 R6 (design §6): every top-level and details.* key a mapper can emit. The Wazuh and Elastic
# packs (scripts/integrations/gen_siem_packs.py) map each one; a test fails when a mapper emits a
# key missing here.
SIEM_SCHEMA_V1_FIELDS: tuple[str, ...] = (
    "schema_version",
    "timestamp",
    "event_type",
    "verdict",
    "url",
    "tenant_id",
    "user_id",
    "score",
    "client_ip",
    "decided_by",
    "device_id",
    "channel",
    "admin_user",
    "audit_seq",
    "honesty",
    "source",
    "details",
    "details.action",
    "details.assignee",
    "details.box_public_pem",
    "details.box_public_pem_error",
    "details.made_at",
    "details.key_id",
    "details.first_signed_seq",
    "details.box_public_pem_source",
    "details.case_assignee",
    "details.case_id",
    "details.case_status",
    "details.category",
    "details.channel",
    "details.client_ip",
    "details.correlation_id",
    "details.count",
    "details.count_unknown",
    "details.decided_by",
    "details.dest_class",
    "details.device_id",
    "details.edge_score",
    "details.event_id",
    "details.evidence_uri",
    "details.file_hash",
    "details.filename_meta",
    "details.files",
    "details.final_score",
    "details.from",
    "details.head_hash",
    "details.heavy_score",
    "details.hostname",
    "details.hosts",
    "details.how_to_verify",
    "details.ja3_hash",
    "details.label",
    "details.milvus_sim",
    "details.name",
    "details.notes",
    "details.occurrence",
    "details.page_text_excerpt",
    "details.partner_source",
    "details.person",
    "details.prev_checkpoint",
    "details.problem_id",
    "details.qnames",
    "details.reason",
    "details.risk_action",
    "details.rows",
    "details.scan_path",
    "details.sensitivity_class",
    "details.seq_from",
    "details.seq_to",
    "details.severity",
    "details.signature_b64",
    "details.site",
    "details.source",
    "details.sources",
    "details.state",
    "details.status",
    "details.time_range",
    "details.title",
    "details.to",
    "details.trace_id",
    "details.triggered_rule",
    "details.what_to_do",
)
_HISTORY_LOST_CODES = frozenset({286, 280})  # ChangeStreamHistoryLost / InvalidResumeToken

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


_HOW_TO_VERIFY = (
    "Take the box key not from this event alone. Check that key_id equals the id of a box public "
    "key you obtained from the box itself (out of band). Then verify signature_b64 over the "
    "canonical checkpoint fields with that key. A later trail that still chains to head_hash "
    "matches this SIEM anchor."
)
# PEM text -> whether it is a public key (parse cached; the file itself is re-read every time,
# so a key written by the sealer is seen at once, §14.4).
_box_pem_ok: dict[str, bool] = {}


def _mounted_box_public_pem() -> str | None:
    """The box public key from the read-only mount (BOX_PUBLIC_PEM_PATH), or None when missing,
    unreadable or not a public key. Written only by the sealer, which holds the private key."""
    path = (os.environ.get("BOX_PUBLIC_PEM_PATH") or "").strip()
    if not path:
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read(8192)
    except (OSError, UnicodeDecodeError):
        return None
    ok = _box_pem_ok.get(text)
    if ok is None:
        ok = False
        if "PRIVATE" not in text and "BEGIN PUBLIC KEY" in text:
            try:
                from ..audit_chain import box_key_id

                box_key_id(text)  # raises unless it is a public key
                ok = True
            except Exception:  # noqa: BLE001 - named in the frame as box_key_unavailable
                ok = False
        if len(_box_pem_ok) > 16:
            _box_pem_ok.clear()
        _box_pem_ok[text] = ok
    return text if ok else None


def _checked_box_key(doc: dict[str, Any], key_id: Any) -> tuple[str | None, str | None]:
    """(PEM, None) when the mount's key sealed this checkpoint and Mongo agrees, else (None, why)."""
    from ..audit_chain import box_key_id

    mount = _mounted_box_public_pem()
    if mount is None:
        return None, "box_key_unavailable"
    mount_id = box_key_id(mount)
    if not key_id or str(key_id) != mount_id:
        return None, "key_id_not_this_box"
    mongo_pem = doc.get("public_pem")
    if mongo_pem:
        try:
            if box_key_id(str(mongo_pem)) != mount_id:
                return None, "key_id_mismatch"
        except Exception:  # noqa: BLE001 - an unreadable Mongo copy disagrees by definition
            return None, "key_id_mismatch"
    return mount, None


def siem_event_from_audit_checkpoint(
    doc: dict[str, Any], *, box_public_pem: str = ""
) -> dict[str, Any]:
    """Map a signed admin-trail checkpoint to a SIEM ``audit_checkpoint`` event (F-114).

    Admin checkpoints carry ``seq``/``entry_hash``/``key_id``/``first_signed_seq``; the AI-chain
    names (``seq_from``/``seq_to``/``head_hash``) are still read. The box key comes from the box key
    mount, checked against the checkpoint's ``key_id`` and the unsigned Mongo copy (§14.4); the
    ``box_public_pem=`` argument (legacy callers and tests) is used as given. The signature,
    ``key_id``, ``seq`` and ``entry_hash`` are always sent."""
    cp = doc.get("checkpoint") if isinstance(doc.get("checkpoint"), dict) else {}
    key_id = cp.get("key_id") or doc.get("key_id")
    seq_to = cp.get("seq_to") or cp.get("seq") or doc.get("_id")
    if box_public_pem:
        pem, pem_error, pem_source = box_public_pem[:4096], None, "argument"
    else:
        pem, pem_error = _checked_box_key(doc, key_id)
        pem_source = "box_key_mount" if pem else None
    details: dict[str, Any] = {
        "seq_from": cp.get("seq_from"),
        "seq_to": seq_to,
        "rows": cp.get("rows"),
        "head_hash": cp.get("head_hash") or cp.get("entry_hash") or cp.get("hash"),
        "prev_checkpoint": cp.get("prev_checkpoint"),
        "first_signed_seq": cp.get("first_signed_seq"),
        "made_at": cp.get("made_at"),
        "key_id": key_id,
        "signature_b64": doc.get("signature_b64"),
        "box_public_pem": pem,
        "box_public_pem_source": pem_source,
        "how_to_verify": _HOW_TO_VERIFY,
    }
    if pem_error:
        details["box_public_pem_error"] = pem_error
    return {
        "schema_version": SIEM_SCHEMA_VERSION,
        "timestamp": _iso_utc(doc.get("timestamp") or cp.get("made_at") or datetime.now(timezone.utc)),
        "event_type": "audit_checkpoint",
        "url": None,
        "tenant_id": "global",
        "user_id": "system",
        "score": None,
        "verdict": None,
        "admin_user": None,
        "details": _json_safe(details),
        "audit_seq": seq_to,
        "source": {"collection": "admin_audit_checkpoints", "mongo_id": str(doc.get("_id") or "")},
    }


def siem_event_gap(
    *, label: str, gap_from: str | None = None, reason: str = "ChangeStreamHistoryLost"
) -> dict[str, Any]:
    """Gap marker: time range known (or not), count unknown (F-039). ``reason`` names the loss:
    ``ChangeStreamHistoryLost`` (default) or ``no_resume_token`` (first start, Redis wiped, §14.3)."""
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
            "reason": reason,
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


# ---------- W9-1e: who may send (design §12.2, §12.4, §14.8) ----------

_DEFAULT_EGRESS_STATE = "/run/amastan/egress/mgmt-egress.json"
_DEFAULT_EGRESS_SUBNET = "172.31.4.0/28"


def _is_exporter() -> bool:
    return (os.environ.get("SWG_SIEM_EXPORTER") or "").strip() == "1"


def _may_run_export() -> bool:
    """The exporter, or a process opted in with SIEM_EXPORT_IN_PROCESS=1. The code default is 0
    (CTO ruling W9-1 R2): a launch path that misses the env never sends from a sidecar."""
    return _is_exporter() or (os.environ.get("SIEM_EXPORT_IN_PROCESS") or "0").strip() == "1"


def egress_gate() -> dict[str, Any]:
    """The effective management egress gate, read from ``os.environ`` and the host's state file at
    every call (never cached). ``open`` is True for ``ready``, or ``degraded`` inside the 60 s belt;
    everything else (an operator close, a missing or unreadable file, a state for another source
    or bridge, a stale or invalid ``degraded``) is closed with a named reason."""
    if (os.environ.get("SWG_MGMT_EGRESS") or "").strip() != "on":
        return {"open": False, "state": "not_ready", "reason": "lab_no_host_firewall"}
    path = (os.environ.get("SIEM_MGMT_EGRESS_STATE") or _DEFAULT_EGRESS_STATE).strip()
    try:
        with open(path, "rb") as fh:
            raw = fh.read(65536)
        state = json.loads(raw.decode("utf-8"))
    except FileNotFoundError:
        return {"open": False, "state": "not_ready", "reason": "egress_state_missing"}
    except (OSError, UnicodeDecodeError, ValueError):
        return {"open": False, "state": "not_ready", "reason": "egress_state_unreadable"}
    if not isinstance(state, dict):
        return {"open": False, "state": "not_ready", "reason": "egress_state_unreadable"}
    mgmt = (os.environ.get("SWG_MGMT_IP") or "").strip()
    subnet = (os.environ.get("SWG_MGMT_EGRESS_SUBNET") or _DEFAULT_EGRESS_SUBNET).strip()
    if not mgmt or str(state.get("src") or "") != mgmt:
        return {"open": False, "state": "not_ready", "reason": "egress_src_not_mgmt"}
    if str(state.get("subnet") or "") != subnet:
        return {"open": False, "state": "not_ready", "reason": "egress_subnet_mismatch"}
    view = effective_egress(state.get("state"), state.get("reason"), state.get("not_ready_since"), time.time())
    return {"open": view["state"] in ("ready", "degraded"), **view}


def _export_gate() -> str | None:
    """None when this process may put SIEM bytes on the wire now, else the named reason."""
    if not _may_run_export():
        return "not_export_process"
    if (os.environ.get("SWG_MGMT_IP") or "").strip():
        gate = egress_gate()
        if not gate.get("open"):
            return f"egress_not_ready:{gate.get('reason') or 'unknown'}"
    return None


def _refused_kind(reason: str) -> str:
    """'a link-local' -> 'link-local' (design §1: refused_address:<kind>)."""
    text = reason.strip()
    for article in ("an ", "a "):
        if text.startswith(article):
            text = text[len(article) :]
            break
    return text.replace(" ", "_")


async def send_syslog_lines(
    lines: Sequence[str], *, host: str, port: int, tls: siem_tls.SyslogTls | None = None, fresh: bool = False
) -> bool:
    """The one syslog sender (forwarding, replay and the exporter's Test).

    ``tls=None`` is UDP (best effort, ``may_lose_events``). With ``tls`` the RFC 5425 transport:
    a verified TLS connection to the checked address, SNI and name check on ``host``, octet-counted
    RFC 5424 frames, sent only once write, drain and the settle probe succeed (``fresh``: a new
    connection, closed after, for the Test). Either way the export gate runs first, the host is
    resolved once and every address is checked (:func:`_own_address_kind`, :func:`_refused_reason`);
    nothing is sent to a second lookup. A False names its reason in ``siem_tls.last_error()``."""
    siem_tls.set_last_error("")
    if not host or not lines:
        siem_tls.set_last_error("no_destination")
        return False
    gate = _export_gate()
    if gate:
        siem_tls.set_last_error(gate)
        logger.warning("syslog not sent: %s", gate)
        return False
    try:
        addrs = await _resolve_all(host, int(port))
    except (OSError, UnicodeError, ValueError) as exc:
        siem_tls.set_last_error(f"resolve_failed:{type(exc).__name__}")
        logger.warning("syslog not sent: cannot resolve %s (%s)", host, type(exc).__name__)
        return False
    if not addrs:
        siem_tls.set_last_error("resolve_failed:no_address")
        logger.warning("syslog not sent: %s has no address", host)
        return False
    for addr in addrs:
        own = _own_address_kind(addr)
        if own:
            siem_tls.set_last_error(f"refused_address:{own}")
            logger.warning("syslog not sent: destination refused: %s", _own_address_phrase(own))
            return False
        reason = _refused_reason(addr)
        if reason:
            siem_tls.set_last_error(f"refused_address:{_refused_kind(reason)}")
            logger.warning("syslog not sent: %s resolves to %s address (%s)", host, reason, addr)
            return False
    checked_ip = addrs[0].split("%", 1)[0]
    if tls is not None:
        frames = [
            syslog_frame_5425(
                str(line),
                severity=int(getattr(line, "severity", 5)),
                timestamp=str(getattr(line, "timestamp", "-")),
                hostname=tls.hostname or "amastan",
                msgid=str(getattr(line, "msgid", "-")),
            )
            for line in lines
        ]
        return await siem_tls.send_frames(checked_ip, int(port), host, frames, tls, reuse=not fresh)
    try:
        loop = asyncio.get_running_loop()
        transport, _protocol = await loop.create_datagram_endpoint(
            asyncio.DatagramProtocol, remote_addr=(checked_ip, int(port))
        )
        try:
            for line in lines:
                transport.sendto(syslog_frame(line))
            return True
        finally:
            transport.close()
    except Exception as exc:  # noqa: BLE001 - named, never raised to the batch worker
        siem_tls.set_last_error(f"write_failed:{type(exc).__name__}")
        logger.warning("syslog send failed host=%s port=%s", host, port, exc_info=True)
        return False


def _syslog_target(cfg: dict[str, Any]) -> tuple[str, int, siem_tls.SyslogTls | None, str]:
    """(host, port, TLS settings or None for UDP, format) of the stored syslog destination. The
    client key is decrypted here, in memory only; one that cannot be decrypted raises ValueError
    (the caller names it ``client_key_unavailable``)."""
    host = str(cfg.get("syslog_host") or "").strip()
    port = int(cfg.get("syslog_port") or 514)
    fmt = normalize_format(str(cfg.get("format") or "json"))
    if syslog_transport_of(cfg) != "tls":
        return host, port, None, fmt
    key_pem = open_secret(str(cfg.get("syslog_client_key_enc") or ""), "client_key") or None
    cert_pem = str(cfg.get("syslog_client_cert_pem") or "") or None
    try:
        epoch = int(cfg.get("destination_epoch") or 0)
    except (TypeError, ValueError):
        epoch = 0
    tls = siem_tls.SyslogTls(
        ca_pem=str(cfg.get("syslog_ca_pem") or "") or None,
        client_cert_pem=cert_pem if key_pem else None,
        client_key_pem=key_pem if cert_pem else None,
        hostname=str(cfg.get("syslog_hostname") or "amastan"),
        epoch=epoch,
    )
    return host, port, tls, fmt


def _privacy_policy(cfg: dict[str, Any]) -> PrivacyPolicy:
    """The destination's privacy switches and its HMAC secret (sealed at rest, §4). With user codes
    on and no secret that can be read (missing or not decryptable) the caller refuses to send
    (``privacy_secret_unavailable``): a clear name is never the fallback, and no secret is made up
    here (every save creates one when the row has none)."""
    secret = b""
    enc = str(cfg.get("privacy_secret_enc") or "")
    if enc:
        try:
            secret = bytes.fromhex(open_secret(enc, "privacy_key"))
        except ValueError:
            logger.error("SIEM privacy secret cannot be decrypted: user codes refused")
            secret = b""
    return PrivacyPolicy(
        user_code=bool(cfg.get("privacy_user_code")),
        no_url_path=bool(cfg.get("privacy_no_url_path")),
        blocks_only=bool(cfg.get("privacy_blocks_only")),
        secret=secret,
    )


def _private(events: list[dict[str, Any]], policy: PrivacyPolicy) -> list[dict[str, Any]]:
    """Events as this destination may receive them (the epoch stamp kept for a spill)."""
    out = []
    for event in events:
        kept = apply_privacy(event, policy)
        if kept is not None:
            out.append(kept)
    return out


async def _destination_ready() -> bool:
    """True when webhook env or admin log-export (webhook/syslog) is configured."""
    cfg = await get_log_export_config()
    if cfg.get("enabled"):
        dest = str(cfg.get("destination_type") or "none")
        if dest == "webhook" and webhook_url_of(cfg):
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
    """Customer log-export webhook overrides SIEM_WEBHOOK_URL when enabled (decrypted, Q6)."""
    cfg = await get_log_export_config()
    if cfg.get("enabled") and cfg.get("destination_type") == "webhook":
        url = webhook_url_of(cfg)
        if url:
            return url
    fallback = (config.SIEM_WEBHOOK_URL or "").strip()
    return fallback or None


def _wire(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Events as they leave the box: without the internal destination-generation stamp."""
    return [{k: v for k, v in e.items() if k != DEST_EPOCH_KEY} for e in events]


def _for_destination(events: list[dict[str, Any]], epoch: int) -> list[dict[str, Any]]:
    """Only events queued for destination generation ``epoch``; the rest are dropped (round 5)."""
    current = [e for e in events if _held_epoch(e) == epoch]
    if len(current) < len(events):
        logger.warning("SIEM dropped %s events queued for a previous destination", len(events) - len(current))
    return current


async def _deliver_siem_events(client: httpx.AsyncClient, events: list[dict[str, Any]]) -> bool:
    """Route batch to syslog (CEF/LEEF/JSON, TLS or UDP) or webhook based on log-export config.

    Events queued for an earlier destination generation (the admin changed the destination
    since) are dropped, never sent to the current one. The destination's privacy filter runs
    before any formatting; events it filters out count as handled. Dropping counts as handled
    (True). On failure the batch is held (spill) and the circuit trips with the named reason."""
    if not events:
        return True
    cfg = await get_log_export_config()
    try:
        epoch = int(cfg.get("destination_epoch") or 0)
    except (TypeError, ValueError):
        epoch = 0
    events = _for_destination(events, epoch)
    if not events:
        return True
    policy = _privacy_policy(cfg)
    if policy.user_code and not policy.secret:
        for event in events:
            await spill_export_event(event)
        await _trip_circuit("privacy_secret_unavailable")
        return False
    events = _private(events, policy)
    if not events:
        return True
    if cfg.get("enabled") and str(cfg.get("destination_type") or "") == "syslog":
        try:
            host, port, tls, fmt = _syslog_target(cfg)
        except ValueError:
            for event in events:
                await spill_export_event(event)
            await _trip_circuit("client_key_unavailable")
            return False
        if not host:
            return False
        lines = [syslog_line(e, fmt) for e in _wire(events)]
        siem_tls.set_last_error("")
        if tls is None:
            ok = await send_syslog_lines(lines, host=host, port=port)
        else:
            ok = await send_syslog_lines(lines, host=host, port=port, tls=tls)
        if ok:
            await _siem_redis_mirror(True, len(events))
            await _close_circuit()
        else:
            await _siem_redis_mirror(False, len(events))
            for event in events:
                await spill_export_event(event)
            await _trip_circuit(siem_tls.last_error() or f"syslog_send_failed:{host}:{port}")
        return ok
    return await _post_siem_batch(client, events, epoch=epoch)


async def _circuit_open() -> bool:
    cfg = await get_log_export_config()
    return str(cfg.get("circuit_state") or "closed") == "open"


def _circuit_backoff_sec(probe_failures: int) -> float:
    """Wait before the next half-open probe: doubles per failed probe, capped, +/-20 % jitter."""
    base = float(config.SIEM_CIRCUIT_RETRY_BASE_SEC)
    cap = max(base, float(config.SIEM_CIRCUIT_RETRY_CAP_SEC))
    wait = min(cap, base * (2 ** min(max(0, probe_failures), 30)))
    return wait * random.uniform(0.8, 1.2)


async def _trip_circuit(last_error: str) -> None:
    """Open (or re-open after a failed probe) the circuit and schedule the next half-open probe."""
    try:
        cfg = await get_log_export_config()
        was_open = str(cfg.get("circuit_state") or "closed") == "open"
        failures = int(cfg.get("circuit_probe_failures") or 0) + 1 if was_open else 0
        opened_at = cfg.get("circuit_opened_at") if was_open else None
        await save_log_export_config(
            {
                "circuit_state": "open",
                "last_error": (last_error or "")[:500],
                "circuit_opened_at": opened_at or datetime.now(timezone.utc).isoformat(),
                "circuit_probe_failures": failures,
                "circuit_retry_at": time.time() + _circuit_backoff_sec(failures),
            }
        )
    except Exception:
        logger.warning("SIEM circuit trip persist failed", exc_info=True)


async def _close_circuit() -> None:
    with contextlib.suppress(Exception):
        await save_log_export_config(circuit_closed_fields())


async def _circuit_gate() -> str:
    """``closed`` (send), ``probe`` (open, one half-open try is due) or ``hold`` (open, wait)."""
    cfg = await get_log_export_config()
    if str(cfg.get("circuit_state") or "closed") != "open":
        return "closed"
    try:
        retry_at = float(cfg.get("circuit_retry_at") or 0)
    except (TypeError, ValueError):
        retry_at = 0.0
    # An open circuit saved before half-open existed has no retry time: probe now.
    return "probe" if time.time() >= retry_at else "hold"


async def _should_hold() -> bool:
    """Hold new events on the box while the circuit is open or older events still wait (order)."""
    if await _circuit_gate() != "closed":
        return True
    return await spill_waiting_count() > 0


async def _hold_events(events: list[dict[str, Any]]) -> bool:
    """Queue events on the box for in-order replay. True when every event was kept."""
    kept = True
    for event in events:
        if not await spill_export_event(event):
            kept = False
    return kept


async def _deliver_or_hold(http_client: httpx.AsyncClient, events: list[dict[str, Any]]) -> bool:
    """Send now, or hold behind the circuit / older waiting events. True when delivered or held."""
    if await _should_hold():
        return await _hold_events(events)
    return await _deliver_siem_events(http_client, events)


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


# Cloud metadata endpoints (AWS/GCP/Azure IPv4, AWS IPv6). 169.254.169.254 is also link-local.
_METADATA_ADDRS = frozenset({ipaddress.ip_address("169.254.169.254"), ipaddress.ip_address("fd00:ec2::254")})


async def _resolve_all(host: str, port: int) -> list[str]:
    """Every address the host resolves to (A and AAAA)."""
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def _refused_reason(addr: str) -> str | None:
    """Why a resolved address may not receive SIEM data, or None. RFC1918 stays allowed
    (an on-prem SIEM is normal); loopback, link-local, metadata, unspecified and multicast are refused."""
    try:
        ip = ipaddress.ip_address(addr.split("%", 1)[0])
    except ValueError:
        return "an unreadable"
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip in _METADATA_ADDRS:
        return "a cloud metadata"
    if ip.is_unspecified:
        return "an unspecified"
    if ip.is_loopback:
        return "a loopback"
    if ip.is_link_local:
        return "a link-local"
    if ip.is_multicast:
        return "a multicast"
    return None


def _v4(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return ip.ipv4_mapped if ip.version == 6 and ip.ipv4_mapped is not None else ip


def _own_address_kind(addr: str) -> str | None:
    """Ruling W9-1 OWN-ADDR: 'management-plane' or 'data-plane' when a resolved address is the
    box's own SWG_MGMT_IP or SWG_DATA_IP (read from ``os.environ`` at every call, as the egress
    gate), 'box_address_unreadable' when a role variable is set but is not an address (the check
    cannot verify, so it refuses), then the sender's own networks (:func:`_own_network_kind`,
    ruling W9-5 Q15), else None. The kind never carries the address. Other private addresses (an
    on-site SIEM) are not refused here."""
    try:
        ip = _v4(ipaddress.ip_address(addr.split("%", 1)[0]))
    except ValueError:
        return None  # _refused_reason refuses it
    for name, kind in (("SWG_MGMT_IP", "management-plane"), ("SWG_DATA_IP", "data-plane")):
        raw = (os.environ.get(name) or "").strip()
        if not raw:
            continue
        try:
            own = _v4(ipaddress.ip_address(raw.split("%", 1)[0]))
        except ValueError:
            return "box_address_unreadable"
        if ip == own:
            return kind
    return _own_network_kind(ip)


# Ruling W9-5 Q15 (P2, both senders): a destination on one of the sender's own container networks
# (Mongo's swg-network, any other link) is reached on that connected route, never through the
# management egress bridge. The routes of this process's network namespace are read at every check.
_ROUTES_V4 = "/proc/self/net/route"
_ROUTES_V6 = "/proc/self/net/ipv6_route"
_RTF_UP, _RTF_GATEWAY, _RTF_REJECT = 0x0001, 0x0002, 0x0200
_DOCKER_NETS = tuple(ipaddress.ip_network(c) for c in metrics_custody.DOCKER_CIDRS)


def _connected_subnets(version: int) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network] | None:
    """The subnets on a link of this container's interfaces (an up route without a gateway, not a
    reject route, not a default), or None when the table cannot be read or parsed."""
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    try:
        with open(_ROUTES_V4 if version == 4 else _ROUTES_V6, encoding="ascii") as fh:
            lines = fh.read(1 << 20).splitlines()
        for line in lines[1:] if version == 4 else lines:
            f = line.split()
            if not f:
                continue
            if version == 4:  # Iface Destination Gateway Flags RefCnt Use Metric Mask ...
                flags = int(f[3], 16)
                dest = ipaddress.IPv4Address(struct.pack("=I", int(f[1], 16)))
                mask = ipaddress.IPv4Address(struct.pack("=I", int(f[7], 16)))
                net: ipaddress.IPv4Network | ipaddress.IPv6Network = ipaddress.ip_network(f"{dest}/{mask}", strict=False)
            else:  # dest plen src splen next_hop metric refcnt use flags dev
                flags = int(f[8], 16)
                net = ipaddress.ip_network(f"{ipaddress.IPv6Address(bytes.fromhex(f[0]))}/{int(f[1], 16)}", strict=False)
            if net.prefixlen == 0 or flags & (_RTF_GATEWAY | _RTF_REJECT) or not flags & _RTF_UP:
                continue
            nets.append(net)
    except (OSError, ValueError, IndexError, struct.error):
        return None
    return nets


def _own_network_kind(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """'container-network' when ``ip`` is in one of the box's container ranges (W9-2's
    ``metrics_custody.DOCKER_CIDRS``: the pinned Docker pools and the fixed compose subnets) or on a
    link of this container's interfaces; 'own_networks_unreadable' when those routes cannot be read
    (the check cannot verify, so it refuses); else None. Other private addresses stay allowed."""
    if any(ip in net for net in _DOCKER_NETS):
        return "container-network"
    nets = _connected_subnets(ip.version)
    if nets is None:
        return "own_networks_unreadable"
    return "container-network" if any(ip in net for net in nets) else None


def _own_address_phrase(kind: str) -> str:
    """The fixed refusal phrase (metrics_custody style: "data-plane address")."""
    if kind == "own_networks_unreadable":
        return "own networks unreadable"
    return "box address unreadable" if kind == "box_address_unreadable" else f"{kind} address"


@dataclass(frozen=True)
class _Pinned:
    """Where a webhook POST really goes: the checked address, with the name kept for HTTP and TLS."""

    url: str
    headers: dict[str, str]
    extensions: dict[str, Any]


async def _pin_destination(url: str) -> tuple[str | None, _Pinned | None]:
    """Resolve the webhook host once and check every address before any POST (Test, forwarding,
    replay). Returns (refusal, None) or (None, pinned): the URL rewritten to the first checked
    address, the original Host header and, for https, the host name as TLS SNI so certificate
    checks still use the name. httpx never resolves the name again (no DNS rebinding). No switch."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        scheme = (parts.scheme or "").lower()
        explicit_port = parts.port
    except ValueError:
        return "destination refused: the webhook URL cannot be read", None
    if scheme not in ("http", "https"):
        return f"destination refused: scheme {scheme or '(none)'} is not http or https", None
    if not host:
        return "destination refused: the webhook URL has no host", None
    try:
        addrs = await _resolve_all(host, explicit_port or (443 if scheme == "https" else 80))
    except (OSError, UnicodeError) as exc:
        return f"destination refused: cannot resolve {host} ({type(exc).__name__})", None
    if not addrs:
        return f"destination refused: {host} has no address", None
    for addr in addrs:
        own = _own_address_kind(addr)
        if own:
            return f"destination refused: {_own_address_phrase(own)}", None
        reason = _refused_reason(addr)
        if reason:
            return f"destination refused: {host} resolves to {reason} address ({addr})", None
    ip = ipaddress.ip_address(addrs[0].split("%", 1)[0])
    port_s = f":{explicit_port}" if explicit_port else ""
    userinfo = parts.netloc.rpartition("@")[0] + "@" if "@" in parts.netloc else ""
    ip_host = f"[{ip}]" if ip.version == 6 else str(ip)
    pinned_url = urlunsplit((scheme, f"{userinfo}{ip_host}{port_s}", parts.path, parts.query, ""))
    name_host = f"[{host}]" if ":" in host else host
    try:
        ipaddress.ip_address(host)
        host_is_ip = True
    except ValueError:
        host_is_ip = False
    extensions: dict[str, Any] = {"sni_hostname": host} if scheme == "https" and not host_is_ip else {}
    return None, _Pinned(url=pinned_url, headers={"Host": f"{name_host}{port_s}"}, extensions=extensions)


async def _webhook_post(
    client: httpx.AsyncClient,
    url: str,
    events: list[dict[str, Any]],
    *,
    max_attempts: int,
    timeout: float = 30.0,
) -> tuple[bool, int | None, str]:
    """The one webhook wire format: one event = plain JSON object, several = gzip batch envelope.

    Retries with exponential backoff. No side effects: callers decide on spill, DLQ and circuit.
    Returns (ok, last_http_status, error).
    """
    gate = _export_gate()
    if gate:
        logger.warning("SIEM webhook not sent: %s", gate)
        return False, None, gate
    refusal, pinned = await _pin_destination(url)
    if refusal or pinned is None:
        refusal = refusal or "destination refused"
        logger.warning("SIEM webhook not sent: %s", refusal)
        return False, None, refusal
    events = _wire(events)
    max_a = max(1, int(max_attempts))
    base = max(0.05, float(config.SIEM_WEBHOOK_BACKOFF_BASE_SEC))
    cap = max(base, float(config.SIEM_WEBHOOK_BACKOFF_CAP_SEC))
    headers: dict[str, str] = dict(pinned.headers)
    if len(events) == 1:
        post_kwargs: dict[str, Any] = {"json": events[0]}
    else:
        body_bytes, batch_headers = _encode_batch_payload(events)
        headers.update(batch_headers)
        post_kwargs = {"content": body_bytes}
    if headers:
        post_kwargs["headers"] = headers
    if pinned.extensions:
        post_kwargs["extensions"] = pinned.extensions
    last_exc: BaseException | None = None
    last_status: int | None = None
    for attempt in range(max_a):
        try:
            r = await client.post(pinned.url, timeout=timeout, **post_kwargs)
            last_status = r.status_code
            if 200 <= r.status_code < 300:
                return True, last_status, ""
            logger.warning(
                "SIEM webhook non-success attempt=%s/%s status=%s count=%s",
                attempt + 1,
                max_a,
                r.status_code,
                len(events),
            )
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            logger.warning(
                "SIEM webhook POST failed attempt=%s/%s err=%s count=%s",
                attempt + 1,
                max_a,
                exc,
                len(events),
            )
        if attempt < max_a - 1:
            await asyncio.sleep(min(cap, base * (2**attempt)))
    err_s = repr(last_exc) if last_exc else f"http_status={last_status}"
    return False, last_status, err_s


async def _post_siem_batch(
    client: httpx.AsyncClient, events: list[dict[str, Any]], *, epoch: int | None = None
) -> bool:
    """POST a gzip-compressed event batch with retries; spill + circuit on exhaustion.
    With ``epoch``: nothing is sent (True, dropped) when the destination changed since."""
    if not events:
        return True
    if await _circuit_open():
        logger.warning("SIEM batch delivery skipped — log export circuit open")
        return False
    if len(events) == 1:
        return await _post_siem_event(client, events[0], epoch=epoch)

    max_a = config.SIEM_WEBHOOK_MAX_ATTEMPTS
    url = await _resolve_webhook_url()
    if not url:
        return False
    # Read after the URL: a save writes both at once, so a new URL always comes with a new epoch.
    if epoch is not None and await _dest_epoch() != epoch:
        logger.warning("SIEM dropped %s events: the destination changed mid-send", len(events))
        return True

    ok, last_status, err_s = await _webhook_post(client, url, events, max_attempts=max_a)
    if ok:
        await _siem_redis_mirror(True, len(events))
        await _close_circuit()
        return True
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
    """Deliver (or hold on the box) one in-memory batch; advance resume tokens once delivered or held."""
    if not items:
        return
    deliverable = [it for it in items if not _is_customer_export_noise(it.event)]
    skipped = [it for it in items if _is_customer_export_noise(it.event)]
    for it in skipped:
        await _save_resume_token(it.label, it.resume_token)

    if not deliverable:
        return

    events = [it.event for it in deliverable]
    ok = await _deliver_or_hold(http_client, events)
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
                # scheme://host[:port] only: the path and query can carry a token.
                "webhook_url_host": mask_webhook_url(await _resolve_webhook_url()),
            }
        )
    except Exception:
        logger.exception("SIEM dead-letter insert failed")


async def _post_siem_event(client: httpx.AsyncClient, body: dict[str, Any], *, epoch: int | None = None) -> bool:
    """POST one SIEM event with exponential backoff; mirror metrics and DLQ on failure.
    With ``epoch``: nothing is sent (True, dropped) when the destination changed since."""
    if await _circuit_open():
        logger.warning("SIEM delivery skipped — log export circuit open")
        return False
    max_a = config.SIEM_WEBHOOK_MAX_ATTEMPTS
    url = await _resolve_webhook_url()
    if not url:
        return False
    if epoch is not None and await _dest_epoch() != epoch:
        logger.warning("SIEM dropped 1 event: the destination changed mid-send")
        return True
    ok, last_status, err_s = await _webhook_post(client, url, [body], max_attempts=max_a)
    if ok:
        corr = body.get("audit_seq")
        if corr is None:
            corr = body.get("source", {}).get("mongo_id")
        await _siem_redis_mirror(True, corr)
        await _close_circuit()
        return True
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


async def send_test_events(client: httpx.AsyncClient, sample: dict[str, Any]) -> dict[str, Any]:
    """Admin "Send test": the two webhook shapes real forwarding sends, through the same encoder.

    One attempt each. No spill, no dead-letter, no circuit trip on failure (a typo in the URL
    must not pause real forwarding or put the sample in the replay queue). A full success
    closes the circuit, as the operator just proved the SIEM answers.
    """
    url = await _resolve_webhook_url()
    if not url:
        return {"ok": False, "error": "webhook URL is not configured", "checks": []}
    ev = {**sample, "test_event": True}
    shapes = (
        ("single_json", [ev]),
        ("batch_gzip", [{**ev, "test_seq": 1}, {**ev, "test_seq": 2}]),
    )
    checks: list[dict[str, Any]] = []
    for name, events in shapes:
        ok, status, err = await _webhook_post(client, url, events, max_attempts=1, timeout=10.0)
        checks.append({"shape": name, "ok": ok, "status_code": status, "error": err})
        if not ok:
            break
    all_ok = len(checks) == len(shapes) and all(c["ok"] for c in checks)
    if all_ok:
        await _close_circuit()
    failed = next((c for c in checks if not c["ok"]), None)
    return {
        "ok": all_ok,
        "error": "" if failed is None else f"{failed['shape']}: {failed['error']}",
        "checks": checks,
    }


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
    # The destination generation this event is queued for: if the admin changes the destination
    # before it goes out, delivery (live or replay) drops it instead of sending it to the new one.
    event = {**event, DEST_EPOCH_KEY: await _dest_epoch()}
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


CHECKPOINT_LABEL = "admin_audit_checkpoints"
CHECKPOINT_INSERT_PIPELINE: list[dict[str, Any]] = [{"$match": {"operationType": "insert"}}]


async def _record_no_token_gap(
    coll: Any,
    cs: Any,
    map_fn: Callable[[dict[str, Any]], dict[str, Any] | None],
    label: str,
    queue: asyncio.Queue[_SiemWorkItem | None],
) -> None:
    """One ``no_resume_token`` gap (count unknown; no inbox notice: a first enable is normal), and
    for the checkpoint collection the newest document once, carrying the stream's token so a
    delivered head is not sent again after a restart. Past rows of other collections are not
    re-read (not guaranteed, §14.3)."""
    logger.warning("SIEM change stream %s has no resume token: gap recorded, feed runs from now", label)
    await _enqueue_siem_event(
        queue, label=label, resume_token={}, event=siem_event_gap(label=label, reason="no_resume_token")
    )
    if label != CHECKPOINT_LABEL:
        return
    try:
        rows = await coll.find({}).sort("_id", -1).limit(1).to_list(1)
    except Exception:  # noqa: BLE001 - the gap above already says something may be missing
        logger.exception("SIEM could not read the newest checkpoint after a missing token")
        return
    if not rows:
        return
    event = map_fn(rows[0])
    if event is None:
        return
    token = getattr(cs, "resume_token", None)
    await _enqueue_siem_event(
        queue, label=label, resume_token=token if isinstance(token, dict) else {}, event=event
    )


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
    no_token_gap_sent = False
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
            just_lost = skip_resume
            cs = coll.watch(**watch_kwargs)
            err_idx = -1
            skip_resume = False
            if not resume_after and not just_lost and not no_token_gap_sent:
                # §14.3: no token (first start, Redis wiped): say so, and for checkpoints send the
                # newest one once (it anchors the earlier seals through prev_checkpoint).
                no_token_gap_sent = True
                await _record_no_token_gap(coll, cs, map_fn, label, queue)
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


async def _dest_epoch() -> int:
    try:
        return int((await get_log_export_config()).get("destination_epoch") or 0)
    except (TypeError, ValueError):
        return 0


def _held_epoch(event: dict[str, Any]) -> int:
    try:
        return int(event.get(DEST_EPOCH_KEY) or 0)
    except (TypeError, ValueError):
        return -1


async def _send_held(
    http_client: httpx.AsyncClient, events: list[dict[str, Any]], *, probe: bool, epoch: int | None = None
) -> bool | None:
    """Send a replayed batch. A half-open probe is one attempt. Success closes the circuit,
    failure (re-)opens it with a longer wait. No spill and no dead-letter: the caller requeues.
    Returns None (nothing sent) when the destination changed since the batch was taken. The
    privacy filter runs here too; a batch it filters out entirely counts as sent."""
    cfg = await get_log_export_config()
    policy = _privacy_policy(cfg)
    if policy.user_code and not policy.secret:
        await _trip_circuit("privacy_secret_unavailable")
        return False
    events = _wire(_private(events, policy))
    if cfg.get("enabled") and str(cfg.get("destination_type") or "") == "syslog":
        try:
            host, port, tls, fmt = _syslog_target(cfg)
        except ValueError:
            await _trip_circuit("client_key_unavailable")
            return False
        if not host:
            return False
        if epoch is not None and await _dest_epoch() != epoch:
            return None
        if not events:
            return True
        lines = [syslog_line(e, fmt) for e in events]
        siem_tls.set_last_error("")
        if tls is None:
            ok = await send_syslog_lines(lines, host=host, port=port)
        else:
            ok = await send_syslog_lines(lines, host=host, port=port, tls=tls)
        err = "" if ok else (siem_tls.last_error() or f"syslog_send_failed:{host}:{port}")
    else:
        url = await _resolve_webhook_url()
        if not url:
            return False
        # Read after the URL: a save writes both at once, so a new URL always comes with a new epoch.
        if epoch is not None and await _dest_epoch() != epoch:
            return None
        if not events:
            return True
        attempts = 1 if probe else config.SIEM_WEBHOOK_MAX_ATTEMPTS
        ok, _status, err = await _webhook_post(http_client, url, events, max_attempts=attempts)
    await _siem_redis_mirror(ok, len(events))
    if ok:
        await _close_circuit()
    else:
        await _trip_circuit(err)
    return ok


async def _replay_held_events(http_client: httpx.AsyncClient) -> bool:
    """One bounded replay pass over held events, oldest first.

    Open circuit: wait until the jittered retry time, then send one batch as the half-open probe.
    Closed: send up to SIEM_REPLAY_MAX_BATCHES_PER_PASS batches. A failed batch goes back to the
    front, so order is kept. Returns True when more events wait and sending works.
    """
    if not await _destination_ready():
        return False
    gate = await _circuit_gate()
    if gate == "hold":
        return False
    for _ in range(max(1, int(config.SIEM_REPLAY_MAX_BATCHES_PER_PASS))):
        batch = await drain_spill_batch()
        if not batch:
            return False
        epoch = await _dest_epoch()
        current = [e for e in batch if _held_epoch(e) == epoch]
        if len(current) < len(batch):
            logger.warning(
                "SIEM replay dropped %s events held for a previous destination", len(batch) - len(current)
            )
        filtered = [e for e in current if not _is_customer_export_noise(e)]
        if not filtered:
            continue
        sent = await _send_held(http_client, filtered, probe=(gate == "probe"), epoch=epoch)
        if sent is None:
            logger.warning("SIEM replay dropped %s events: the destination changed mid-send", len(filtered))
            continue
        if not sent:
            await requeue_spill_front(filtered)
            return False
        gate = "closed"
    return await spill_waiting_count() > 0


async def _siem_spill_drain_loop(http_client: httpx.AsyncClient) -> None:
    """Replay held / spilled events in order: half-open probe while open, bounded passes once closed."""
    interval = max(2.0, float(config.SIEM_EXPORT_DRAIN_INTERVAL_SEC))
    more = False
    while not _siem_stop_requested():
        await asyncio.sleep(0.1 if more else interval)
        if _siem_stop_requested():
            return
        try:
            more = await _replay_held_events(http_client)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("SIEM replay pass failed")
            more = False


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
    # F-114 by change stream (§13.1): the exporter reads every sealed checkpoint from Mongo; no
    # process-local hook, so a sidecar restart loses nothing and nothing is sent twice.
    from ..admin_audit_chain import _checkpoints_coll

    checkpoints = _checkpoints_coll()
    if checkpoints is not None:
        consumer_tasks.append(
            create_tracked_task(
                _consume_insert_stream(
                    checkpoints, CHECKPOINT_INSERT_PIPELINE, siem_event_from_audit_checkpoint, CHECKPOINT_LABEL, queue
                ),
                name="siem_consumer_admin_audit_checkpoints",
            )
        )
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


async def siem_forwarder_loop() -> None:
    """Wait for leader, then run change streams until leadership or process shutdown ends."""
    shutdown_ev = database.shutdown_event
    logger.info("SIEM forwarder process started (activates when this worker holds the leader lock)")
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
            async with httpx.AsyncClient(trust_env=False) as http_client:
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
    """Entry point started by the background leader; idles until a SIEM destination exists.

    In a sidecar (neither SWG_SIEM_EXPORTER=1 nor SIEM_EXPORT_IN_PROCESS=1, §12.2) it returns at
    once: no change stream, no checkpoint hook, nothing sent. Nothing is lost by that: events are
    in Mongo first and the exporter reads them by change stream (checkpoints included)."""
    if not _may_run_export():
        logger.info("SIEM forwarder idle in this process: exports run in the siem-exporter only")
        return
    await siem_forwarder_loop()


# ---------- W9-1e: the exporter's Test worker and heartbeat (§12.3, §13.6, §13.11) ----------

_TEST_RATE_KEY = "swg:siem:test:rate"
_TEST_MAX_AGE_SEC = 60.0


async def _write_test_result(rid: str, result: dict[str, Any]) -> None:
    r = database.redis_client
    if r is None:
        return
    try:
        await r.set(f"{SIEM_TEST_RES_PREFIX}{rid}", json.dumps(result, default=str), ex=60)
    except Exception:  # noqa: BLE001 - the route then answers exporter_unavailable
        logger.warning("SIEM Test result not written for %s", rid, exc_info=True)


async def _run_test(cfg: dict[str, Any]) -> dict[str, Any]:
    """Send the box's fixed sample after privacy, through the one sender (syslog) or the webhook
    path. One attempt; a failure never spills, dead-letters or trips the circuit; a success closes it."""
    policy = _privacy_policy(cfg)
    sample = {**sample_export_event(), "test_event": True}
    if policy.user_code and not policy.secret:
        return {"status": "not_sent", "error": "privacy_secret_unavailable", "message": "not sent: privacy secret unavailable"}
    sent = apply_privacy(sample, policy)
    if sent is None:
        return {"status": "not_sent", "error": "filtered_by_privacy", "message": "not sent: the privacy filter drops the sample"}
    dest = str(cfg.get("destination_type") or "none")
    if dest == "syslog":
        try:
            host, port, tls, fmt = _syslog_target(cfg)
        except ValueError:
            return {"status": "not_sent", "error": "client_key_unavailable", "message": "not sent: client key unavailable"}
        if not host:
            return {"status": "not_sent", "error": "no_destination", "message": "not sent: syslog_host required"}
        line = syslog_line(sent, fmt)
        siem_tls.set_last_error("")
        if tls is None:
            ok = await send_syslog_lines([line], host=host, port=port)
        else:
            ok = await send_syslog_lines([line], host=host, port=port, tls=tls, fresh=True)
        err = "" if ok else (siem_tls.last_error() or "syslog_send_failed")
        if ok:
            await _close_circuit()
        transport = "tls" if tls is not None else "udp"
        return {
            "status": "ok" if ok else "not_sent",
            "error": err,
            "message": (
                f"Test {fmt} line {'sent' if ok else 'not sent'} to syslog {host}:{port} over {transport}"
                + ("" if ok else f" ({err})")
                + " (sends to your SIEM — does not replace SIEM)"
            ),
            "transport": transport,
            "sample": sent,
            "line_preview": str(line)[:400],
        }
    if dest == "webhook":
        if not webhook_url_of(cfg):
            return {"status": "not_sent", "error": "no_destination", "message": "not sent: webhook URL is not configured"}
        async with httpx.AsyncClient(trust_env=False) as client:
            result = await send_test_events(client, sent)
        checks = result.get("checks") or []
        last_code = checks[-1].get("status_code") if checks else None
        preview = json.dumps(sent, separators=(",", ":"), default=str)[:400]
        if result.get("ok"):
            return {
                "status": "ok",
                "status_code": last_code,
                "message": "Test sent · your SIEM answered HTTP 2xx to one JSON event and to a gzip batch",
                "wire_format": "json",
                "checks": checks,
                "sample": sent,
                "line_preview": preview,
            }
        return {
            "status": "not_sent",
            "status_code": last_code,
            "error": result.get("error") or "delivery failed",
            "message": f"not sent: {result.get('error') or 'delivery failed'}",
            "wire_format": "json",
            "checks": checks,
            "sample": sent,
            "line_preview": preview,
        }
    return {"status": "not_sent", "error": "no_destination", "message": "not sent: no destination configured"}


async def siem_test_worker_once() -> bool:
    """Handle one Test request from ``swg:siem:test:req`` (exporter only). Only ``id`` and ``at``
    are read: the destination comes from the stored config, the sample is the box's fixed one.
    One test per 10 s per box. Returns True when a request was taken."""
    r = database.redis_client
    if r is None or not _is_exporter():
        return False
    raw = await r.rpop(SIEM_TEST_REQ_KEY)
    if not raw:
        return False
    try:
        req = json.loads(raw)
        rid = str(req["id"])
        at = float(req["at"])
    except (TypeError, ValueError, KeyError):
        logger.warning("SIEM Test request ignored: unreadable")
        return True
    if not rid or len(rid) > 64 or not all(c.isalnum() or c in "-_" for c in rid):
        logger.warning("SIEM Test request ignored: bad id")
        return True
    if abs(time.time() - at) > _TEST_MAX_AGE_SEC:
        logger.warning("SIEM Test request %s dropped: older than %ss", rid, int(_TEST_MAX_AGE_SEC))
        return True
    if not await r.set(_TEST_RATE_KEY, "1", nx=True, ex=10):
        await _write_test_result(rid, {"status": "not_sent", "error": "rate_limited", "message": "not sent: one test per 10 seconds"})
        return True
    cfg = await get_log_export_config()
    if not cfg.get("enabled"):
        result = {"status": "skipped", "message": "Log export disabled"}
    else:
        try:
            result = await _run_test(cfg)
        except Exception as exc:  # noqa: BLE001 - the operator gets a named failure, not a hang
            logger.exception("SIEM Test failed")
            result = {"status": "not_sent", "error": type(exc).__name__, "message": "not sent: the test failed"}
    await _write_test_result(rid, result)
    return True


async def write_exporter_heartbeat() -> None:
    """``swg:siem:exporter:status`` (TTL 60 s): the EFFECTIVE egress gate (R4d), so Health, the page
    and the inbox never say "still sending" while the exporter refuses."""
    r = database.redis_client
    if r is None:
        return
    gate = egress_gate()
    try:
        cfg = await get_log_export_config()
        last_error = str(cfg.get("last_error") or "") or None
    except Exception:  # noqa: BLE001
        last_error = None
    beat = {
        "at": time.time(),
        "egress_state": gate.get("state"),
        "reason": gate.get("reason"),
        "not_ready_since": gate.get("not_ready_since"),
        "last_error": last_error,
    }
    await r.set(EXPORTER_STATUS_KEY, json.dumps(beat), ex=60)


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
