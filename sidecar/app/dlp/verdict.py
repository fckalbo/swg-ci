"""DLP verdict settlement — MongoDB ``dlp_events`` compliance ledger."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

from .. import database
from .evidence_store import put_evidence_blob

logger = logging.getLogger(__name__)

# Persist masked evidence for violation-class outcomes only (not every allow).
_EVIDENCE_RISK_ACTIONS = frozenset({"alert", "block", "justify"})


def _mask_sample(text: str) -> str:
    raw = (text or "").strip()
    if len(raw) <= 4:
        return "****"
    return raw[:4] + "****"


async def settle_dlp_event(
    *,
    correlation_id: str,
    tenant_id: str,
    lic_id: str,
    user_id: str,
    channel: str,
    verdict: str,
    triggered_rule: str | None = None,
    risk_action: str = "block",
    filename_meta: str | None = None,
    dest_host: str | None = None,
    message_id: str | None = None,
    content_length: int = 0,
    match_count: int = 0,
    masked_samples: list[str] | None = None,
    scan_duration_ms: int = 0,
    scan_path: str = "sync",
    client_ip: str | None = None,
    file_hash: str | None = None,
    file_size: int | None = None,
    dest_class: str | None = None,
    dest_label: str | None = None,
    sensitivity_class: str | None = None,
    sensitivity_signals: list[str] | None = None,
    device_id: str | None = None,
    action: str | None = None,
    justification: str | None = None,
    severity: str | None = None,
    partner_source: str | None = None,
    extra: dict[str, Any] | None = None,
    event_id: str | None = None,
) -> None:
    """Persist a DLP incident / allow record to MongoDB ``dlp_events``."""
    import uuid

    from pymongo.errors import DuplicateKeyError

    event_id = (event_id or "").strip() or str(uuid.uuid4())
    corr = (correlation_id or "").strip() or f"tap-{uuid.uuid4()}"
    doc: dict[str, Any] = {
        "event_id": event_id,
        "correlation_id": corr,
        "tenant_id": tenant_id,
        "lic_id": lic_id,
        "timestamp": datetime.now(UTC),
        "user_id": user_id,
        "channel": channel,
        "verdict": verdict,
        "risk_action": risk_action,
        "content_length": content_length,
        "match_count": match_count,
        "masked_samples": masked_samples or [],
        "scan_duration_ms": scan_duration_ms,
        "scan_path": scan_path,
    }
    if triggered_rule:
        doc["triggered_rule"] = triggered_rule
    if filename_meta:
        doc["filename_meta"] = filename_meta
    if dest_host:
        doc["dest_host"] = dest_host
    if message_id:
        doc["message_id"] = message_id
    if client_ip:
        doc["client_ip"] = client_ip
    if file_hash:
        doc["file_hash"] = file_hash
    if file_size is not None:
        doc["file_size"] = int(file_size)
    if dest_class:
        doc["dest_class"] = dest_class
    if dest_label:
        doc["dest_label"] = dest_label
    if sensitivity_class:
        doc["sensitivity_class"] = sensitivity_class
    if sensitivity_signals:
        doc["sensitivity_signals"] = list(sensitivity_signals)
    if device_id:
        doc["device_id"] = device_id
    if action:
        doc["action"] = action
    if justification:
        doc["justification"] = justification[:512]
    if severity:
        doc["severity"] = severity
    if partner_source:
        doc["partner_source"] = partner_source
    if extra:
        doc["extra"] = extra

    risk_l = str(risk_action or "").strip().lower()
    if risk_l in _EVIDENCE_RISK_ACTIONS:
        payload = json.dumps(
            {
                "correlation_id": corr,
                "event_id": event_id,
                "tenant_id": tenant_id,
                "verdict": verdict,
                "risk_action": risk_action,
                "scan_path": scan_path,
                "triggered_rule": triggered_rule,
                "masked_samples": masked_samples or [],
                "file_hash": file_hash,
                "content_length": content_length,
                "dest_host": dest_host,
                "filename_meta": filename_meta,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        uri = await put_evidence_blob(
            tenant_id=tenant_id or "unknown",
            correlation_id=corr or "unknown",
            payload=payload,
            content_type="application/json",
        )
        if uri:
            doc["evidence_uri"] = uri

    coll = database.dlp_events_collection
    if coll is None:
        logger.error("dlp_events collection unavailable; cannot settle %s", corr)
        try:
            from ..classifier_metrics import swg_dlp_events_lost_total

            swg_dlp_events_lost_total.inc()
        except Exception:
            pass
        raise RuntimeError("dlp_events collection unavailable")
    # Unique index is on correlation_id (and event_id when present). Never drop the event
    # silently: retry with fresh ids on a collision (F-040), then raise so the caller
    # (tap worker) can apply its own retry. Bounded — no infinite loop.
    for attempt in range(5):
        try:
            await coll.insert_one(doc)
            return
        except DuplicateKeyError:
            event_id = str(uuid.uuid4())
            corr = f"tap-{uuid.uuid4()}"
            doc["event_id"] = event_id
            doc["correlation_id"] = corr
            logger.warning(
                "DLP event unique collision; retrying with new ids (attempt %s)",
                attempt + 1,
            )
    logger.error("DLP event insert failed after retries for tenant=%s", tenant_id)
    try:
        from ..classifier_metrics import swg_dlp_events_lost_total

        swg_dlp_events_lost_total.inc()
    except Exception:
        pass
    raise RuntimeError(f"DLP event insert failed after retries for tenant={tenant_id}")


def masked_samples_from_match(matched_text: str) -> list[str]:
    return [_mask_sample(matched_text)]
