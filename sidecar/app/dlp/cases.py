"""E2 + PR20: SOC case workflow side collection (immutable dlp_events ledger).

PR20 queue statuses (canonical): open → under_review → dismissed → resolved.
Legacy aliases (new/assigned/false_positive) normalize on write.
Not a CRM or ticketing system — operator workflow notes only.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from .. import config, database

# Canonical PR20 statuses.
QUEUE_STATUSES = frozenset({"open", "under_review", "dismissed", "resolved"})
# Accepted on input (legacy E2 + canonical).
CASE_STATUSES = QUEUE_STATUSES | frozenset({"new", "assigned", "false_positive"})

_STATUS_ALIASES = {
    "new": "open",
    "assigned": "under_review",
    "false_positive": "dismissed",
}

DLP_QUEUE_HONESTY = (
    "DLP compliance queue is an operator to-do list over dlp_cases — "
    "detect-only / tap_stream badges stay honest. Not a CRM. Not a ticketing system. "
    "Resolved requires an explicit operator action with notes."
)

# Open queue = not yet closed.
OPEN_QUEUE_STATUSES = frozenset({"open", "under_review", "new", "assigned"})


def normalize_case_status(raw: str | None) -> str:
    """Map legacy aliases to PR20 canonical status."""
    s = (raw or "open").strip().lower()
    s = _STATUS_ALIASES.get(s, s)
    if s not in QUEUE_STATUSES:
        raise ValueError(f"case_status must be one of {sorted(QUEUE_STATUSES)} (aliases: new/assigned/false_positive)")
    return s


def default_case(*, tenant_id: str, correlation_id: str, event_id: str | None = None) -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "tenant_id": tenant_id,
        "correlation_id": correlation_id,
        "event_id": event_id,
        "case_status": "open",
        "assignee": None,
        "notes": "",
        "resolved_at": None,
        "status_history": [],
        "created_at": now,
        "updated_at": now,
    }


def serialize_case(doc: dict[str, Any] | None, *, fallback: dict[str, Any] | None = None) -> dict[str, Any]:
    if not doc:
        doc = fallback or {}
    raw_status = doc.get("case_status") or "open"
    try:
        status = normalize_case_status(str(raw_status))
    except ValueError:
        status = str(raw_status)
    history = doc.get("status_history") or []
    if not isinstance(history, list):
        history = []
    return {
        "case_id": str(doc.get("_id", "")) or None,
        "correlation_id": doc.get("correlation_id"),
        "event_id": doc.get("event_id"),
        "case_status": status,
        "assignee": doc.get("assignee"),
        "notes": doc.get("notes") or "",
        "resolved_at": doc.get("resolved_at").isoformat()
        if hasattr(doc.get("resolved_at"), "isoformat")
        else doc.get("resolved_at"),
        "updated_at": doc.get("updated_at").isoformat()
        if hasattr(doc.get("updated_at"), "isoformat")
        else doc.get("updated_at"),
        "status_history": history[-20:],
        "honesty": DLP_QUEUE_HONESTY,
        "claims": {
            "crm": False,
            "ticketing": False,
            "auto_resolved": False,
        },
    }


async def get_case_for_correlation(tenant_id: str, correlation_id: str) -> dict[str, Any] | None:
    coll = database.dlp_cases_collection
    if coll is None or not correlation_id:
        return None
    return await coll.find_one({"tenant_id": tenant_id, "correlation_id": correlation_id})


def queue_enabled() -> bool:
    return bool(getattr(config, "FF_DLP_QUEUE", False))


def queue_status_payload() -> dict[str, Any]:
    enabled = queue_enabled()
    return {
        "configured": enabled,
        "ff_dlp_queue": enabled,
        "status": "queue_ready" if enabled else "disabled",
        "statuses": sorted(QUEUE_STATUSES),
        "honesty": DLP_QUEUE_HONESTY,
        "claims": {
            "crm": False,
            "ticketing": False,
            "auto_resolved": False,
        },
    }


async def upsert_case(
    *,
    tenant_id: str,
    correlation_id: str,
    event_id: str | None,
    case_status: str | None = None,
    assignee: str | None = None,
    notes: str | None = None,
    actor: str | None = None,
    require_notes_on_close: bool = True,
) -> dict[str, Any]:
    coll = database.dlp_cases_collection
    if coll is None:
        raise RuntimeError("dlp_cases unavailable")
    now = datetime.now(UTC)
    existing = await coll.find_one({"tenant_id": tenant_id, "correlation_id": correlation_id})
    if case_status is None:
        status = normalize_case_status(str((existing or {}).get("case_status") or "open"))
    else:
        status = normalize_case_status(case_status)
    # Closing requires notes on *this* operator action (do not silently reuse prior notes).
    if require_notes_on_close and status in ("resolved", "dismissed"):
        if notes is None or not str(notes).strip():
            raise ValueError("notes required when setting case_status to resolved or dismissed")
    note_text = notes if notes is not None else ((existing or {}).get("notes") or "")
    note_text = str(note_text or "")

    prev = normalize_case_status(str((existing or {}).get("case_status") or "open")) if existing else None
    fields: dict[str, Any] = {
        "case_status": status,
        "updated_at": now,
        "event_id": event_id or (existing or {}).get("event_id"),
    }
    if assignee is not None:
        fields["assignee"] = assignee.strip() or None
    if notes is not None:
        fields["notes"] = notes[:4000]
    if status in ("resolved", "dismissed"):
        fields["resolved_at"] = now
    elif status in ("open", "under_review"):
        fields["resolved_at"] = None

    history_entry = None
    if prev is None or prev != status or (notes is not None and notes.strip()):
        history_entry = {
            "at": now.isoformat().replace("+00:00", "Z"),
            "from": prev,
            "to": status,
            "actor": (actor or "operator").strip()[:128] or "operator",
            "notes": (note_text[:500] if status in ("resolved", "dismissed") else ""),
        }

    if existing:
        update: dict[str, Any] = {"$set": fields}
        if history_entry is not None:
            update["$push"] = {
                "status_history": {
                    "$each": [history_entry],
                    "$slice": -50,
                }
            }
        await coll.update_one({"_id": existing["_id"]}, update)
        doc = await coll.find_one({"_id": existing["_id"]})
        assert doc is not None
        return doc
    doc = default_case(tenant_id=tenant_id, correlation_id=correlation_id, event_id=event_id)
    doc.update(fields)
    if history_entry is not None:
        doc["status_history"] = [history_entry]
    await coll.insert_one(doc)
    return doc
