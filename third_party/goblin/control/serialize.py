"""Session JSON for the operator API."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any


def parse_iso(stamp: str | None) -> datetime | None:
    if not stamp:
        return None
    raw = stamp.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def public_session(doc: dict[str, Any], *, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    expires = parse_iso(doc.get("expires_at"))
    remaining = None
    if expires is not None and doc.get("status") in {"pending", "running"}:
        remaining = max(0, int((expires - now).total_seconds()))
    policy = doc.get("policy_json") or "{}"
    if isinstance(policy, str):
        try:
            policy = json.loads(policy)
        except json.JSONDecodeError:
            policy = {}
    return {
        "id": doc.get("id"),
        "image_id": doc.get("image_id"),
        "connect_url": doc.get("connect_url"),
        "target_url": doc.get("target_url"),
        "status": doc.get("status"),
        "reason": (doc.get("error_reason") or None) if doc.get("status") == "error" else None,
        "off_path": bool(doc.get("off_path")),
        "policy": policy,
        "created_at": doc.get("created_at"),
        "expires_at": doc.get("expires_at"),
        "created_by": doc.get("created_by"),
        "remaining_seconds": remaining,
        "oom_events": int(doc.get("oom_events") or 0),
        "session_ip": (doc.get("session_ip") or None),
    }
