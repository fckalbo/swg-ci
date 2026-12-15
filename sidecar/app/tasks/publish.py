"""Create and update task records; audit start/end; redact error.detail."""

from __future__ import annotations

import logging
import secrets
from datetime import datetime, timezone
from typing import Any

from .. import database
from ..audit_chain import write_audit_entry
from .redact import redact_error_detail, redact_free_text, redact_task_record
from . import store as task_store
from .visibility import default_visibility_for_kind

logger = logging.getLogger(__name__)

_TERMINAL_STATES = frozenset({"done", "failed", "cancelled"})


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def new_task_id() -> str:
    return f"t-{secrets.token_hex(3)}"


async def _audit(action: str, *, user_id: str, tenant_id: str, details: dict[str, Any]) -> None:
    coll = getattr(database, "admin_audit_collection", None)
    meta = getattr(database, "admin_audit_meta_collection", None)
    if coll is None or meta is None:
        return
    try:
        await write_audit_entry(
            coll,
            meta,
            {
                "user_id": user_id or "appliance",
                "tenant_id": tenant_id or "global",
                "action": action,
                "details": details,
            },
        )
    except Exception:  # noqa: BLE001 — audit must not break task publishing
        logger.exception("task audit %s failed", action)


async def publish_task(
    *,
    kind: str,
    title: dict[str, Any],
    started_by: str,
    visibility: list[str] | None = None,
    steps: list[dict[str, Any]] | None = None,
    now: dict[str, Any] | None = None,
    leave: list[str] | None = None,
    cancellable: bool = False,
    measure: dict[str, Any] | None = None,
    scope: dict[str, Any] | None = None,
    task_id: str | None = None,
    tenant_id: str = "global",
    state: str = "running",
    audit: bool = True,
) -> dict[str, Any]:
    """Create a running (or queued→waiting) task and optionally audit ``task_start``.

    Adapters for jobs that already write an admin-audit row pass ``audit=False``
    so the inventory stays one trail row per mutating route.
    """
    tid = (task_id or new_task_id()).strip()
    existing = await task_store.get_store().get(tid)
    if existing is not None and existing.get("state") in _TERMINAL_STATES:
        mapped_incoming = "waiting" if state == "queued" else state
        if mapped_incoming not in _TERMINAL_STATES:
            logger.warning(
                "tasks: refusing publish of terminal task id=%s from %s to %s",
                tid,
                existing.get("state"),
                mapped_incoming,
            )
            return existing
    ts = _utcnow_iso()
    mapped_state = "waiting" if state == "queued" else state
    waiting_on = {"key": "task.state.queued", "params": {}} if state == "queued" else None
    row = redact_task_record(
        {
            "id": tid,
            "kind": kind,
            "title": title,
            "started_by": started_by,
            "started_at": ts,
            "updated_at": ts,
            "ended_at": None,
            "state": mapped_state,
            "waiting_on": waiting_on,
            "now": now or {"key": "task.now.started", "params": {}},
            "steps": steps or [],
            "measure": measure,
            "leave": leave or ["page_ok"],
            "cancellable": bool(cancellable),
            "result": None,
            "error": None,
            "scope": scope,
            "visibility": list(visibility) if visibility is not None else default_visibility_for_kind(kind),
            "source": "sidecar",
            "tenant_id": (tenant_id or "global").strip() or "global",
        }
    )
    stored = await task_store.get_store().upsert(row)
    # Store write path refuses leaving a terminal state; skip start audit if refused.
    if (
        existing is not None
        and existing.get("state") in _TERMINAL_STATES
        and stored.get("state") == existing.get("state")
        and mapped_state != existing.get("state")
    ):
        return stored
    if audit:
        await _audit(
            "task_start",
            user_id=started_by,
            tenant_id=tenant_id,
            details={"task_id": tid, "kind": kind},
        )
    return stored


async def update_task(task_id: str, **fields: Any) -> dict[str, Any] | None:
    store = task_store.get_store()
    row = await store.get(task_id)
    if not row:
        return None
    new_state = fields.get("state")
    if (
        row.get("state") in _TERMINAL_STATES
        and new_state is not None
        and new_state not in _TERMINAL_STATES
    ):
        logger.warning(
            "tasks: refusing to move terminal task id=%s from %s to %s",
            task_id,
            row.get("state"),
            new_state,
        )
        return row
    if "error" in fields and isinstance(fields["error"], dict):
        err = dict(fields["error"])
        if "detail" in err:
            err["detail"] = redact_error_detail(err.get("detail"))
        fields["error"] = err
    row.update(fields)
    row["updated_at"] = _utcnow_iso()
    row = redact_task_record(row)
    return await store.upsert(row)


async def fail_task(
    task_id: str,
    *,
    detail: str,
    next_step: dict[str, Any] | None = None,
    log_path: str | None = None,
    log_service: str | None = None,
    tenant_id: str = "global",
    audit: bool = True,
) -> dict[str, Any] | None:
    store = task_store.get_store()
    row = await store.get(task_id)
    if not row:
        return None
    redacted = redact_error_detail(detail)
    row["state"] = "failed"
    row["ended_at"] = _utcnow_iso()
    row["updated_at"] = row["ended_at"]
    row["error"] = {
        "detail": redacted,
        "next": next_step or {"key": "task.next.tryAgain", "params": {}},
        "log_path": log_path,
        "log_service": log_service,
    }
    row["cancellable"] = False
    stored = await store.upsert(redact_task_record(row))
    # Store write path refuses leaving a terminal state; do not audit a refused fail.
    if stored.get("state") != "failed":
        return stored
    if audit:
        await _audit(
            "task_end",
            user_id=str(row.get("started_by") or "appliance"),
            tenant_id=tenant_id,
            details={"task_id": task_id, "state": "failed"},
        )
    return stored


async def complete_task(
    task_id: str,
    *,
    result: dict[str, Any] | None = None,
    now: dict[str, Any] | None = None,
    tenant_id: str = "global",
    audit: bool = True,
) -> dict[str, Any] | None:
    store = task_store.get_store()
    row = await store.get(task_id)
    if not row:
        return None
    row["state"] = "done"
    row["ended_at"] = _utcnow_iso()
    row["updated_at"] = row["ended_at"]
    row["result"] = result
    if now is not None:
        row["now"] = now
    row["cancellable"] = False
    stored = await store.upsert(redact_task_record(row))
    # Store write path refuses leaving a terminal state (e.g. cancelled→done).
    if stored.get("state") != "done":
        return stored
    if audit:
        await _audit(
            "task_end",
            user_id=str(row.get("started_by") or "appliance"),
            tenant_id=tenant_id,
            details={"task_id": task_id, "state": "done"},
        )
    return stored


async def cancel_task(
    task_id: str,
    *,
    cancelled_by: str,
    tenant_id: str = "global",
    system: bool = False,
    message: str | None = None,
) -> dict[str, Any] | None:
    """Cancel a task. User cancels require ``cancellable``; ``system=True`` bypasses that."""
    store = task_store.get_store()
    row = await store.get(task_id)
    if not row:
        return None
    if not system and not row.get("cancellable"):
        return None
    if row.get("source") == "host":
        return None
    if row.get("state") in _TERMINAL_STATES:
        return None
    ts = _utcnow_iso()
    row["state"] = "cancelled"
    row["ended_at"] = ts
    row["updated_at"] = ts
    row["cancellable"] = False
    actor = cancelled_by if not system else (cancelled_by or "system")
    params: dict[str, Any] = {"who": actor, "time": ts}
    if message:
        params["message"] = redact_free_text(message)[:200]
    row["now"] = {
        "key": "task.now.cancelledBy",
        "params": params,
    }
    stored = await store.upsert(redact_task_record(row))
    # A peer worker may have finished the task between get() and upsert(): the store keeps
    # that terminal state. Then this cancel did not happen — no audit row, report "not cancelled".
    if stored.get("state") != "cancelled":
        return None
    await _audit(
        "task_end",
        user_id=actor,
        tenant_id=tenant_id,
        details={
            "task_id": task_id,
            "state": "cancelled",
            "system": bool(system),
            "actor": actor,
        },
    )
    return stored
