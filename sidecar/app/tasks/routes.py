"""Tasks API: GET /api/v1/tasks, GET /api/v1/tasks/{id}, POST .../cancel."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from ..auth import Identity, require_role
from . import publish
from . import store as task_store
from .redact import redact_task_record
from .store import TaskStoreUnavailable
from .visibility import filter_tasks_for_caller

router = APIRouter(prefix="/api/v1/tasks", tags=["tasks"])


def _unavailable() -> HTTPException:
    return HTTPException(status_code=503, detail="task list unavailable")

_SINCE_MAP = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}


def _parse_iso(value: Any) -> datetime | None:
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _since_cutoff(since: str | None) -> datetime | None:
    if not since:
        return None
    delta = _SINCE_MAP.get(str(since).strip().lower())
    if delta is None:
        return None
    return datetime.now(timezone.utc) - delta


@router.get("")
async def list_tasks(
    state: str | None = Query(default=None),
    since: str | None = Query(default=None),
    mine: bool = Query(default=False),
    kind: str | None = Query(default=None),
    principal: Identity = Depends(require_role("auditor")),
):
    store = task_store.get_store()
    try:
        await store.refresh_host_tasks()
        items = await store.list_all()
    except TaskStoreUnavailable as exc:
        raise _unavailable() from exc
    items = filter_tasks_for_caller(items, roles=principal.roles, user_id=principal.user_id)

    if state:
        wanted = {s.strip() for s in state.split(",") if s.strip()}
        # queued is shown as waiting
        if "waiting" in wanted:
            wanted.add("queued")
        items = [t for t in items if str(t.get("state") or "") in wanted]
    if kind:
        items = [t for t in items if str(t.get("kind") or "") == kind]
    if mine:
        uid = str(principal.user_id or "").strip()
        items = [t for t in items if str(t.get("started_by") or "").strip() == uid]
    cutoff = _since_cutoff(since)
    if cutoff is not None:
        filtered = []
        for t in items:
            started = _parse_iso(t.get("started_at"))
            if started is None or started >= cutoff:
                filtered.append(t)
        items = filtered

    # Running/waiting first, then newest started.
    def sort_key(t: dict[str, Any]):
        st = str(t.get("state") or "")
        active = 0 if st in ("running", "waiting", "queued") else 1
        started = _parse_iso(t.get("started_at")) or datetime.min.replace(tzinfo=timezone.utc)
        return (active, -started.timestamp())

    items.sort(key=sort_key)
    return {"ok": True, "items": [redact_task_record(t) for t in items]}


@router.get("/{task_id}")
async def get_task(
    task_id: str,
    principal: Identity = Depends(require_role("auditor")),
):
    store = task_store.get_store()
    try:
        await store.refresh_host_tasks()
        row = await store.get(task_id)
    except TaskStoreUnavailable as exc:
        raise _unavailable() from exc
    if not row:
        raise HTTPException(status_code=404, detail="task_not_found")
    visible = filter_tasks_for_caller([row], roles=principal.roles, user_id=principal.user_id)
    if not visible:
        raise HTTPException(status_code=404, detail="task_not_found")
    return redact_task_record(visible[0])


@router.post("/{task_id}/cancel")
async def cancel_task(
    task_id: str,
    principal: Identity = Depends(require_role("admin")),
):
    store = task_store.get_store()
    try:
        row = await store.get(task_id)
    except TaskStoreUnavailable as exc:
        raise _unavailable() from exc
    if not row:
        raise HTTPException(status_code=404, detail="task_not_found")
    visible = filter_tasks_for_caller([row], roles=principal.roles, user_id=principal.user_id)
    if not visible:
        raise HTTPException(status_code=404, detail="task_not_found")
    if not row.get("cancellable") or row.get("source") == "host":
        raise HTTPException(status_code=409, detail="task_not_cancellable")
    try:
        cancelled = await publish.cancel_task(
            task_id,
            cancelled_by=principal.user_id or "admin",
            tenant_id=principal.tenant_id or "global",
        )
    except TaskStoreUnavailable as exc:
        raise _unavailable() from exc
    if cancelled is None:
        raise HTTPException(status_code=409, detail="task_not_cancellable")
    return redact_task_record(cancelled)
