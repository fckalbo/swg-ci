"""Publish-only adapters for existing jobs (no behaviour change to their APIs)."""

from __future__ import annotations

import hashlib
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from .. import database
from ..auth import get_tenant_key
from ..redis_call import redis_call, redis_call_or_none
from . import publish
from .redact import redact_free_text
from .visibility import default_visibility_for_kind

logger = logging.getLogger(__name__)

_STATUS_MAP = {
    "queued": "queued",
    "running": "running",
    "done": "done",
    "error": "failed",
    "failed": "failed",
    "cancelled": "cancelled",
}

_TERMINAL_STATES = frozenset({"done", "failed", "cancelled"})
_NON_TERMINAL_STATES = frozenset({"running", "waiting", "queued"})

# Tenant's in-flight guided CA change (Redis; Mongo fallback). Align TTL with task store.
_CA_CURRENT_KEY = "tasks:ca_change:current"
_CA_CURRENT_MONGO = "tasks_ca_change_current"
_CA_CURRENT_TTL_SECONDS = 30 * 24 * 3600
_CA_IDENTITY_UNREADABLE = "not_known: CA change identity unreadable"
_CA_STALE_OTHER = "not_known: superseded or identity unreadable"
_CA_SUPERSEDED = "superseded by a new CA change"


def ca_task_id(*, staged_at: str | None = None, fingerprint: str | None = None) -> str:
    """One task id per guided CA change (staged identity), never per admin."""
    identity = (fingerprint or staged_at or "").strip()
    if not identity:
        raise ValueError("ca_task_id requires staged_at or fingerprint from the staged change")
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:12]
    return f"ca-rotate-{digest}"


def mint_ca_task_id() -> str:
    """Unique id when the rotator omits staged identity (uuid4 hex)."""
    return f"ca-rotate-{uuid.uuid4().hex}"


def _ca_current_redis_key(tenant_id: str) -> str:
    return get_tenant_key(_CA_CURRENT_KEY, tenant_id=tenant_id or "global")


async def set_current_ca_change_task_id(tenant_id: str, task_id: str) -> None:
    """Record the tenant's current CA-change task id in Redis AND Mongo (best-effort each)."""
    tid = (tenant_id or "global").strip() or "global"
    job = (task_id or "").strip()
    if not job:
        return
    redis_ok = False
    mongo_ok = False
    key = _ca_current_redis_key(tid)
    if database.redis_client is not None:
        try:
            await redis_call(
                database.redis_client.set,
                key,
                job,
                ex=_CA_CURRENT_TTL_SECONDS,
            )
            redis_ok = True
        except Exception:  # noqa: BLE001 — still try Mongo
            logger.debug("tasks: redis set current ca.change id failed; trying mongo", exc_info=True)
    coll = database.authenticated_collection(_CA_CURRENT_MONGO)
    if coll is not None:
        try:
            await coll.update_one(
                {"_id": tid},
                {
                    "$set": {
                        "task_id": job,
                        "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    }
                },
                upsert=True,
            )
            mongo_ok = True
        except Exception:  # noqa: BLE001
            logger.exception("tasks: mongo set current ca.change id failed tenant=%s", tid)
    if not redis_ok and not mongo_ok:
        logger.warning("tasks: cannot record current ca.change id for tenant=%s (no redis/mongo)", tid)


async def _usable_current_ca_change_id(task_id: str) -> str | None:
    """Return ``task_id`` only when its store row exists and is non-terminal."""
    from . import store as task_store

    text = (task_id or "").strip()
    if not text:
        return None
    row = await task_store.get_store().get(text)
    if row is None or row.get("state") in _TERMINAL_STATES:
        return None
    return text


async def get_current_ca_change_task_id(tenant_id: str) -> str | None:
    """Return the tenant's recorded current CA-change task id, if usable.

    A recorded id whose store row is missing or already terminal is ignored
    (stale after a partial clear or a superseded change).
    """
    tid = (tenant_id or "global").strip() or "global"
    key = _ca_current_redis_key(tid)
    if database.redis_client is not None:
        try:
            raw = await redis_call_or_none(database.redis_client.get, key)
            if raw is not None:
                text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else str(raw)
                text = text.strip()
                if text:
                    usable = await _usable_current_ca_change_id(text)
                    if usable:
                        return usable
                    # Stale in Redis: fall through to Mongo (may also be stale).
        except Exception:  # noqa: BLE001
            logger.debug("tasks: redis get current ca.change id failed; trying mongo", exc_info=True)
    coll = database.authenticated_collection(_CA_CURRENT_MONGO)
    if coll is None:
        return None
    try:
        doc = await coll.find_one({"_id": tid})
    except Exception:  # noqa: BLE001
        logger.debug("tasks: mongo get current ca.change id failed", exc_info=True)
        return None
    if not isinstance(doc, dict):
        return None
    text = str(doc.get("task_id") or "").strip()
    if not text:
        return None
    return await _usable_current_ca_change_id(text)


async def clear_current_ca_change_task_id(tenant_id: str) -> None:
    """Clear Redis and Mongo current-id records independently (one failure does not skip the other)."""
    tid = (tenant_id or "global").strip() or "global"
    key = _ca_current_redis_key(tid)
    if database.redis_client is not None:
        try:
            await redis_call_or_none(database.redis_client.delete, key)
        except Exception:  # noqa: BLE001
            logger.warning(
                "tasks: redis clear current ca.change id failed tenant=%s",
                tid,
                exc_info=True,
            )
    coll = database.authenticated_collection(_CA_CURRENT_MONGO)
    if coll is None:
        return
    try:
        await coll.delete_one({"_id": tid})
    except Exception:  # noqa: BLE001
        logger.warning(
            "tasks: mongo clear current ca.change id failed tenant=%s",
            tid,
            exc_info=True,
        )


async def list_nonterminal_ca_change_ids(tenant_id: str) -> list[str]:
    """Non-terminal ``ca.change`` task ids for one tenant."""
    from . import store as task_store

    tid = (tenant_id or "global").strip() or "global"
    rows = await task_store.get_store().list_all()
    out: list[str] = []
    for row in rows:
        if row.get("kind") != "ca.change":
            continue
        if row.get("state") not in _NON_TERMINAL_STATES:
            continue
        row_tenant = str(row.get("tenant_id") or "global").strip() or "global"
        if row_tenant != tid:
            continue
        job = str(row.get("id") or "").strip()
        if job:
            out.append(job)
    return out


async def cancel_superseded_ca_change_tasks(*, tenant_id: str) -> None:
    """Cancel every non-terminal ``ca.change`` for the tenant before a new start.

    One guided CA change may be in flight per box; prior rows are stale by definition.
    System actor; message ``superseded by a new CA change``. Clears the recorded current id.
    """
    tid = (tenant_id or "global").strip() or "global"
    leftovers = await list_nonterminal_ca_change_ids(tid)
    for job_id in leftovers:
        await publish_job_as_task(
            kind="ca.change",
            job_id=job_id,
            started_by="system",
            status="cancelled",
            message=_CA_SUPERSEDED,
            title_key="task.title.caChange",
            tenant_id=tid,
        )
    await clear_current_ca_change_task_id(tid)


async def _fail_other_nonterminal_ca_changes(
    *,
    tenant_id: str,
    started_by: str,
    keep_ids: set[str],
    title_key: str,
) -> None:
    """Fail leftover non-terminal ca.change rows that are not the outcome targets."""
    tid = (tenant_id or "global").strip() or "global"
    actor = started_by or "admin"
    leftovers = await list_nonterminal_ca_change_ids(tid)
    others = [job for job in leftovers if job not in keep_ids]
    if not others:
        return
    logger.error(
        "tasks: finishing %s other non-terminal ca.change rows as not_known "
        "(superseded or identity unreadable) tenant=%s keep=%s",
        len(others),
        tid,
        sorted(keep_ids),
    )
    for job_id in others:
        await publish_job_as_task(
            kind="ca.change",
            job_id=job_id,
            started_by=actor,
            status="failed",
            message=_CA_STALE_OTHER,
            title_key=title_key,
            tenant_id=tid,
        )


async def _finish_ca_change_outcome(
    *,
    tenant_id: str,
    started_by: str,
    status: str,
    message: str,
    job_id: str,
    title_key: str,
) -> None:
    await publish_job_as_task(
        kind="ca.change",
        job_id=job_id,
        started_by=started_by,
        status=status,
        message=message,
        title_key=title_key,
        tenant_id=tenant_id,
    )


async def _fail_all_leftover_ca_changes_not_known(
    *,
    tenant_id: str,
    started_by: str,
    leftovers: list[str],
    title_key: str,
) -> None:
    tid = (tenant_id or "global").strip() or "global"
    logger.error(
        "tasks: CA change identity unreadable; failing %s leftover ca.change rows tenant=%s",
        len(leftovers),
        tid,
    )
    for leftover in leftovers:
        await publish_job_as_task(
            kind="ca.change",
            job_id=leftover,
            started_by=started_by,
            status="failed",
            message=_CA_IDENTITY_UNREADABLE,
            title_key=title_key,
            tenant_id=tid,
        )


async def finish_ca_change_tasks(
    *,
    tenant_id: str,
    started_by: str,
    status: str,
    job_id: str | None = None,
    title_key: str = "task.title.caChange",
) -> None:
    """Publish a terminal update for a CA change, with recorded-id / leftover fallbacks.

    ``status`` is ``done`` (confirm) or ``cancelled`` (abort).

    When ``job_id`` (identity) is set:
    - If the identity row already exists (any state): finish only that row when it is
      non-terminal; leave the recorded current id alone (do not reopen a superseded
      change onto a newer in-flight row).
    - If the identity row is missing (start minted because identity was absent): apply
      the same outcome to the recorded current id when usable, and also publish the
      identity id (dual terminal rows accepted). With no usable record: exactly one
      non-terminal ``ca.change`` for the tenant gets the outcome; several fail
      ``not_known``.

    When ``job_id`` is absent: usable recorded id; else single leftover → outcome;
    else several leftovers → fail ``not_known``. Clears the recorded current id after
    finishing the current change (not after a stale confirm of a superseded identity).
    """
    from . import store as task_store

    tid = (tenant_id or "global").strip() or "global"
    actor = started_by or "admin"
    message = "confirmed" if status == "done" else "aborted"
    identity = (job_id or "").strip() or None
    recorded = await get_current_ca_change_task_id(tid)
    keep: set[str] = set()

    if identity:
        identity_row = await task_store.get_store().get(identity)
        if identity_row is not None:
            # Identity exists (any state): finish only that row if non-terminal.
            if identity_row.get("state") not in _TERMINAL_STATES:
                keep.add(identity)
                await _finish_ca_change_outcome(
                    tenant_id=tid,
                    started_by=actor,
                    status=status,
                    message=message,
                    job_id=identity,
                    title_key=title_key,
                )
                # Only clear / fail-others when this identity is the current change.
                if not recorded or recorded == identity:
                    await _fail_other_nonterminal_ca_changes(
                        tenant_id=tid,
                        started_by=actor,
                        keep_ids=keep,
                        title_key=title_key,
                    )
                    await clear_current_ca_change_task_id(tid)
            # Terminal identity (e.g. superseded cancelled): leave recorded alone.
            return

        # Identity row missing: outcome goes to recorded when usable (minted start).
        if recorded:
            keep.add(recorded)
            await _finish_ca_change_outcome(
                tenant_id=tid,
                started_by=actor,
                status=status,
                message=message,
                job_id=recorded,
                title_key=title_key,
            )
            keep.add(identity)
            await _finish_ca_change_outcome(
                tenant_id=tid,
                started_by=actor,
                status=status,
                message=message,
                job_id=identity,
                title_key=title_key,
            )
            await _fail_other_nonterminal_ca_changes(
                tenant_id=tid,
                started_by=actor,
                keep_ids=keep,
                title_key=title_key,
            )
            await clear_current_ca_change_task_id(tid)
            return

        leftovers = await list_nonterminal_ca_change_ids(tid)
        if len(leftovers) == 1:
            keep.add(leftovers[0])
            await _finish_ca_change_outcome(
                tenant_id=tid,
                started_by=actor,
                status=status,
                message=message,
                job_id=leftovers[0],
                title_key=title_key,
            )
            await clear_current_ca_change_task_id(tid)
            return
        if len(leftovers) > 1:
            await _fail_all_leftover_ca_changes_not_known(
                tenant_id=tid,
                started_by=actor,
                leftovers=leftovers,
                title_key=title_key,
            )
            await clear_current_ca_change_task_id(tid)
            return
        logger.info(
            "tasks: CA change finish no-op (identity missing, nothing to finish) "
            "tenant=%s identity=%s",
            tid,
            identity,
        )
        return

    resolved = recorded
    if resolved:
        keep.add(resolved)
        await _finish_ca_change_outcome(
            tenant_id=tid,
            started_by=actor,
            status=status,
            message=message,
            job_id=resolved,
            title_key=title_key,
        )
        await _fail_other_nonterminal_ca_changes(
            tenant_id=tid,
            started_by=actor,
            keep_ids=keep,
            title_key=title_key,
        )
        await clear_current_ca_change_task_id(tid)
        return

    leftovers = await list_nonterminal_ca_change_ids(tid)
    if len(leftovers) == 1:
        keep.add(leftovers[0])
        await _finish_ca_change_outcome(
            tenant_id=tid,
            started_by=actor,
            status=status,
            message=message,
            job_id=leftovers[0],
            title_key=title_key,
        )
        await clear_current_ca_change_task_id(tid)
        return
    if len(leftovers) > 1:
        await _fail_all_leftover_ca_changes_not_known(
            tenant_id=tid,
            started_by=actor,
            leftovers=leftovers,
            title_key=title_key,
        )
        await clear_current_ca_change_task_id(tid)
        return
    logger.info(
        "tasks: CA change finish no-op (nothing to finish) tenant=%s",
        tid,
    )


async def publish_job_as_task(
    *,
    kind: str,
    job_id: str,
    started_by: str,
    status: str = "queued",
    title_key: str | None = None,
    message: str | None = None,
    tenant_id: str = "global",
    cancellable: bool = False,
    outcome_known: bool = True,
) -> dict[str, Any]:
    """Create or refresh a task record mirroring an existing job id.

    When ``outcome_known`` is False the task ends ``failed`` with detail ``not_known``
    instead of sitting in waiting/running forever. A terminal row is never moved back
    to a non-terminal state.
    """
    from . import store as task_store

    existing = await task_store.get_store().get(job_id)
    safe_message = redact_free_text(message) if message is not None else None
    if not outcome_known:
        detail = f"not_known: {safe_message or status or 'outcome unread'}"
        if existing is None:
            await publish.publish_task(
                kind=kind,
                title={"key": title_key or f"task.title.{kind.replace('.', '_')}", "params": {}},
                started_by=started_by or "appliance",
                visibility=default_visibility_for_kind(kind),
                now={"key": "task.now.jobMessage", "params": {"message": safe_message or "not_known"}},
                cancellable=False,
                task_id=job_id,
                tenant_id=tenant_id,
                state="running",
                audit=False,
            )
        elif existing.get("state") in _TERMINAL_STATES:
            logger.warning(
                "tasks: refusing non-terminal refresh of terminal task id=%s state=%s",
                job_id,
                existing.get("state"),
            )
            return existing
        return (
            await publish.fail_task(
                job_id,
                detail=detail,
                tenant_id=tenant_id,
                audit=False,
            )
            or existing
            or {}
        )

    mapped = _STATUS_MAP.get(status)
    if mapped is None and status not in _STATUS_MAP:
        # Unrecognised status → not_known/failed (new row or existing non-terminal).
        detail = f"not_known: unreadable job status {status!r}"
        if existing is not None and existing.get("state") in _TERMINAL_STATES:
            logger.warning(
                "tasks: refusing unknown-status refresh of terminal task id=%s state=%s",
                job_id,
                existing.get("state"),
            )
            return existing
        if existing is None:
            await publish.publish_task(
                kind=kind,
                title={"key": title_key or f"task.title.{kind.replace('.', '_')}", "params": {}},
                started_by=started_by or "appliance",
                visibility=default_visibility_for_kind(kind),
                now={"key": "task.now.jobMessage", "params": {"message": (safe_message or status or "")[:200]}},
                cancellable=False,
                task_id=job_id,
                tenant_id=tenant_id,
                state="running",
                audit=False,
            )
        return (
            await publish.fail_task(
                job_id,
                detail=detail,
                tenant_id=tenant_id,
                audit=False,
            )
            or existing
            or {}
        )

    mapped = mapped or "running"
    if existing is not None and existing.get("state") in _TERMINAL_STATES:
        # Target for queued is waiting in the store.
        target = "waiting" if mapped == "queued" else mapped
        if target in _NON_TERMINAL_STATES:
            logger.warning(
                "tasks: refusing to move terminal task id=%s from %s to %s",
                job_id,
                existing.get("state"),
                target,
            )
            return existing

    title = {"key": title_key or f"task.title.{kind.replace('.', '_')}", "params": {}}
    now = {"key": "task.now.jobMessage", "params": {"message": (safe_message or status or "")[:200]}}
    if existing is None:
        created = await publish.publish_task(
            kind=kind,
            title=title,
            started_by=started_by or "appliance",
            visibility=default_visibility_for_kind(kind),
            now=now,
            cancellable=cancellable,
            task_id=job_id,
            tenant_id=tenant_id,
            state="queued" if mapped == "queued" else "running",
            audit=False,
        )
        if mapped == "done":
            return await publish.complete_task(job_id, now=now, tenant_id=tenant_id, audit=False) or created
        if mapped == "failed":
            return (
                await publish.fail_task(
                    job_id,
                    detail=safe_message or "job failed",
                    tenant_id=tenant_id,
                    audit=False,
                )
                or created
            )
        if mapped == "cancelled":
            return (
                await publish.cancel_task(
                    job_id,
                    cancelled_by=started_by or "appliance",
                    tenant_id=tenant_id,
                    system=True,
                    message=safe_message,
                )
                or created
            )
        if mapped == "queued":
            return await publish.update_task(job_id, state="waiting", waiting_on={"key": "task.state.queued", "params": {}}, now=now) or created
        return created
    fields: dict[str, Any] = {"now": now, "state": "waiting" if mapped == "queued" else mapped}
    if mapped == "done":
        return await publish.complete_task(job_id, now=now, tenant_id=tenant_id, audit=False) or existing
    if mapped == "failed":
        return (
            await publish.fail_task(
                job_id,
                detail=safe_message or "job failed",
                tenant_id=tenant_id,
                audit=False,
            )
            or existing
        )
    if mapped == "cancelled":
        return (
            await publish.cancel_task(
                job_id,
                cancelled_by=started_by or "appliance",
                tenant_id=tenant_id,
                system=True,
                message=safe_message,
            )
            or existing
        )
    return await publish.update_task(job_id, **fields) or existing
