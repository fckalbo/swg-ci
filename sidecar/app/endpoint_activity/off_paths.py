"""Endpoint activity off paths: deleting collected rows (W7 AS-2; design §4.6, SC-T09, SC-T10).

- **Box off** with ``activity.box.delete_requested_at`` (AS-1 records it, ticked by default): every
  ``endpoint_activity`` row of the tenant is deleted.
- **Group off** with "Delete now" (``activity.groups.<key>.delete_requested_at``): the rows of that
  group's people only (its members in the directory, disabled accounts included).
- **Install flag 0** at start: every row on the box is deleted. With the store down the wipe stays
  pending in this process and is retried every ``RETRY_SECONDS`` while the flag is still 0 (and at
  every start, since the flag itself is what asks for it).

Each deletion writes one trail row (``endpoint_activity.rows_deleted``) with the count; an off is never
blocked by the trail (``trail``). The request is cleared only while it still holds the time it was read
with, so a later request is never lost; one that cannot be carried out now (store or directory down)
stays in the switch document and is retried every ``RETRY_SECONDS`` and at every start.

W7 rule 7 (``signals``): a deletion still pending (with its age), a lost trail row and a retention that cannot
be applied each show on Service status, in the metrics and on the bell; never only in a log line.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import Request

from .. import database, endpoint_switches
from ..async_runtime import create_tracked_task
from . import policy, signals, store, trail

logger = logging.getLogger(__name__)

ROWS_DELETED = "endpoint_activity.rows_deleted"
SYSTEM_ACTOR = "system"
RETRY_SECONDS = 30.0

_pending_tenants: set[str] = set()
_pending_since: dict[str, float] = {}  # tenant -> when it went pending (``signals.now``)
_install_wipe_pending = False
_install_wipe_since = 0.0
_retry_task: asyncio.Task | None = None


def _tenant(tenant_id: str) -> str:
    return (tenant_id or "global").strip() or "global"


async def _row(request: Request | None, *, actor: str, tenant: str, details: dict[str, Any]) -> None:
    rows_deleted = details["rows"]  # the count the store returned to the caller
    try:
        await trail.record(request, user_id=actor, tenant_id=tenant, action=ROWS_DELETED, details=details, off=True)
    except trail.TrailUnavailable as exc:
        # Both the trail and the late-row file are down after the rows were deleted: say it loudly.
        logger.error("endpoint activity: %d rows deleted but no trail row could be kept (%s)",
                     rows_deleted, type(exc).__name__)
        await signals.trail_row_lost(rows_deleted)


async def process_delete_requests(
    tenant_id: str, *, request: Request | None = None, actor: str | None = None
) -> dict[str, int]:
    """Carry out the deletions the switch document asks for. ``{scope: rows deleted}``.

    Anything that cannot be done now stays asked for and is retried."""
    tenant = _tenant(tenant_id)
    done: dict[str, int] = {}
    pending = False
    try:
        doc = await endpoint_switches.read_document(tenant, strict=True)
    except endpoint_switches.SwitchStoreError as exc:
        logger.warning("endpoint activity deletions not checked (switch store): %s", type(exc).__name__)
        _mark_pending(tenant)
        return done
    raw = (doc or {}).get(policy.KEY)
    raw = raw if isinstance(raw, dict) else {}
    box = raw.get("box") if isinstance(raw.get("box"), dict) else {}
    requested = box.get("delete_requested_at")
    if requested:
        try:
            rows = await store.delete_all(tenant)
            cleared = await endpoint_switches.clear_key_path_if(tenant, policy.KEY, "box.delete_requested_at", requested)
            done["box"] = rows
            if cleared or rows:
                await _row(request, actor=actor or str(box.get("changed_by") or SYSTEM_ACTOR), tenant=tenant,
                           details={"scope": "box", "rows": rows, "requested_at": requested})
        except Exception as exc:  # noqa: BLE001 - store or switch store down: stays asked for
            logger.warning("endpoint activity box deletion pending: %s", type(exc).__name__)
            pending = True
    groups = raw.get("groups") if isinstance(raw.get("groups"), dict) else {}
    for key, group in groups.items():
        if not isinstance(group, dict) or not group.get("delete_requested_at"):
            continue
        requested = group["delete_requested_at"]
        try:
            members = await policy.group_people(tenant, str(key))
            in_directory = await policy.find_group(tenant, str(key)) is not None
            rows = await store.delete_people(tenant, members)
            cleared = await endpoint_switches.clear_key_path_if(
                tenant, policy.KEY, f"groups.{key}.delete_requested_at", requested
            )
            done[f"group:{key}"] = rows
            if cleared or rows:
                details: dict[str, Any] = {
                    "scope": "group",
                    "group": str(key),
                    "group_name": str(group.get("name") or ""),
                    "rows": rows,
                    "requested_at": requested,
                }
                if not in_directory:
                    # Its members cannot be listed any more; their rows expire with the retention.
                    details["group_in_directory"] = False
                await _row(request, actor=actor or str(group.get("changed_by") or SYSTEM_ACTOR), tenant=tenant,
                           details=details)
        except Exception as exc:  # noqa: BLE001 - store or directory down: stays asked for
            logger.warning("endpoint activity group deletion pending: %s", type(exc).__name__)
            pending = True
    if pending:
        _mark_pending(tenant)
    else:
        _pending_tenants.discard(tenant)
        _pending_since.pop(tenant, None)
        signals.refresh_gauge()
    if done:
        rows_deleted = sum(done.values())
        logger.info("endpoint activity: %d rows deleted on off (%d scopes)", rows_deleted, len(done))
    return done


def _mark_pending(tenant: str) -> None:
    # No Mongo client at all (not started, or a test without a store): the start-up step retries.
    if database.mongo_client is None:
        return
    if tenant not in _pending_tenants:
        _pending_since[tenant] = signals.now()
    _pending_tenants.add(tenant)
    signals.refresh_gauge()
    ensure_retry()


def pending_since() -> list[float]:
    """When each deletion still pending in this process went pending (``signals.now``); empty when none."""
    out = [_pending_since[t] for t in _pending_tenants if t in _pending_since]
    if _install_wipe_pending:
        out.append(_install_wipe_since)
    return out


def install_wipe_pending() -> bool:
    """The install-flag-0 wipe could not be done yet (store down); the retry loop keeps trying."""
    return _install_wipe_pending


def ensure_retry() -> None:
    """One retry task per process while a late trail row or a deletion is pending."""
    global _retry_task
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    task = _retry_task
    if task is not None and not task.done() and task.get_loop() is loop:
        return
    _retry_task = create_tracked_task(_retry_loop(), name="endpoint_activity_off_retry")


async def retry_tick() -> bool:
    """One retry: late trail rows, the pending deletions, the gauge and the wipe bell. ``True`` when nothing is
    left to retry (a trail count of ``None`` keeps retrying; so does a wipe bell row not yet settled)."""
    await trail.flush_quietly()
    if _install_wipe_pending:
        await delete_all_if_install_flag_off()
    for tenant in sorted(_pending_tenants):
        await process_delete_requests(tenant)
    signals.refresh_gauge()  # the pending age moves on every tick (the alert reads it)
    await signals.wipe_progress()  # past the grace: the bell row, once; done: cleared (no Prometheus needed)
    return (not _pending_tenants and not _install_wipe_pending and trail.pending_count() == 0
            and not signals.wipe_bell_unsettled())


async def _retry_loop() -> None:
    while True:
        await asyncio.sleep(RETRY_SECONDS)
        if await retry_tick():
            return


async def after_off(tenant_id: str, *, request: Request | None, actor: str) -> dict[str, int]:
    """After an off is saved: the deletions it asked for, and the retry while anything is pending."""
    done = await process_delete_requests(tenant_id, request=request, actor=actor)
    if trail.pending_count() != 0:
        ensure_retry()
    return done


async def delete_all_if_install_flag_off() -> int:
    """SC-T10: install flag 0 at start deletes every row on the box (one trail row when any).

    Store down: the wipe stays pending and the retry loop runs it again while the flag is still 0; it
    is done only once the store confirms the delete. The flag back to 1 drops the pending wipe."""
    global _install_wipe_pending, _install_wipe_since
    if policy.install_allowed():
        _install_wipe_pending = False
        signals.refresh_gauge()
        return 0
    try:
        rows = await store.delete_all(None)
    except store.StoreUnavailable as exc:
        logger.warning("endpoint activity rows not deleted (install flag 0), retried: %s", type(exc).__name__)
        if not _install_wipe_pending:
            _install_wipe_since = signals.now()
        _install_wipe_pending = True
        signals.refresh_gauge()
        ensure_retry()
        return 0
    _install_wipe_pending = False
    signals.refresh_gauge()
    if rows:
        await _row(None, actor=SYSTEM_ACTOR, tenant="global", details={"scope": "install_flag_off", "rows": rows})
    return rows


async def _all_tenants_with_requests() -> list[str]:
    coll = database.authenticated_collection(endpoint_switches.SWITCHES_COLLECTION)
    if coll is None:
        return []
    tenants: list[str] = []
    try:
        async for doc in coll.find({}, {"tenant_id": 1, policy.KEY: 1}):
            raw = doc.get(policy.KEY) if isinstance(doc, dict) else None
            if not isinstance(raw, dict):
                continue
            box = raw.get("box") if isinstance(raw.get("box"), dict) else {}
            groups = raw.get("groups") if isinstance(raw.get("groups"), dict) else {}
            if box.get("delete_requested_at") or any(
                isinstance(g, dict) and g.get("delete_requested_at") for g in groups.values()
            ):
                tenants.append(_tenant(str(doc.get("tenant_id") or "")))
    except Exception as exc:  # noqa: BLE001 - retried at the next start
        logger.warning("endpoint activity deletion requests unreadable at start: %s", type(exc).__name__)
    return tenants


async def at_start() -> None:
    """Start-up step (from ``retention_settings.apply_retention_overlay_at_start``).

    1. Install flag 0: delete every row (needs no Redis, so it runs first).
    2. The TTL index follows the saved retention (a Redis outage propagates: the step waits for Redis).
    3. Late trail rows, then deletions still asked for.
    """
    from ..redis_call import REDIS_OUTAGE_ERRORS

    await delete_all_if_install_flag_off()
    try:
        days: int | None = await policy.retention_days_now()
    except REDIS_OUTAGE_ERRORS:
        raise
    except Exception as exc:  # noqa: BLE001 - a bad saved value: the index is left as it is
        logger.error("endpoint activity retention unreadable at start; expiry index left as it is: %s",
                     type(exc).__name__)
        days = None
        await signals.retention_drop_failed("retention_unreadable")
    if days is not None:
        try:
            await store.apply_ttl(days)
        except Exception as exc:  # noqa: BLE001 - shown on the retention page (index value), retried at start
            # The Settings > Retention row shows the value the index still holds.
            logger.warning("endpoint activity expiry index not moved at start: %s", type(exc).__name__)
            await signals.retention_drop_failed("index_not_moved")
        else:
            await signals.retention_drop_applied()
    await trail.flush_quietly()
    for tenant in await _all_tenants_with_requests():
        await process_delete_requests(tenant)
    await signals.wipe_progress(at_start=True)  # nothing waits: a wipe row an earlier process left open clears
    if trail.pending_count() != 0 or signals.wipe_bell_unsettled():
        ensure_retry()
