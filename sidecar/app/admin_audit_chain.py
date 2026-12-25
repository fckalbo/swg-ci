"""Append-only tamper-evident audit log in MongoDB (collection swg.admin_audit)."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, TypeVar

from fastapi import HTTPException, Request, status

from . import database
from .async_runtime import create_tracked_task
from . import config
from .audit_chain import (
    _META_SINGLETON_ID,
    _signing_key,
    make_checkpoint,
    verify_chain_report,
    write_audit_entry,
)
from .notifications.types import BANNER_REDIS_KEY
from .http_client_ip import client_ip_for_rate_limit
from .licensing.identity import get_box_identity

logger = logging.getLogger(__name__)

CHECKPOINTS_COLLECTION = "admin_audit_checkpoints"
CHECKPOINT_POLL_SECONDS = 60

# Off-box anchoring is an export hook only (Q8): a hook gets each new checkpoint and the box public key.
CheckpointExportHook = Callable[[dict[str, Any], str], Awaitable[None]]
_export_hooks: list[CheckpointExportHook] = []
_checkpoint_task: asyncio.Task | None = None


async def append_admin_audit_entry(
    coll,
    *,
    meta_coll,
    user_id: str,
    tenant_id: str,
    action: str,
    details: dict[str, Any],
) -> dict[str, Any]:
    """Reserve ``seq``, insert audit row with cryptographic chain fields."""
    record = await write_audit_entry(
        coll,
        meta_coll,
        {
            "user_id": user_id,
            "tenant_id": tenant_id,
            "action": action,
            "details": details,
        },
    )
    ensure_checkpoint_task()
    return record


T = TypeVar("T")


async def _set_trail_banner(*, active: bool, summary: str) -> None:
    """Admin-visible warning on the Health page (Redis banner); does not require catalog changes."""
    r = database.redis_client
    if r is None:
        return
    try:
        from .notifications.service import UnknownEventError, get_notification_service

        await get_notification_service().publish(
            "audit.trail_unsigned", active=active, summary=summary,
        )
    except UnknownEventError:
        if not active:
            await r.delete(BANNER_REDIS_KEY)
            return
        payload = {
            "event_id": "audit.trail_unsigned",
            "domain": "system",
            "severity": "warning",
            "summary": summary,
            "fields": {},
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        await r.set(BANNER_REDIS_KEY, json.dumps(payload, default=str))


async def _set_incomplete_trail_banner(*, action: str, count: int = 1) -> None:
    await _set_trail_banner(
        active=True,
        summary=(
            f"The admin trail is incomplete: a {action!s} change succeeded but could not be "
            f"completed in the log ({count} unpaired started entr{'y' if count == 1 else 'ies'})."
        ),
    )


async def _record_incomplete_started(*, seq: int | None, action: str) -> None:
    """Durably remember a started entry whose completed row could not be written."""
    meta = database.admin_audit_meta_collection
    if meta is None or seq is None:
        return
    try:
        find_one = getattr(meta, "find_one", None)
        doc = await find_one({"_id": _META_SINGLETON_ID}) if find_one else None
        existing = list((doc or {}).get("incomplete_started") or [])
        if any(int(i.get("seq")) == int(seq) for i in existing if isinstance(i, dict)):
            items = existing
        else:
            items = existing + [
                {
                    "seq": int(seq),
                    "action": action,
                    "at": datetime.now(timezone.utc).isoformat(),
                }
            ]
        await meta.update_one(
            {"_id": _META_SINGLETON_ID},
            {"$set": {"incomplete_started": items, "incomplete_count": len(items)}},
            upsert=True,
        )
    except Exception:  # noqa: BLE001
        logger.exception("admin trail: could not persist incomplete started seq=%s", seq)


async def _sync_trail_banner_from_report(report: dict[str, Any]) -> None:
    env = (getattr(config, "ENVIRONMENT", "") or "").strip().lower()
    if env not in ("production", "prod"):
        return
    status = report.get("status")
    msgs = list(report.get("messages") or [])
    incomplete = int(report.get("incomplete_count") or 0) > 0 or status == "incomplete"
    # Every non-ok status (and unsigned) raises the banner with a plain message.
    if status == "unsigned" or not report.get("ok") or incomplete:
        summary = str(msgs[0]) if msgs else f"The admin trail verify failed: {status}."
        await _set_trail_banner(active=True, summary=summary)
        return
    if status == "intact" and _signing_key() and not incomplete:
        await _set_trail_banner(active=False, summary="")


async def acknowledge_incomplete_trail(
    request: Request | None,
    *,
    user_id: str,
    tenant_id: str,
    seqs: list[int] | None = None,
) -> dict[str, Any]:
    """Superadmin acknowledgement: write a guarded trail entry and clear sticky incomplete ids."""

    async def perform() -> dict[str, Any]:
        meta = database.admin_audit_meta_collection
        find_one = getattr(meta, "find_one", None) if meta is not None else None
        doc = await find_one({"_id": _META_SINGLETON_ID}) if find_one else None
        current = list((doc or {}).get("incomplete_started") or [])
        acked_existing = {int(s) for s in ((doc or {}).get("incomplete_acked_seqs") or [])}
        if seqs is None:
            clearing = [int(i["seq"]) for i in current if isinstance(i, dict) and "seq" in i]
        else:
            clearing = [int(s) for s in seqs]
        remaining = [
            i
            for i in current
            if isinstance(i, dict) and int(i.get("seq", -1)) not in set(clearing)
        ]
        new_acked = sorted(acked_existing | set(clearing))
        if meta is not None:
            await meta.update_one(
                {"_id": _META_SINGLETON_ID},
                {
                    "$set": {
                        "incomplete_started": remaining,
                        "incomplete_count": len(remaining),
                        "incomplete_acked_seqs": new_acked,
                    }
                },
                upsert=True,
            )
        return {"acked_seqs": clearing, "remaining": len(remaining)}

    return await guarded_admin_change(
        request,
        user_id=user_id,
        tenant_id=tenant_id,
        action="audit_incomplete_acknowledged",
        started_details={"seqs": list(seqs or [])},
        perform=perform,
        completed_details=lambda r: {
            "acked_seqs": r.get("acked_seqs"),
            "remaining": r.get("remaining"),
        },
    )


class TrailedHTTPException(HTTPException):
    """An ``HTTPException`` whose failed trail row also says what is known of the change (W11 s4, CTO ruling Q7).

    ``trail_failure`` holds ``outcome`` and ``error`` (each a string or None) and nothing else. Only this subclass
    adds the nested ``failure`` to the failed row; every other row of ``guarded_admin_change`` is unchanged.
    """

    _FAILURE_KEYS = frozenset({"outcome", "error"})

    def __init__(
        self,
        status_code: int,
        detail: Any = None,
        headers: dict[str, str] | None = None,
        *,
        trail_failure: dict[str, str | None],
    ) -> None:
        if not isinstance(trail_failure, dict) or set(trail_failure) != self._FAILURE_KEYS:
            raise ValueError("trail_failure holds outcome and error, and nothing else")
        if not all(v is None or isinstance(v, str) for v in trail_failure.values()):
            raise ValueError("trail_failure values are strings or None")
        super().__init__(status_code=status_code, detail=detail, headers=headers)
        self.trail_failure: dict[str, str | None] = dict(trail_failure)


async def guarded_admin_change(
    request: Request | None,
    *,
    user_id: str,
    tenant_id: str,
    action: str,
    started_details: dict[str, Any],
    perform: Callable[[], Awaitable[T]],
    completed_details: Callable[[T], dict[str, Any]] | None = None,
    completed_user_id: str | Callable[[T], Awaitable[str]] | None = None,
) -> T:
    """Write ``state=started`` before any effect; ``completed`` or ``failed`` after. No effect if the trail is down."""
    try:
        started_row = await record_admin_change(
            request,
            user_id=user_id,
            tenant_id=tenant_id,
            action=action,
            details={**started_details, "state": "started"},
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The admin trail is unavailable; this change was not made.",
        ) from exc
    started_seq = started_row.get("seq") if isinstance(started_row, dict) else None
    try:
        result = await perform()
    except HTTPException as exc:
        failed: dict[str, Any] = {**started_details, "state": "failed"}
        if isinstance(exc, TrailedHTTPException):
            failed["failure"] = dict(exc.trail_failure)
        try:
            await record_admin_change(
                request,
                user_id=user_id,
                tenant_id=tenant_id,
                action=action,
                details=failed,
            )
        except Exception:
            logger.exception("admin trail: failed-state row not written for %s", action)
        raise
    except Exception as exc:
        try:
            await record_admin_change(
                request,
                user_id=user_id,
                tenant_id=tenant_id,
                action=action,
                details={**started_details, "state": "failed", "error": type(exc).__name__},
            )
        except Exception:
            logger.exception("admin trail: failed-state row not written for %s", action)
        raise
    done = completed_details(result) if completed_details is not None else {}
    done_uid = completed_user_id
    if callable(done_uid):
        done_uid = await done_uid(result)
    try:
        await record_admin_change(
            request,
            user_id=done_uid or user_id,
            tenant_id=tenant_id,
            action=action,
            details={**started_details, **done, "state": "completed"},
        )
    except Exception:
        logger.error("admin trail: change applied but completion row failed for %s", action, exc_info=True)
        await _record_incomplete_started(seq=started_seq if isinstance(started_seq, int) else None, action=action)
        meta = database.admin_audit_meta_collection
        count = 1
        if meta is not None:
            try:
                doc = await meta.find_one({"_id": _META_SINGLETON_ID})
                count = int((doc or {}).get("incomplete_count") or len((doc or {}).get("incomplete_started") or []) or 1)
            except Exception:  # noqa: BLE001
                count = 1
        await _set_incomplete_trail_banner(action=action, count=count)
    return result


async def record_admin_change(
    request: Request | None,
    *,
    user_id: str,
    tenant_id: str,
    action: str,
    details: dict[str, Any],
) -> dict[str, Any]:
    """One trail row for a security-relevant change: what changed (names, never secrets) and from where.

    Raises when the row cannot be written: a change that is not in the trail must not look successful.
    """
    row = dict(details)
    row["source_ip"] = client_ip_for_rate_limit(request) if request is not None else "unknown"
    return await append_admin_audit_entry(
        database.admin_audit_collection,
        meta_coll=database.admin_audit_meta_collection,
        user_id=user_id or "unknown",
        tenant_id=(tenant_id or "global").strip() or "global",
        action=action,
        details=row,
    )


def _checkpoints_coll():
    """The checkpoints live apart from the rows they seal. None when Mongo is not connected."""
    return database.authenticated_collection(CHECKPOINTS_COLLECTION)


def register_checkpoint_export_hook(hook: CheckpointExportHook) -> None:
    """Call ``hook(checkpoint_document, box_public_pem)`` for each new checkpoint (off-box anchoring)."""
    _export_hooks.append(hook)


def _publish_box_public_key(public_pem: str) -> None:
    """W9-1 §14.4: the sealer (it holds the private key) writes the box PUBLIC key, alone, to the
    box key mount (BOX_PUBLIC_PEM_PATH), the exporter's trust source for checkpoint frames. A temp
    file in the same directory, mode 0644, then os.replace. A failure is logged at ERROR and
    sealing goes on; the exporter then names box_key_unavailable."""
    path = (os.environ.get("BOX_PUBLIC_PEM_PATH") or "").strip()
    if not path or not public_pem or "PRIVATE" in public_pem:
        return
    target = Path(path)
    try:
        if target.is_file() and target.read_text(encoding="utf-8") == public_pem:
            return
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            os.fchmod(fd, 0o644)
            os.write(fd, public_pem.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, target)
    except OSError:
        logger.error("box public key not published to %s (exporter: box_key_unavailable)", path, exc_info=True)


async def make_admin_audit_checkpoint(*, now: datetime | None = None) -> dict[str, Any] | None:
    """Seal the trail head when a checkpoint is due. Returns the new checkpoint document or None."""
    cps = _checkpoints_coll()
    if cps is None or database.admin_audit_collection is None:
        return None
    identity = await get_box_identity()
    _publish_box_public_key(identity.public_pem)
    incomplete: list[dict[str, Any]] | None = None
    meta = database.admin_audit_meta_collection
    find_one = getattr(meta, "find_one", None) if meta is not None else None
    if find_one is not None:
        try:
            mdoc = await find_one({"_id": _META_SINGLETON_ID})
            sticky = list((mdoc or {}).get("incomplete_started") or [])
            if sticky:
                incomplete = sticky
        except Exception:  # noqa: BLE001 — seal without the mark rather than skip the checkpoint
            logger.exception("admin audit checkpoint: could not read incomplete_started")
    doc = await make_checkpoint(
        database.admin_audit_collection,
        cps,
        identity=identity,
        now=now,
        incomplete_started=incomplete,
    )
    if doc is None:
        return None
    for hook in list(_export_hooks):
        try:
            await hook(doc, identity.public_pem)
        except Exception:  # noqa: BLE001 - an export target being down must not stop the sealing
            logger.exception("admin audit checkpoint export hook failed (checkpoint seq=%s kept)", doc["_id"])
    return doc


async def admin_audit_checkpoint_task() -> None:
    """Checkpoint writer. Runs while this worker is the background leader, then ends."""
    while database.background_leader:
        try:
            await make_admin_audit_checkpoint()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - retried on the next tick; verify shows a stale checkpoint time
            logger.exception("admin audit checkpoint failed; retrying")
        await asyncio.sleep(CHECKPOINT_POLL_SECONDS)


def ensure_checkpoint_task() -> None:
    """Start the checkpoint writer on the leader if it is not running (it ends on demotion)."""
    global _checkpoint_task
    if not database.background_leader:
        return
    if _checkpoint_task is not None and not _checkpoint_task.done():
        return
    try:
        _checkpoint_task = create_tracked_task(admin_audit_checkpoint_task(), name="admin_audit_checkpoint")
    except RuntimeError:  # no running event loop (sync caller)
        _checkpoint_task = None


async def verify_audit_chain_report(coll=None) -> dict[str, Any]:
    """Full verification of the admin trail: links, signatures, head anchor and signed checkpoints."""
    ensure_checkpoint_task()
    if coll is None:
        coll = database.admin_audit_collection
    meta = database.admin_audit_meta_collection if coll is database.admin_audit_collection else None
    cps = _checkpoints_coll() if meta is not None else None
    public_pem: str | None = None
    if cps is not None:
        try:
            public_pem = (await get_box_identity()).public_pem
        except Exception:  # noqa: BLE001 - reported below as checkpoint_key_unavailable, never as intact
            logger.exception("admin audit verify: box identity unavailable")
    report = await verify_chain_report(coll, meta_coll=meta, checkpoints_coll=cps, public_pem=public_pem)
    report["checked_at"] = datetime.now(timezone.utc).isoformat()
    await _sync_trail_banner_from_report(report)
    return report


async def verify_audit_chain(coll) -> tuple[bool, list[dict[str, Any]]]:
    """Return (ok, issues) for the audit hash chain."""
    report = await verify_audit_chain_report(coll)
    out = list(report["issues"])
    if report.get("messages"):
        out = [{"reason": "message", "text": m} for m in report["messages"]] + out
    out.insert(0, {"reason": "_status", "status": report.get("status")})
    return report["ok"], out


def _entry_target_text(details: dict[str, Any] | None) -> str:
    """Best-effort target string for filters and CSV (domain, rule, host, account, …)."""
    d = details if isinstance(details, dict) else {}
    for key in (
        "domain",
        "name",
        "rule_id",
        "indicator",
        "exception_id",
        "fingerprint_id",
        "filename",
        "hostname",
        "correlation_id",
        "webhook_host",
        "common_name",
        "device_id",
    ):
        val = d.get(key)
        if val not in (None, "", [], {}):
            return str(val)
    for key in ("device_ids", "hostnames", "domains", "fields"):
        val = d.get(key)
        if isinstance(val, list) and val:
            return ",".join(str(x) for x in val)
    return ""


def _entry_matches_filters(
    row: dict[str, Any],
    *,
    action: str | None,
    admin: str | None,
    target: str | None,
) -> bool:
    if action and str(row.get("action") or "") != action:
        return False
    if admin and str(row.get("user_id") or "") != admin:
        return False
    if target:
        needle = target.lower()
        blob = " ".join(
            [
                _entry_target_text(row.get("details") if isinstance(row.get("details"), dict) else {}),
                repr(row.get("details") or {}),
            ]
        ).lower()
        if needle not in blob:
            return False
    return True


# Rows read per Mongo round trip while paging / searching the trail (bounded memory).
AUDIT_SCAN_BATCH = 500


async def list_audit_entries(
    coll,
    *,
    after_seq: int | None = None,
    limit: int = 200,
    tenant_id_filter: str | None = None,
    action: str | None = None,
    admin: str | None = None,
    target: str | None = None,
) -> list[dict[str, Any]]:
    """Server-side paging and filters for the admin trail (F-055 / F-099).

    Rows are returned in ascending ``seq`` when ``after_seq`` is set (page forward);
    otherwise the most recent ``limit`` rows (descending), matching the legacy list.
    ``limit`` must be 1..1000.
    """
    if limit < 1 or limit > 1000:
        raise ValueError("limit must be between 1 and 1000")
    if coll is None:
        return []
    # Exact filters go to Mongo (``action``, ``user_id``); the free-text ``target`` is matched in
    # Python on rows read in bounded ``seq`` batches until ``limit`` matches are found or the
    # trail ends. Never the whole collection in memory, and an older match is still found
    # (CTO Wave 3 self-audit: the old code loaded every row on ``after_seq`` and searched only
    # the newest ``limit * 8`` rows for a filter).
    filt: dict[str, Any] = {}
    if tenant_id_filter:
        filt["tenant_id"] = tenant_id_filter
    if action:
        filt["action"] = action
    if admin:
        filt["user_id"] = admin

    if after_seq is None and not target:
        cur = coll.find(filt).sort("seq", -1).limit(limit)
        return await cur.to_list(length=limit)

    ascending = after_seq is not None
    bound: int | None = int(after_seq) if ascending else None
    out: list[dict[str, Any]] = []
    while len(out) < limit:
        q = dict(filt)
        if bound is not None:
            q["seq"] = {"$gt": bound} if ascending else {"$lt": bound}
        batch = await coll.find(q).sort("seq", 1 if ascending else -1).limit(AUDIT_SCAN_BATCH).to_list(
            length=AUDIT_SCAN_BATCH
        )
        if not batch:
            break
        for r in batch:
            if _entry_matches_filters(r, action=None, admin=None, target=target):
                out.append(r)
                if len(out) >= limit:
                    break
        last = batch[-1].get("seq")
        if len(batch) < AUDIT_SCAN_BATCH or last is None:
            break
        bound = int(last)
    return out[:limit]


async def list_recent_audit_entries(
    coll,
    *,
    limit: int = 200,
    tenant_id_filter: str | None = None,
) -> list[dict[str, Any]]:
    """Return the most recent audit documents, optionally scoped to one tenant."""
    capped = min(max(int(limit), 1), 1000)
    return await list_audit_entries(coll, limit=capped, tenant_id_filter=tenant_id_filter)


def audit_entry_csv_row(row: dict[str, Any]) -> list[str]:
    """One CSV row with the C3 evidence columns."""
    details = row.get("details") if isinstance(row.get("details"), dict) else {}
    ts = row.get("timestamp")
    if isinstance(ts, datetime):
        time_utc = ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        time_utc = str(ts or "")
    detail_bits = {
        k: v
        for k, v in details.items()
        if k not in {"source_ip", "channel", "state"} and v not in (None, "", [], {})
    }
    return [
        time_utc,
        str(row.get("user_id") or ""),
        str(row.get("action") or ""),
        _entry_target_text(details),
        json.dumps(detail_bits, ensure_ascii=False, sort_keys=True, default=str),
        str(details.get("source_ip") or ""),
        str(details.get("channel") or ""),
    ]


AUDIT_CSV_HEADER = (
    "Time (UTC)",
    "Admin",
    "Action",
    "Target",
    "Details",
    "From where",
    "Channel",
)
