"""TTL reaper, orphan reconcile, pending start timeout."""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from . import db
from .audit import append_audit
from .docker_runner import SessionRunner

logger = logging.getLogger(__name__)

_LOGGED_FOREIGN: set[str] = set()


def _container_owned(
    *,
    instance_id: str,
    labels: dict[str, str],
    sid: str,
    cid: str,
    row: dict | None,
) -> bool:
    inst = str(labels.get("goblin.instance") or "").strip()
    if inst:
        return inst == instance_id
    if row is not None and str(row.get("container_id") or "") == cid:
        return True
    if sid and cid:
        key = f"{sid}:{cid}"
        if key not in _LOGGED_FOREIGN:
            _LOGGED_FOREIGN.add(key)
            logger.warning(
                "foreign session container sid=%s cid=%s (missing goblin.instance; not in db)",
                sid,
                cid,
            )
    return False


def _kill(
    database: db.Database,
    runner: SessionRunner,
    row: dict,
    *,
    now: datetime,
    reason: str,
    audit_path: Path | None,
    on_removed: Callable[[dict], None] | None = None,
) -> None:
    sid = row["id"]
    db.set_status(database, sid, "destroying")
    cid = row.get("container_id")
    if cid:
        try:
            runner.stop(str(cid))
        except Exception:
            logger.warning("reaper stop failed session=%s reason=%s", sid, reason, exc_info=True)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    db.set_status(database, sid, "dead", destroyed_at=stamp)
    if audit_path is not None:
        append_audit(
            audit_path,
            "session.destroy",
            session_id=sid,
            image_id=row.get("image_id"),
            off_path=bool(row.get("off_path")),
            reason=reason,
            source="reaper",
        )
    if on_removed is not None:
        try:
            on_removed(row)
        except Exception:
            logger.warning("on_removed failed session=%s", sid, exc_info=True)
    logger.info("reaper destroyed session=%s reason=%s", sid, reason)


def _reconcile_orphans(
    database: db.Database,
    runner: SessionRunner,
    now: datetime,
    *,
    instance_id: str,
    audit_path: Path | None,
) -> int:
    n = 0
    try:
        containers = runner.list_session_containers(instance_id=instance_id)
    except Exception:
        logger.warning("list_session_containers failed", exc_info=True)
        return 0
    for item in containers:
        sid = str(item.get("session_id") or "")
        cid = str(item.get("id") or "")
        if not sid:
            continue
        labels = dict(item.get("labels") or {})
        if "instance_id" in item and "goblin.instance" not in labels:
            labels["goblin.instance"] = str(item.get("instance_id") or "")
        row = db.get_session(database, sid)
        if not _container_owned(instance_id=instance_id, labels=labels, sid=sid, cid=cid, row=row):
            continue
        if row is not None and row.get("status") in db.ACTIVE:
            continue
        try:
            runner.stop(cid)
        except Exception:
            logger.warning("orphan stop failed cid=%s session=%s", cid, sid, exc_info=True)
        if audit_path is not None:
            append_audit(
                audit_path,
                "session.destroy",
                session_id=sid or None,
                image_id=(row or {}).get("image_id"),
                off_path=bool((row or {}).get("off_path")),
                reason="orphan",
                source="reaper",
            )
        n += 1
    return n


def reap_once(
    database: db.Database,
    runner: SessionRunner,
    now: datetime | None = None,
    *,
    instance_id: str,
    audit_path: Path | None = None,
    on_removed: Callable[[dict], None] | None = None,
) -> int:
    now = now or datetime.now(timezone.utc)
    n = 0
    n += _reconcile_orphans(database, runner, now, instance_id=instance_id, audit_path=audit_path)
    for row in db.stale_pending(database, now, age_seconds=120):
        stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        db.set_status(database, row["id"], "dead", destroyed_at=stamp)
        if on_removed is not None:
            try:
                on_removed(row)
            except Exception:
                logger.warning("on_removed stale pending failed session=%s", sid, exc_info=True)
        if audit_path is not None:
            append_audit(
                audit_path,
                "session.destroy",
                session_id=row["id"],
                image_id=row.get("image_id"),
                off_path=bool(row.get("off_path")),
                reason="start_timeout",
                source="reaper",
            )
        n += 1
    for row in db.expired_active(database, now=now):
        _kill(database, runner, row, now=now, reason="ttl", audit_path=audit_path, on_removed=on_removed)
        n += 1
    for row in db.list_sessions(database, include_dead=False):
        if row["status"] != "running":
            continue
        cid = row.get("container_id")
        if not cid:
            continue
        try:
            snap = runner.oom_snapshot(str(cid))
        except Exception:
            snap = None
        if snap is not None and audit_path is not None:
            prev_seen = int(row.get("oom_kill_seen") or 0)
            events = int(row.get("oom_events") or 0)
            bumped = False
            if snap.oom_kill_count > prev_seen:
                events += snap.oom_kill_count - prev_seen
                bumped = True
            elif snap.oom_killed and prev_seen == 0 and snap.oom_kill_count == 0:
                events += 1
                bumped = True
            if bumped:
                db.record_oom_event(
                    database,
                    row["id"],
                    oom_kill_seen=max(prev_seen, snap.oom_kill_count),
                    events=events,
                )
                append_audit(
                    audit_path,
                    "session.oom",
                    session_id=row["id"],
                    image_id=row.get("image_id"),
                    oom_kill_count=snap.oom_kill_count,
                    oom_killed=snap.oom_killed,
                    source="reaper",
                )
                n += 1
        try:
            ok = runner.alive(str(cid))
        except Exception:
            ok = False
        if ok:
            continue
        _kill(database, runner, row, now=now, reason="crash", audit_path=audit_path, on_removed=on_removed)
        n += 1
    return n