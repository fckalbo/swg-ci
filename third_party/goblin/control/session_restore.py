"""Rebuild DB view from live instance-labelled session containers after control restart."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from . import db
from .docker_runner import SessionRunner
from .reaper import _container_owned
logger = logging.getLogger(__name__)


def reserved_http_ports(
    database: db.Database,
    runner: SessionRunner,
    *,
    instance_id: str,
) -> set[int]:
    """Union of DB-reserved HTTP ports and ports published by live session containers."""
    ports = db.used_http_ports(database)
    try:
        containers = runner.list_session_containers(instance_id=instance_id)
    except Exception:
        logger.warning("list_session_containers failed during port scan", exc_info=True)
        return ports
    for item in containers:
        sid = str(item.get("session_id") or "")
        cid = str(item.get("id") or "")
        if not sid or not cid:
            continue
        labels = dict(item.get("labels") or {})
        row = db.get_session(database, sid)
        if not _container_owned(
            instance_id=instance_id,
            labels=labels,
            sid=sid,
            cid=cid,
            row=row,
        ):
            continue
        try:
            http, _udp = runner.published_session_ports(cid)
        except Exception:
            logger.debug("published_session_ports failed cid=%s", cid, exc_info=True)
            continue
        if http is not None:
            ports.add(int(http))
    return ports


def reconcile_live_sessions(
    database: db.Database,
    runner: SessionRunner,
    *,
    instance_id: str,
) -> int:
    """Adopt running containers for this instance into the sessions table."""
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires = (now + timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    n = 0
    try:
        containers = runner.list_session_containers(instance_id=instance_id)
    except Exception:
        logger.warning("list_session_containers failed at startup", exc_info=True)
        return 0
    for item in containers:
        sid = str(item.get("session_id") or "")
        cid = str(item.get("id") or "")
        if not sid or not cid:
            continue
        labels = dict(item.get("labels") or {})
        row = db.get_session(database, sid)
        if not _container_owned(
            instance_id=instance_id,
            labels=labels,
            sid=sid,
            cid=cid,
            row=row,
        ):
            continue
        try:
            if not runner.alive(cid):
                continue
        except Exception:
            continue
        http, udp = runner.published_session_ports(cid)
        image_id = str(labels.get("goblin.image_id") or "firefox")
        off_path = (labels.get("goblin.off_path") or "").strip().lower() in {"1", "true", "yes"}
        if row is not None and row.get("status") in db.ACTIVE:
            if str(row.get("container_id") or "") != cid:
                continue
            if http is not None and int(row.get("http_port") or 0) != int(http):
                db.update_session_ports(database, sid, http_port=http, udp_port=udp)
                n += 1
            continue
        if row is not None and row.get("status") == "dead":
            db.revive_session_container(
                database,
                sid,
                container_id=cid,
                http_port=http,
                udp_port=udp,
                revived_at=stamp,
                expires_at=expires,
            )
            n += 1
            logger.info("adopted dead row for live session id=%s cid=%s", sid, cid)
            continue
        if row is None:
            db.insert_session(
                database,
                {
                    "id": sid,
                    "image_id": image_id,
                    "connect_url": None,
                    "target_url": None,
                    "status": "running",
                    "off_path": off_path,
                    "policy_json": "{}",
                    "created_at": stamp,
                    "expires_at": expires,
                    "created_by": "reconcile",
                    "container_id": cid,
                    "http_port": http,
                    "udp_port": udp,
                    "ram_class": None,
                    "reserved_mib": None,
                    "cpus": None,
                    "neko_password": None,
                    "owner_hash": None,
                },
            )
            n += 1
            logger.info("adopted orphan db row for live session id=%s cid=%s", sid, cid)
            continue
        if row.get("status") == "pending" and not row.get("container_id"):
            db.set_status(
                database,
                sid,
                "running",
                container_id=cid,
            )
            if http is not None:
                db.update_session_ports(database, sid, http_port=http, udp_port=udp)
            n += 1
    return n