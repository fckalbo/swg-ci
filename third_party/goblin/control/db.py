"""SQLite session table. Local file only — not Amastan Mongo."""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ACTIVE = frozenset({"pending", "running", "destroying"})

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    image_id TEXT NOT NULL,
    connect_url TEXT,
    target_url TEXT,
    status TEXT NOT NULL,
    off_path INTEGER NOT NULL DEFAULT 0,
    policy_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_by TEXT,
    container_id TEXT,
    http_port INTEGER,
    udp_port INTEGER,
    destroyed_at TEXT,
    ram_class TEXT,
    reserved_mib INTEGER,
    cpus REAL,
    neko_password TEXT
)
"""


class Database:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._lock = threading.RLock()

    @property
    def path(self) -> str:
        return str(getattr(self._conn, "database", "") or "")


def connect(path: Path) -> Database:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    with conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
    db = Database(conn)
    _migrate(db)
    return db


def _column_names(db: Database) -> set[str]:
    with db._lock:
        cur = db._conn.execute("PRAGMA table_info(sessions)")
        return {str(r[1]) for r in cur.fetchall()}


def _migrate(db: Database) -> None:
    with db._lock:
        db._conn.execute(_SCHEMA)
        cols = _column_names(db)
        for name, sql in (
            ("ram_class", "ALTER TABLE sessions ADD COLUMN ram_class TEXT"),
            ("reserved_mib", "ALTER TABLE sessions ADD COLUMN reserved_mib INTEGER"),
            ("cpus", "ALTER TABLE sessions ADD COLUMN cpus REAL"),
            ("oom_events", "ALTER TABLE sessions ADD COLUMN oom_events INTEGER NOT NULL DEFAULT 0"),
            ("oom_kill_seen", "ALTER TABLE sessions ADD COLUMN oom_kill_seen INTEGER NOT NULL DEFAULT 0"),
            ("neko_password", "ALTER TABLE sessions ADD COLUMN neko_password TEXT"),
            ("neko_http_base", "ALTER TABLE sessions ADD COLUMN neko_http_base TEXT"),
            ("session_ip", "ALTER TABLE sessions ADD COLUMN session_ip TEXT"),
            ("owner_hash", "ALTER TABLE sessions ADD COLUMN owner_hash TEXT"),
            ("error_reason", "ALTER TABLE sessions ADD COLUMN error_reason TEXT"),
        ):
            if name not in cols:
                db._conn.execute(sql)
        db._conn.commit()
    with db._lock:
        db._conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS sessions_owner_active
            ON sessions(owner_hash)
            WHERE owner_hash IS NOT NULL AND owner_hash != ''
              AND status IN ('pending','running')
            """
        )
        db._conn.commit()


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    d = dict(row)
    d["off_path"] = bool(d.get("off_path"))
    return d


def count_active(db: Database) -> int:
    with db._lock:
        cur = db._conn.execute(
            "SELECT COUNT(*) AS n FROM sessions WHERE status IN ('pending','running','destroying')"
        )
        return int(cur.fetchone()["n"])


def used_http_ports(db: Database) -> set[int]:
    with db._lock:
        cur = db._conn.execute(
            "SELECT http_port FROM sessions WHERE status IN ('pending','running','destroying') AND http_port IS NOT NULL"
        )
        return {int(r["http_port"]) for r in cur.fetchall()}


def sum_reserved_active(
    db: Database,
    *,
    firefox_mib: int,
    chromium_mib: int,
    default_cpus: float,
) -> tuple[int, float]:
    """Sum reserved_mib and cpus for active rows, using class defaults when columns are null."""
    with db._lock:
        cur = db._conn.execute(
            """
            SELECT ram_class, reserved_mib, cpus, image_id
            FROM sessions
            WHERE status IN ('pending','running','destroying')
            """
        )
        total_mib = 0
        total_cpu = 0.0
        for row in cur.fetchall():
            ram_class = (row["ram_class"] or "").strip().lower()
            if not ram_class:
                img = (row["image_id"] or "").strip().lower()
                ram_class = "chromium" if img in {"brave", "chrome", "chromium"} else "firefox"
            mib = row["reserved_mib"]
            if mib is None:
                mib = chromium_mib if ram_class in {"chromium", "chrome", "brave"} else firefox_mib
            cpus = row["cpus"]
            if cpus is None:
                cpus = default_cpus
            total_mib += int(mib)
            total_cpu += float(cpus)
        return total_mib, total_cpu


def insert_session(db: Database, doc: dict[str, Any]) -> None:
    with db._lock:
        db._conn.execute(
            """
            INSERT INTO sessions (
                id, image_id, connect_url, target_url, status, off_path, policy_json,
                created_at, expires_at, created_by, container_id, http_port, udp_port,
                ram_class, reserved_mib, cpus, neko_password, owner_hash
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                doc["id"],
                doc["image_id"],
                doc.get("connect_url"),
                doc.get("target_url"),
                doc["status"],
                1 if doc.get("off_path") else 0,
                doc.get("policy_json") or "{}",
                doc["created_at"],
                doc["expires_at"],
                doc.get("created_by"),
                doc.get("container_id"),
                doc.get("http_port"),
                doc.get("udp_port"),
                doc.get("ram_class"),
                doc.get("reserved_mib"),
                doc.get("cpus"),
                doc.get("neko_password"),
                doc.get("owner_hash"),
            ),
        )
        db._conn.commit()


def get_neko_password(db: Database, session_id: str) -> str | None:
    with db._lock:
        cur = db._conn.execute(
            "SELECT neko_password FROM sessions WHERE id = ?",
            (session_id,),
        )
        row = cur.fetchone()
        if row is None:
            return None
        raw = row["neko_password"]
        return str(raw) if raw else None


def find_running_by_owner_hash(db: Database, owner_hash: str) -> dict[str, Any] | None:
    if not (owner_hash or "").strip():
        return None
    with db._lock:
        cur = db._conn.execute(
            """
            SELECT * FROM sessions
            WHERE owner_hash = ? AND status IN ('pending','running')
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (owner_hash,),
        )
        return row_to_dict(cur.fetchone())


def get_session(db: Database, session_id: str) -> dict[str, Any] | None:
    with db._lock:
        cur = db._conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,))
        return row_to_dict(cur.fetchone())


def list_sessions(db: Database, *, include_dead: bool = False) -> list[dict[str, Any]]:
    with db._lock:
        if include_dead:
            cur = db._conn.execute("SELECT * FROM sessions ORDER BY created_at DESC LIMIT 200")
        else:
            cur = db._conn.execute(
                "SELECT * FROM sessions WHERE status IN ('pending','running','destroying') ORDER BY created_at DESC"
            )
        return [row_to_dict(r) for r in cur.fetchall() if r is not None]  # type: ignore[misc]


def mark_session_error(db: Database, session_id: str, reason: str) -> None:
    set_status(db, session_id, "error", error_reason=(reason or "unknown")[:500])


def update_session_ports(
    db: Database,
    session_id: str,
    *,
    http_port: int | None,
    udp_port: int | None = None,
) -> None:
    with db._lock:
        fields: list[str] = []
        args: list[Any] = []
        if http_port is not None:
            fields.append("http_port = ?")
            args.append(int(http_port))
        if udp_port is not None:
            fields.append("udp_port = ?")
            args.append(int(udp_port))
        if not fields:
            return
        args.append(session_id)
        db._conn.execute(f"UPDATE sessions SET {', '.join(fields)} WHERE id = ?", args)
        db._conn.commit()


def revive_session_container(
    db: Database,
    session_id: str,
    *,
    container_id: str,
    http_port: int | None,
    udp_port: int | None,
    revived_at: str,
    expires_at: str,
) -> None:
    with db._lock:
        db._conn.execute(
            """
            UPDATE sessions
            SET status = 'running',
                container_id = ?,
                http_port = COALESCE(?, http_port),
                udp_port = COALESCE(?, udp_port),
                destroyed_at = NULL,
                error_reason = NULL,
                expires_at = ?
            WHERE id = ?
            """,
            (container_id, http_port, udp_port, expires_at, session_id),
        )
        db._conn.commit()


def set_status(
    db: Database,
    session_id: str,
    status: str,
    *,
    container_id: str | None = None,
    connect_url: str | None = None,
    destroyed_at: str | None = None,
    neko_http_base: str | None = None,
    session_ip: str | None = None,
    error_reason: str | None = None,
) -> None:
    with db._lock:
        fields = ["status = ?"]
        args: list[Any] = [status]
        if container_id is not None:
            fields.append("container_id = ?")
            args.append(container_id)
        if connect_url is not None:
            fields.append("connect_url = ?")
            args.append(connect_url)
        if destroyed_at is not None:
            fields.append("destroyed_at = ?")
            args.append(destroyed_at)
        if neko_http_base is not None:
            fields.append("neko_http_base = ?")
            args.append(neko_http_base)
        if session_ip is not None:
            fields.append("session_ip = ?")
            args.append(session_ip)
        if error_reason is not None:
            fields.append("error_reason = ?")
            args.append(error_reason[:500])
        args.append(session_id)
        db._conn.execute(f"UPDATE sessions SET {', '.join(fields)} WHERE id = ?", args)
        db._conn.commit()


def expired_active(db: Database, now: datetime | None = None) -> list[dict[str, Any]]:
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with db._lock:
        cur = db._conn.execute(
            "SELECT * FROM sessions WHERE status IN ('pending','running') AND expires_at <= ?",
            (stamp,),
        )
        return [row_to_dict(r) for r in cur.fetchall() if r is not None]  # type: ignore[misc]


def record_oom_event(db: Database, session_id: str, *, oom_kill_seen: int, events: int) -> None:
    with db._lock:
        db._conn.execute(
            "UPDATE sessions SET oom_events = ?, oom_kill_seen = ? WHERE id = ?",
            (int(events), int(oom_kill_seen), session_id),
        )
        db._conn.commit()


def stale_pending(db: Database, now: datetime, *, age_seconds: int = 120) -> list[dict[str, Any]]:
    """pending rows with no container_id older than age_seconds."""
    with db._lock:
        cur = db._conn.execute(
            """
            SELECT * FROM sessions
            WHERE status = 'pending'
              AND (container_id IS NULL OR container_id = '')
            """
        )
        out: list[dict[str, Any]] = []
        for row in cur.fetchall():
            doc = row_to_dict(row)
            if not doc:
                continue
            created = doc.get("created_at") or ""
            try:
                ts = datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if (now - ts).total_seconds() >= age_seconds:
                out.append(doc)
        return out