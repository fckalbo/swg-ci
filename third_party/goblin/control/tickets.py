"""Single-use connect tickets (hashed at rest)."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from . import db


class TicketError(Exception):
    pass


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def hash_ticket(token: str, *, pepper: str) -> str:
    raw = (token or "").strip()
    if not raw:
        raise TicketError("empty token")
    material = f"{pepper}\0{raw}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def ticket_compare(want_hash: str, got_hash: str) -> bool:
    a = (want_hash or "").encode("utf-8")
    b = (got_hash or "").encode("utf-8")
    if len(a) != len(b):
        return False
    return hmac.compare_digest(a, b)


def mint_token() -> str:
    """≥128 bits of randomness."""
    return secrets.token_urlsafe(24)


_TICKETS_SCHEMA = """
CREATE TABLE IF NOT EXISTS session_tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_tickets_session ON session_tickets(session_id);
CREATE INDEX IF NOT EXISTS idx_session_tickets_hash ON session_tickets(token_hash);
"""


def migrate_tickets(database: db.Database) -> None:
    with database._lock:
        database._conn.executescript(_TICKETS_SCHEMA)
        database._conn.commit()


@dataclass(frozen=True)
class TicketIssue:
    token: str
    expires_at: datetime


class TicketStore:
    def __init__(self, database: db.Database, *, pepper: str, ttl_seconds: int) -> None:
        self._db = database
        self._pepper = (pepper or "").strip()
        if len(self._pepper) < 16:
            raise ValueError("ticket pepper must be at least 16 characters")
        self._ttl = max(30, int(ttl_seconds))
        self._lock = threading.RLock()
        migrate_tickets(database)

    def issue(self, session_id: str, *, now: datetime | None = None) -> TicketIssue:
        now = now or _utcnow()
        token = mint_token()
        exp = now + timedelta(seconds=self._ttl)
        digest = hash_ticket(token, pepper=self._pepper)
        created = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires = exp.strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            self._db._conn.execute(
                """
                INSERT INTO session_tickets (session_id, token_hash, expires_at, used_at, created_at)
                VALUES (?,?,?,?,?)
                """,
                (session_id, digest, expires, None, created),
            )
            self._db._conn.commit()
        return TicketIssue(token=token, expires_at=exp)

    def _row_for_token(self, session_id: str, token: str) -> sqlite3.Row | None:
        digest = hash_ticket(token, pepper=self._pepper)
        with self._lock:
            cur = self._db._conn.execute(
                """
                SELECT id, session_id, token_hash, expires_at, used_at
                FROM session_tickets
                WHERE session_id = ? AND used_at IS NULL
                ORDER BY id DESC
                """,
                (session_id,),
            )
            for row in cur.fetchall():
                if ticket_compare(str(row["token_hash"]), digest):
                    return row
        return None

    def validate(self, session_id: str, token: str, *, now: datetime | None = None) -> bool:
        """Read-only validation (does not consume)."""
        now = now or _utcnow()
        row = self._row_for_token(session_id, token)
        if row is None:
            return False
        exp = _parse_iso(str(row["expires_at"]))
        if exp is None or now >= exp:
            return False
        return True

    def consume(self, session_id: str, token: str, *, now: datetime | None = None) -> bool:
        now = now or _utcnow()
        row = self._row_for_token(session_id, token)
        if row is None:
            return False
        exp = _parse_iso(str(row["expires_at"]))
        if exp is None or now >= exp:
            return False
        used = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            self._db._conn.execute(
                "UPDATE session_tickets SET used_at = ? WHERE id = ? AND used_at IS NULL",
                (used, int(row["id"])),
            )
            self._db._conn.commit()
            changed = self._db._conn.total_changes
        return changed > 0

    def purge_session(self, session_id: str) -> None:
        with self._lock:
            self._db._conn.execute("DELETE FROM session_tickets WHERE session_id = ?", (session_id,))
            self._db._conn.commit()


def _parse_iso(stamp: str) -> datetime | None:
    raw = (stamp or "").strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def append_connect_ticket(url: str, token: str) -> str:
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}t={token}"