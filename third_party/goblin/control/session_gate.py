"""Per-session gate cookies after ticket exchange (forward_auth)."""

from __future__ import annotations

import re
import sqlite3
import threading
from dataclasses import dataclass

from . import db
from .neko_auth import session_path_prefix
from .tickets import hash_ticket, mint_token, ticket_compare

GATE_COOKIE_NAME = "goblin_gate"


_SCHEMA = """
CREATE TABLE IF NOT EXISTS session_gates (
    session_id TEXT PRIMARY KEY,
    gate_hash TEXT NOT NULL
);
"""


def migrate_gates(database: db.Database) -> None:
    with database._lock:
        database._conn.executescript(_SCHEMA)
        database._conn.commit()


@dataclass(frozen=True)
class GateIssue:
    token: str
    set_cookie: str


class SessionGateStore:
    def __init__(self, database: db.Database, *, pepper: str) -> None:
        self._db = database
        self._pepper = pepper.strip()
        self._lock = threading.RLock()
        migrate_gates(database)

    def issue(self, session_id: str) -> GateIssue:
        token = mint_token()
        digest = hash_ticket(token, pepper=f"{self._pepper}\0gate\0{session_id}")
        with self._lock:
            self._db._conn.execute(
                """
                INSERT INTO session_gates (session_id, gate_hash) VALUES (?,?)
                ON CONFLICT(session_id) DO UPDATE SET gate_hash=excluded.gate_hash
                """,
                (session_id, digest),
            )
            self._db._conn.commit()
        path = session_path_prefix(session_id)
        cookie = (
            f"{GATE_COOKIE_NAME}={token}; Path={path}; Secure; HttpOnly; SameSite=Strict"
        )
        return GateIssue(token=token, set_cookie=cookie)

    def _hash_for(self, session_id: str, token: str) -> str:
        return hash_ticket(token, pepper=f"{self._pepper}\0gate\0{session_id}")

    def verify(self, session_id: str, cookie_header: str | None) -> bool:
        if not cookie_header:
            return False
        token = _parse_gate_cookie(cookie_header)
        if not token:
            return False
        got = self._hash_for(session_id, token)
        with self._lock:
            cur = self._db._conn.execute(
                "SELECT gate_hash FROM session_gates WHERE session_id = ?",
                (session_id,),
            )
            row = cur.fetchone()
        if row is None:
            return False
        return ticket_compare(str(row["gate_hash"]), got)

    def purge(self, session_id: str) -> None:
        with self._lock:
            self._db._conn.execute("DELETE FROM session_gates WHERE session_id = ?", (session_id,))
            self._db._conn.commit()


_GATE_RE = re.compile(rf"(?:^|;)\s*{re.escape(GATE_COOKIE_NAME)}=([^;]+)")


def _parse_gate_cookie(header: str) -> str | None:
    m = _GATE_RE.search(header)
    if not m:
        return None
    return m.group(1).strip()