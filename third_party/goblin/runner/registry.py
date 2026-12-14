"""Track session containers started by this runner process."""

from __future__ import annotations

import threading


class SessionRegistry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_id: dict[str, str] = {}
        self._by_session: dict[str, str] = {}

    def record(self, container_id: str, session_id: str) -> None:
        with self._lock:
            self._by_id[container_id] = session_id
            self._by_session[session_id] = container_id

    def drop(self, container_id: str) -> None:
        with self._lock:
            sid = self._by_id.pop(container_id, None)
            if sid:
                self._by_session.pop(sid, None)

    def owns(self, container_id: str, session_id: str | None = None) -> bool:
        with self._lock:
            sid = self._by_id.get(container_id)
            if not sid:
                return False
            if session_id and sid != session_id:
                return False
            return True