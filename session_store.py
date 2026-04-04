from __future__ import annotations

import threading
import time
from typing import Any, Dict, Optional


class InMemorySessionStore:
    """In-memory store with an interface that is Redis-ready later."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._data: Dict[str, Dict[str, Any]] = {}

    def get(self, session_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._data.get(session_id)

    def set(self, session_id: str, payload: Dict[str, Any]) -> None:
        with self._lock:
            self._data[session_id] = payload

    def delete(self, session_id: str) -> None:
        with self._lock:
            self._data.pop(session_id, None)

    def cleanup_expired(self, ttl_seconds: int, created_at_key: str = "created_at") -> int:
        now = time.time()
        removed = 0
        with self._lock:
            expired = [
                sid
                for sid, session in self._data.items()
                if now - float(session.get(created_at_key, 0)) > ttl_seconds
            ]
            for sid in expired:
                self._data.pop(sid, None)
                removed += 1
        return removed

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)

