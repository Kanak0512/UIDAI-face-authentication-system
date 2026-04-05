from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any


class SQLiteAuthRepository:
    """Repository layer for users and authentication session metadata."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self._initialized = False

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=5.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def initialize(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    aadhaar TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT UNIQUE NOT NULL,
                    aadhaar TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    request_id TEXT,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    last_error TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_auth_sessions_updated ON auth_sessions(updated_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_auth_sessions_aadhaar ON auth_sessions(aadhaar)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_auth_sessions_stage_status ON auth_sessions(stage, status)"
            )
            conn.commit()
        self._initialized = True

    def _ensure_initialized(self) -> None:
        if not self._initialized:
            self.initialize()

    def upsert_user(self, aadhaar: str, full_name: str, status: str = "active") -> None:
        self._ensure_initialized()
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO users (aadhaar, full_name, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(aadhaar)
                DO UPDATE SET
                    full_name=excluded.full_name,
                    status=excluded.status,
                    updated_at=excluded.updated_at
                """,
                (str(aadhaar), str(full_name), str(status), now, now),
            )
            conn.commit()

    def get_user(self, aadhaar: str) -> dict[str, Any] | None:
        self._ensure_initialized()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, aadhaar, full_name, status, created_at, updated_at FROM users WHERE aadhaar = ?",
                (str(aadhaar),),
            ).fetchone()
        return dict(row) if row else None

    def create_session(
        self,
        *,
        session_id: str,
        aadhaar: str,
        stage: str,
        status: str,
        ttl_seconds: int,
        request_id: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self._ensure_initialized()
        now = time.time()
        metadata_json = json.dumps(metadata or {}, separators=(",", ":"), ensure_ascii=True)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO auth_sessions
                (session_id, aadhaar, stage, status, created_at, updated_at, expires_at, request_id, metadata_json, last_error)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '')
                ON CONFLICT(session_id)
                DO UPDATE SET
                    aadhaar=excluded.aadhaar,
                    stage=excluded.stage,
                    status=excluded.status,
                    updated_at=excluded.updated_at,
                    expires_at=excluded.expires_at,
                    request_id=excluded.request_id,
                    metadata_json=excluded.metadata_json,
                    last_error=''
                """,
                (
                    str(session_id),
                    str(aadhaar),
                    str(stage),
                    str(status),
                    now,
                    now,
                    now + max(30, int(ttl_seconds)),
                    str(request_id or ""),
                    metadata_json,
                ),
            )
            conn.commit()

    def update_session(
        self,
        session_id: str,
        *,
        stage: str | None = None,
        status: str | None = None,
        ttl_seconds: int | None = None,
        request_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        last_error: str | None = None,
    ) -> None:
        self._ensure_initialized()
        now = time.time()
        updates: list[str] = ["updated_at = ?"]
        values: list[Any] = [now]

        if stage is not None:
            updates.append("stage = ?")
            values.append(str(stage))
        if status is not None:
            updates.append("status = ?")
            values.append(str(status))
        if ttl_seconds is not None:
            updates.append("expires_at = ?")
            values.append(now + max(30, int(ttl_seconds)))
        if request_id is not None:
            updates.append("request_id = ?")
            values.append(str(request_id))
        if metadata is not None:
            updates.append("metadata_json = ?")
            values.append(json.dumps(metadata, separators=(",", ":"), ensure_ascii=True))
        if last_error is not None:
            updates.append("last_error = ?")
            values.append(str(last_error))

        if len(updates) == 1:
            return

        values.append(str(session_id))
        with self._lock, self._connect() as conn:
            conn.execute(
                f"UPDATE auth_sessions SET {', '.join(updates)} WHERE session_id = ?",
                tuple(values),
            )
            conn.commit()

    def mark_expired_sessions(self, now_ts: float | None = None) -> int:
        self._ensure_initialized()
        now_value = time.time() if now_ts is None else float(now_ts)
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE auth_sessions
                SET status = 'expired', updated_at = ?
                WHERE expires_at < ?
                  AND status NOT IN ('expired', 'blocked', 'auth_success')
                """,
                (now_value, now_value),
            )
            conn.commit()
            return int(cursor.rowcount or 0)

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        self._ensure_initialized()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT session_id, aadhaar, stage, status, created_at, updated_at, expires_at, request_id, metadata_json, last_error
                FROM auth_sessions
                WHERE session_id = ?
                """,
                (str(session_id),),
            ).fetchone()
        if not row:
            return None

        out = dict(row)
        raw_metadata = out.get("metadata_json") or "{}"
        try:
            out["metadata"] = json.loads(raw_metadata)
        except json.JSONDecodeError:
            out["metadata"] = {"raw": raw_metadata}
        return out
