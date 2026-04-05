import json
import sqlite3
import threading
import time
from pathlib import Path


class SQLiteAuditStore:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self._initialized = False

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def initialize(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS auth_audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    request_id TEXT,
                    session_id TEXT,
                    aadhaar TEXT,
                    stage TEXT NOT NULL,
                    status TEXT NOT NULL,
                    details_json TEXT
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_auth_audit_ts ON auth_audit_events(ts DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_auth_audit_session ON auth_audit_events(session_id)"
            )
            conn.commit()
        self._initialized = True

    def log_event(
        self,
        *,
        request_id: str = "",
        session_id: str = "",
        aadhaar: str = "",
        stage: str,
        status: str,
        details: dict | None = None,
    ) -> None:
        if not self._initialized:
            self.initialize()
        payload = json.dumps(details or {}, separators=(",", ":"), ensure_ascii=True)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO auth_audit_events
                (ts, request_id, session_id, aadhaar, stage, status, details_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    str(request_id or ""),
                    str(session_id or ""),
                    str(aadhaar or ""),
                    str(stage),
                    str(status),
                    payload,
                ),
            )
            conn.commit()

    def fetch_recent(self, *, limit: int = 50, session_id: str | None = None) -> list[dict]:
        if not self._initialized:
            self.initialize()

        safe_limit = max(1, min(int(limit), 200))
        with self._connect() as conn:
            if session_id:
                rows = conn.execute(
                    """
                    SELECT id, ts, request_id, session_id, aadhaar, stage, status, details_json
                    FROM auth_audit_events
                    WHERE session_id = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (str(session_id), safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, ts, request_id, session_id, aadhaar, stage, status, details_json
                    FROM auth_audit_events
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()

        events = []
        for row in rows:
            details = {}
            raw_details = row["details_json"] or "{}"
            try:
                details = json.loads(raw_details)
            except json.JSONDecodeError:
                details = {"raw": raw_details}

            events.append(
                {
                    "id": row["id"],
                    "ts": row["ts"],
                    "request_id": row["request_id"] or "",
                    "session_id": row["session_id"] or "",
                    "aadhaar": row["aadhaar"] or "",
                    "stage": row["stage"],
                    "status": row["status"],
                    "details": details,
                }
            )
        return events
