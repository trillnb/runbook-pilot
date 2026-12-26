"""SQLite WAL repository for append-only audit events and idempotent execution receipts."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Literal, cast

from runbook_pilot.schemas import AuditEvent, ExecutionReceipt

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    incident_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    tool_name TEXT,
    args_hash TEXT,
    idempotency_key TEXT,
    redaction_counts_json TEXT NOT NULL,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_incident
    ON audit_events (incident_id, seq);

CREATE INDEX IF NOT EXISTS idx_audit_events_thread
    ON audit_events (thread_id, seq);

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TABLE IF NOT EXISTS execution_receipts (
    idempotency_key TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    status TEXT NOT NULL,
    output_summary TEXT NOT NULL,
    post_check_health TEXT NOT NULL,
    executed_at TEXT NOT NULL
);
"""

_ReceiptStatus = Literal["executed", "deduplicated", "rejected", "blocked_by_policy"]
_PostCheckHealth = Literal["healthy", "degraded", "down", "skipped"]


def _format_utc(dt: datetime) -> str:
    normalized = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return normalized.isoformat()


def _parse_utc(raw: str) -> datetime:
    parsed = datetime.fromisoformat(raw)
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


class AuditRepository:
    """Thread-safe SQLite WAL store for append-only ``audit_events`` and ``execution_receipts``."""

    def __init__(self, db_path: Path | str) -> None:
        self._is_memory = str(db_path) == ":memory:"
        self.db_path: Path | str = ":memory:" if self._is_memory else Path(db_path)
        if not self._is_memory:
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._initialize()

    def _initialize(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> AuditRepository:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def append_event(self, event: AuditEvent) -> None:
        """Insert a single immutable audit event into ``audit_events``."""
        redaction_json = json.dumps(event.redaction_counts, sort_keys=True, ensure_ascii=False)
        details_json = json.dumps(event.details, sort_keys=True, ensure_ascii=False, default=str)
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO audit_events (
                    event_id,
                    incident_id,
                    thread_id,
                    event_type,
                    actor,
                    tool_name,
                    args_hash,
                    idempotency_key,
                    redaction_counts_json,
                    details_json,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.incident_id,
                    event.thread_id,
                    event.event_type,
                    event.actor,
                    event.tool_name,
                    event.args_hash,
                    event.idempotency_key,
                    redaction_json,
                    details_json,
                    _format_utc(event.created_at),
                ),
            )

    def list_events(
        self,
        incident_id: str | None = None,
        thread_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditEvent]:
        """Return audit events in chronological insertion order (``seq ASC``)."""
        if limit < 1:
            raise ValueError("limit must be >= 1")

        clauses: list[str] = []
        params: list[Any] = []
        if incident_id is not None:
            clauses.append("incident_id = ?")
            params.append(incident_id)
        if thread_id is not None:
            clauses.append("thread_id = ?")
            params.append(thread_id)

        base_sql = (
            "SELECT event_id, incident_id, thread_id, event_type, actor, tool_name, "
            "args_hash, idempotency_key, redaction_counts_json, details_json, created_at "
            "FROM audit_events"
        )
        if clauses:
            where = " AND ".join(clauses)
            query = f"{base_sql} WHERE {where} ORDER BY seq ASC LIMIT ?"
        else:
            query = f"{base_sql} ORDER BY seq ASC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self._conn.execute(query, params).fetchall()

        return [
            AuditEvent(
                event_id=str(row["event_id"]),
                incident_id=str(row["incident_id"]),
                thread_id=str(row["thread_id"]),
                event_type=row["event_type"],
                actor=str(row["actor"]),
                tool_name=row["tool_name"],
                args_hash=row["args_hash"],
                idempotency_key=row["idempotency_key"],
                redaction_counts=json.loads(str(row["redaction_counts_json"])),
                details=json.loads(str(row["details_json"])),
                created_at=_parse_utc(str(row["created_at"])),
            )
            for row in rows
        ]

    @staticmethod
    def _row_to_receipt(row: sqlite3.Row) -> ExecutionReceipt:
        return ExecutionReceipt(
            idempotency_key=str(row["idempotency_key"]),
            incident_id=str(row["incident_id"]),
            tool_name=str(row["tool_name"]),
            status=cast(_ReceiptStatus, str(row["status"])),
            output_summary=str(row["output_summary"]),
            post_check_health=cast(_PostCheckHealth, str(row["post_check_health"])),
            executed_at=_parse_utc(str(row["executed_at"])),
        )

    def get_receipt(self, idempotency_key: str) -> ExecutionReceipt | None:
        """Fetch an execution receipt by its unique ``idempotency_key``."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT idempotency_key, incident_id, tool_name, status,
                       output_summary, post_check_health, executed_at
                FROM execution_receipts
                WHERE idempotency_key = ?
                """,
                (idempotency_key,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_receipt(row)

    def record_receipt_once(self, receipt: ExecutionReceipt) -> tuple[ExecutionReceipt, bool]:
        """Atomically persist ``receipt`` if ``idempotency_key`` has not been seen before.

        Returns ``(receipt, True)`` when inserted for the first time.
        If ``idempotency_key`` already exists in ``execution_receipts``, the stored row
        remains unchanged and this method returns ``(existing_copy, False)`` where
        ``existing_copy.status == "deduplicated"``.
        """
        if not receipt.idempotency_key.strip():
            raise ValueError("idempotency_key must not be blank")
        with self._lock, self._conn:
            cursor = self._conn.execute(
                """
                INSERT OR IGNORE INTO execution_receipts (
                    idempotency_key,
                    incident_id,
                    tool_name,
                    status,
                    output_summary,
                    post_check_health,
                    executed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt.idempotency_key,
                    receipt.incident_id,
                    receipt.tool_name,
                    receipt.status,
                    receipt.output_summary,
                    receipt.post_check_health,
                    _format_utc(receipt.executed_at),
                ),
            )
            if cursor.rowcount == 1:
                return receipt, True

            row = self._conn.execute(
                """
                SELECT idempotency_key, incident_id, tool_name, status,
                       output_summary, post_check_health, executed_at
                FROM execution_receipts
                WHERE idempotency_key = ?
                """,
                (receipt.idempotency_key,),
            ).fetchone()

        if row is None:
            raise RuntimeError(
                f"Concurrent receipt disappearance for key={receipt.idempotency_key!r}"
            )
        existing = self._row_to_receipt(row)
        return existing.model_copy(update={"status": "deduplicated"}), False
