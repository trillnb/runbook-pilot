"""Phase 1 tests for SQLite WAL AuditRepository and idempotent execution receipts."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from runbook_pilot.audit.repository import AuditRepository
from runbook_pilot.schemas import AuditEvent, ExecutionReceipt, ProposedAction
from runbook_pilot.security.redactor import SessionRedactor, hash_payload


def test_audit_repository_enforces_wal_mode(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    with AuditRepository(db_path) as repo:
        assert repo.db_path == db_path
        busy_timeout = repo._conn.execute("PRAGMA busy_timeout;").fetchone()[0]
        assert int(busy_timeout) == 5000

    conn = sqlite3.connect(str(db_path))
    try:
        journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    finally:
        conn.close()
    assert str(journal_mode).lower() == "wal"


def test_audit_events_are_append_only_immutable(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    with AuditRepository(db_path) as repo:
        event = AuditEvent(
            event_id="evt-001",
            incident_id="INC-100",
            thread_id="thr-100",
            event_type="triage_started",
            actor="agent",
            details={"service": "checkout-api"},
            created_at=datetime(2026, 12, 26, 12, 0, tzinfo=UTC),
        )
        repo.append_event(event)
        events = repo.list_events(incident_id="INC-100")
        assert len(events) == 1
        assert events[0].event_id == "evt-001"

        # UPDATE and DELETE must be blocked by SQLite triggers.
        with pytest.raises((sqlite3.IntegrityError, sqlite3.DatabaseError)):
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute(
                    "UPDATE audit_events SET actor = 'attacker' WHERE event_id = 'evt-001'"
                )
                conn.commit()
            finally:
                conn.close()

        with pytest.raises((sqlite3.IntegrityError, sqlite3.DatabaseError)):
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("DELETE FROM audit_events WHERE event_id = 'evt-001'")
                conn.commit()
            finally:
                conn.close()

        # Duplicate event_id is also rejected.
        with pytest.raises(sqlite3.IntegrityError):
            repo.append_event(event)

        # Row remains completely intact.
        remaining = repo.list_events(thread_id="thr-100")
        assert len(remaining) == 1
        assert remaining[0].actor == "agent"


def test_audit_events_store_zero_raw_pii_and_preserve_order(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    raw_email = "victim@corp.example"
    raw_secret = "sk-auditsecret0123456789abcdef01234"
    redactor = SessionRedactor(session_id="INC-200")
    _, summary = redactor.redact_text(f"email={raw_email} token={raw_secret}")
    args_digest = hash_payload({"email": raw_email, "token": raw_secret})

    with AuditRepository(db_path) as repo:
        repo.append_event(
            AuditEvent(
                event_id="evt-a",
                incident_id="INC-200",
                thread_id="thr-200",
                event_type="redaction_applied",
                actor="redactor",
                args_hash=args_digest,
                redaction_counts=summary.entities,
                details={"ruleset_version": summary.ruleset_version},
            )
        )
        repo.append_event(
            AuditEvent(
                event_id="evt-b",
                incident_id="INC-200",
                thread_id="thr-200",
                event_type="tool_called",
                actor="agent",
                tool_name="search_logs",
                args_hash=args_digest,
            )
        )
        listed = repo.list_events(incident_id="INC-200")
        assert [e.event_id for e in listed] == ["evt-a", "evt-b"]
        assert listed[0].redaction_counts == {"EMAIL": 1, "SECRET": 1}

    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute("SELECT * FROM audit_events").fetchall()
    finally:
        conn.close()
    blob = repr(rows)
    assert raw_email not in blob
    assert raw_secret not in blob
    assert args_digest in blob


def test_audit_list_events_validates_limit() -> None:
    with AuditRepository(":memory:") as repo, pytest.raises(ValueError, match="limit"):
        repo.list_events(limit=0)


@pytest.mark.parametrize("blank_key", ["", "   ", "\t\n"])
def test_record_receipt_once_rejects_blank_idempotency_key(blank_key: str) -> None:
    receipt = ExecutionReceipt(
        idempotency_key=blank_key,
        incident_id="INC-BLANK",
        tool_name="restart_worker",
        status="executed",
        output_summary="should fail before insert",
    )
    with AuditRepository(":memory:") as repo, pytest.raises(ValueError, match="idempotency_key"):
        repo.record_receipt_once(receipt)


def test_execution_receipts_idempotency_prevents_duplicate_execution(tmp_path: Path) -> None:
    db_path = tmp_path / "receipts.db"
    idem_key = ProposedAction.build_idempotency_key(
        "INC-300",
        "rollback_deployment",
        {"service": "checkout-api", "target_version": "v2.4.0"},
    )
    first = ExecutionReceipt(
        idempotency_key=idem_key,
        incident_id="INC-300",
        tool_name="rollback_deployment",
        status="executed",
        output_summary="Rolled back checkout-api to v2.4.0",
        post_check_health="healthy",
        executed_at=datetime(2026, 12, 26, 13, 0, tzinfo=UTC),
    )
    retry = ExecutionReceipt(
        idempotency_key=idem_key,
        incident_id="INC-300",
        tool_name="rollback_deployment",
        status="executed",
        output_summary="SHOULD NOT OVERWRITE ORIGINAL",
        post_check_health="degraded",
        executed_at=datetime(2026, 12, 26, 13, 1, tzinfo=UTC),
    )

    with AuditRepository(db_path) as repo:
        assert repo.get_receipt(idem_key) is None

        stored, inserted = repo.record_receipt_once(first)
        assert inserted is True
        assert stored.status == "executed"
        assert stored.output_summary == "Rolled back checkout-api to v2.4.0"

        dup, inserted_again = repo.record_receipt_once(retry)
        assert inserted_again is False
        assert dup.status == "deduplicated"
        assert dup.output_summary == "Rolled back checkout-api to v2.4.0"
        assert dup.post_check_health == "healthy"
        assert dup.executed_at == first.executed_at

        persisted = repo.get_receipt(idem_key)
        assert persisted is not None
        assert persisted.status == "executed"
        assert persisted.output_summary == "Rolled back checkout-api to v2.4.0"

        # Direct duplicate SQL INSERT must fail with IntegrityError via UNIQUE/PK constraint.
        with pytest.raises(sqlite3.IntegrityError):
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute(
                    """
                    INSERT INTO execution_receipts (
                        idempotency_key, incident_id, tool_name, status,
                        output_summary, post_check_health, executed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        idem_key,
                        "INC-300",
                        "rollback_deployment",
                        "executed",
                        "dup",
                        "healthy",
                        "2026-12-26T13:02:00+00:00",
                    ),
                )
                conn.commit()
            finally:
                conn.close()
