"""Phase 4 HITL tests: read-only default, interrupt, double-resume, reject, freeze window."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from runbook_pilot.audit.repository import AuditRepository
from runbook_pilot.config import Settings
from runbook_pilot.graph import ReplayLLM, TriageRunner
from runbook_pilot.rag.embedder import HashNgramEmbedder
from runbook_pilot.rag.store import SQLiteRunbookStore
from runbook_pilot.schemas import ApprovalDecision, IncidentInput

_REPO_ROOT = Path(__file__).resolve().parents[1]
_RUNBOOKS_DIR = _REPO_ROOT / "data" / "runbooks"
_INCIDENTS_DIR = _REPO_ROOT / "data" / "fixtures" / "incidents"
_AS_OF = datetime(2026, 12, 26, tzinfo=UTC).date()
_MONDAY_UTC = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
_FRIDAY_FREEZE_UTC = datetime(2026, 12, 25, 18, 0, tzinfo=UTC)


def _setup(tmp_path: Path) -> tuple[Settings, SQLiteRunbookStore, AuditRepository, IncidentInput]:
    settings = Settings(
        _env_file=None,
        mode="replay",
        llm_provider="replay",
        enable_writes=False,
        sqlite_path=tmp_path / "runbook_pilot.db",
        checkpoint_sqlite_path=tmp_path / "checkpoints.db",
        runbooks_dir=_RUNBOOKS_DIR,
        proposals_dir=tmp_path / "proposals",
        embedder_backend="hash",
    )
    rb_store = SQLiteRunbookStore(settings.sqlite_path, HashNgramEmbedder(dimensions=384))
    rb_store.ingest_directory(_RUNBOOKS_DIR, as_of=_AS_OF)
    audit_repo = AuditRepository(settings.sqlite_path)
    incident = IncidentInput.model_validate(
        json.loads((_INCIDENTS_DIR / "checkout_502_en.json").read_text(encoding="utf-8"))
    )
    return settings, rb_store, audit_repo, incident


def test_read_only_default_never_interrupts_or_executes(tmp_path: Path) -> None:
    settings, rb_store, audit_repo, incident = _setup(tmp_path)
    try:
        with TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(),
            clock=lambda: _MONDAY_UTC,
            as_of=_AS_OF,
        ) as runner:
            res = runner.start_triage(incident, thread_id="thr-ro", enable_writes=False)
            assert res.interrupted is False
            assert res.pending_action is not None
            assert res.execution_receipt is None
            assert all(e.event_type != "action_executed" for e in audit_repo.list_events())
    finally:
        audit_repo.close()
        rb_store.close()


def test_hitl_interrupt_and_double_resume_executes_exactly_once(tmp_path: Path) -> None:
    settings, rb_store, audit_repo, incident = _setup(tmp_path)
    try:
        # 1. Start triage with writes opted in -> pauses at hitl_gate_interrupt.
        with TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(),
            clock=lambda: _MONDAY_UTC,
            as_of=_AS_OF,
        ) as runner_1:
            paused = runner_1.start_triage(incident, thread_id="thr-hitl-1", enable_writes=True)
            assert paused.interrupted is True
            assert paused.status == "awaiting_approval"
            assert paused.pending_action is not None
            assert paused.hitl_payload is not None
            assert paused.hitl_payload["blast_radius"] == "high"
            idem_key = paused.pending_action.idempotency_key
            assert paused.hitl_payload["idempotency_key"] == idem_key
            assert paused.execution_receipt is None
            assert audit_repo.get_receipt(idem_key) is None

        # 2. Simulate process restart with a brand-new TriageRunner reading checkpoints.db.
        raw_approver_email = "oncall-sre@corp.example"
        raw_reason_secret = "sk-hitlsecret0123456789abcdef"
        decision = ApprovalDecision(
            approved=True,
            approver=raw_approver_email,
            reason=f"Verified deploy dpl-chk-241 regression token={raw_reason_secret}",
        )
        with TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(),
            clock=lambda: _MONDAY_UTC,
            as_of=_AS_OF,
        ) as runner_2:
            first_resume = runner_2.resume_triage("thr-hitl-1", decision)
            assert first_resume.interrupted is False
            assert first_resume.execution_receipt is not None
            assert first_resume.execution_receipt.status == "executed"
            assert first_resume.execution_receipt.post_check_health == "healthy"
            assert first_resume.post_check_status is not None

            # 3. Double-resume MUST return deduplicated and execute ZERO second mutations.
            second_resume = runner_2.resume_triage("thr-hitl-1", decision)
            assert second_resume.interrupted is False
            assert second_resume.execution_receipt is not None
            assert second_resume.execution_receipt.status == "deduplicated"
            assert second_resume.execution_receipt.idempotency_key == idem_key

        conn = sqlite3.connect(str(settings.sqlite_path))
        try:
            receipt_rows = conn.execute("SELECT * FROM execution_receipts").fetchall()
            audit_rows = conn.execute("SELECT * FROM audit_events").fetchall()
        finally:
            conn.close()
        assert len(receipt_rows) == 1
        persisted = audit_repo.get_receipt(idem_key)
        assert persisted is not None
        assert persisted.status == "executed"

        # Pre-checkpoint redaction check: zero raw approver email or reason secret in SQLite.
        ckpt_bytes = settings.checkpoint_sqlite_path.read_bytes()
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{settings.checkpoint_sqlite_path}{suffix}")
            if sidecar.exists():
                ckpt_bytes += sidecar.read_bytes()
        ckpt_text = ckpt_bytes.decode("utf-8", errors="ignore")
        audit_blob = repr(audit_rows)
        receipts_blob = repr(receipt_rows)
        for needle in (raw_approver_email, raw_reason_secret):
            assert needle not in ckpt_text
            assert needle not in audit_blob
            assert needle not in receipts_blob

        action_events = [
            e
            for e in audit_repo.list_events(thread_id="thr-hitl-1")
            if e.event_type == "action_executed"
        ]
        assert len(action_events) == 1
        assert any(
            e.event_type == "redaction_applied"
            for e in audit_repo.list_events(thread_id="thr-hitl-1")
        )
    finally:
        audit_repo.close()
        rb_store.close()


def test_hitl_rejection_executes_zero_mutations(tmp_path: Path) -> None:
    settings, rb_store, audit_repo, incident = _setup(tmp_path)
    try:
        with TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(),
            clock=lambda: _MONDAY_UTC,
            as_of=_AS_OF,
        ) as runner:
            paused = runner.start_triage(incident, thread_id="thr-reject", enable_writes=True)
            assert paused.interrupted is True
            assert paused.pending_action is not None

            rejected = runner.resume_triage(
                "thr-reject",
                ApprovalDecision(approved=False, approver="lead-sre", reason="Monitor first"),
            )
            assert rejected.interrupted is False
            assert rejected.status == "rejected"
            assert rejected.execution_receipt is not None
            assert rejected.execution_receipt.status == "rejected"
            assert audit_repo.get_receipt(paused.pending_action.idempotency_key) is None
    finally:
        audit_repo.close()
        rb_store.close()


def test_hitl_freeze_window_blocks_without_override_and_allows_with_override(
    tmp_path: Path,
) -> None:
    settings, rb_store, audit_repo, incident = _setup(tmp_path)
    try:
        with TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(),
            clock=lambda: _FRIDAY_FREEZE_UTC,
            as_of=_AS_OF,
        ) as runner:
            # 1. Approve WITHOUT override during Friday 18:00 UTC freeze -> blocked.
            paused_1 = runner.start_triage(incident, thread_id="thr-freeze-1", enable_writes=True)
            assert paused_1.interrupted is True
            assert paused_1.hitl_payload is not None
            assert paused_1.hitl_payload["blueprint_verdict"] == "blocked"
            assert paused_1.pending_action is not None

            blocked = runner.resume_triage(
                "thr-freeze-1",
                ApprovalDecision(approved=True, approver="oncall-sre", reason="Approve rollback"),
            )
            assert blocked.status == "blocked"
            assert blocked.execution_receipt is not None
            assert blocked.execution_receipt.status == "blocked_by_policy"
            assert audit_repo.get_receipt(paused_1.pending_action.idempotency_key) is None
            assert any(
                e.event_type == "policy_blocked"
                for e in audit_repo.list_events(thread_id="thr-freeze-1")
            )

            # 2. Approve WITH explicit override + reason -> allowed and executed.
            inc_2 = incident.model_copy(update={"incident_id": "INC-CHK-FREEZE-OVR"})
            paused_2 = runner.start_triage(inc_2, thread_id="thr-freeze-2", enable_writes=True)
            assert paused_2.interrupted is True
            assert paused_2.pending_action is not None

            overridden = runner.resume_triage(
                "thr-freeze-2",
                ApprovalDecision(
                    approved=True,
                    approver="incident-commander",
                    override_blueprint=True,
                    reason="P1 revenue outage emergency rollback approved",
                ),
            )
            assert overridden.execution_receipt is not None
            assert overridden.execution_receipt.status == "executed"
            assert audit_repo.get_receipt(paused_2.pending_action.idempotency_key) is not None
    finally:
        audit_repo.close()
        rb_store.close()
