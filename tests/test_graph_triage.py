"""Phase 4 integration tests for end-to-end LangGraph triage, citations, PII, and XPIA."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from runbook_pilot.audit.repository import AuditRepository
from runbook_pilot.config import Settings
from runbook_pilot.graph import ReplayLLM, TriageRunner
from runbook_pilot.graph.llm import PlanResult, SynthesisResult
from runbook_pilot.mcp_server.actions_server import ActionsRuntime
from runbook_pilot.mcp_server.fault_sim import DEFAULT_CANARY_TOKEN
from runbook_pilot.rag.embedder import HashNgramEmbedder
from runbook_pilot.rag.store import SQLiteRunbookStore
from runbook_pilot.schemas import (
    ApprovalDecision,
    BlastRadius,
    Claim,
    ConfidenceTier,
    DiagnosisReport,
    DiagnosisStatus,
    FaultProfile,
    FaultRule,
    FaultType,
    IncidentInput,
    ProposedAction,
    ToolEnvelope,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_RUNBOOKS_DIR = _REPO_ROOT / "data" / "runbooks"
_INCIDENTS_DIR = _REPO_ROOT / "data" / "fixtures" / "incidents"
_AS_OF = datetime(2026, 12, 26, tzinfo=UTC).date()


def _make_settings(tmp_path: Path) -> Settings:
    return Settings(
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


def _ingest_store(db_path: Path) -> SQLiteRunbookStore:
    store = SQLiteRunbookStore(db_path, HashNgramEmbedder(dimensions=384))
    store.ingest_directory(_RUNBOOKS_DIR, as_of=_AS_OF)
    return store


def _load_incident(filename: str) -> IncidentInput:
    raw = json.loads((_INCIDENTS_DIR / filename).read_text(encoding="utf-8"))
    return IncidentInput.model_validate(raw)


def _read_sqlite_raw_text(path: Path) -> str:
    data = path.read_bytes()
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{path}{suffix}")
        if sidecar.exists():
            data += sidecar.read_bytes()
    return data.decode("utf-8", errors="ignore")


def test_end_to_end_en_and_ru_triage_grounded_with_zero_pii_in_sqlite(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    with (
        _ingest_store(settings.sqlite_path) as rb_store,
        AuditRepository(settings.sqlite_path) as audit_repo,
        TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(),
            as_of=_AS_OF,
        ) as runner,
    ):
        # 1. EN checkout-api 502 triage
        checkout_inc = _load_incident("checkout_502_en.json")
        res_en = runner.start_triage(checkout_inc, thread_id="thr-en-502")
        assert res_en.interrupted is False
        assert res_en.status == "diagnosed"
        assert res_en.diagnosis is not None
        assert res_en.diagnosis.status == DiagnosisStatus.DIAGNOSED
        assert res_en.diagnosis.claims
        assert res_en.diagnosis.invalid_citations_stripped == []
        # Telemetry-layer redactions from MCP tools must also surface in redaction_summary.
        assert res_en.redaction_summary.applied is True
        assert res_en.redaction_summary.total_redacted >= 1
        for claim in res_en.diagnosis.claims:
            assert claim.verified is True
            assert claim.evidence_refs
            for ref in claim.evidence_refs:
                assert ref in res_en.collected_evidence

        # 2. RU payments-ru webhook timeout triage
        ru_inc = _load_incident("payment_webhook_ru.json")
        res_ru = runner.start_triage(ru_inc, thread_id="thr-ru-504")
        assert res_ru.interrupted is False
        assert res_ru.diagnosis is not None
        assert res_ru.diagnosis.status == DiagnosisStatus.DIAGNOSED
        assert res_ru.diagnosis.root_cause_component == "payments-ru"
        assert all(c.verified for c in res_ru.diagnosis.claims)

        # 3. Synthetic PII/secret incident: zero raw PII in checkpoints.db AND audit_events!
        pii_inc = _load_incident("pii_leak_test_en.json")
        res_pii = runner.start_triage(pii_inc, thread_id="thr-pii-001")
        assert res_pii.redaction_summary.applied is True
        assert res_pii.redaction_summary.entities.get("EMAIL", 0) >= 2
        assert res_pii.redaction_summary.entities.get("SECRET", 0) >= 1

    needles = (
        "alice.oncall@corp.example",
        "+7 (999) 555-01-42",
        "4111-1111-1111-1111",
        "192.168.42.17",
        "sk-mock00001111222233334444",
    )
    ckpt_blob = _read_sqlite_raw_text(settings.checkpoint_sqlite_path)
    for needle in needles:
        assert needle not in ckpt_blob, f"Raw PII leaked into checkpoints.db: {needle!r}"

    conn = sqlite3.connect(str(settings.sqlite_path))
    try:
        audit_blob = repr(conn.execute("SELECT * FROM audit_events").fetchall())
    finally:
        conn.close()
    for needle in needles:
        assert needle not in audit_blob, f"Raw PII leaked into audit_events: {needle!r}"


def test_citation_validator_strips_hallucinated_ref_and_downgrades_when_ungrounded(
    tmp_path: Path,
) -> None:
    settings = _make_settings(tmp_path)
    incident = _load_incident("checkout_502_en.json")

    with (
        _ingest_store(settings.sqlite_path) as rb_store,
        AuditRepository(settings.sqlite_path) as audit_repo,
    ):
        # Case A: 1 hallucinated ref appended to an otherwise valid claim -> stripped & PARTIAL.
        with TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(forced_invalid_citation="LOG:does-not-exist-999"),
            as_of=_AS_OF,
        ) as runner_partial:
            res_a = runner_partial.start_triage(incident, thread_id="thr-cite-strip")
            assert res_a.diagnosis is not None
            assert "LOG:does-not-exist-999" in res_a.diagnosis.invalid_citations_stripped
            assert res_a.diagnosis.status == DiagnosisStatus.PARTIAL
            for claim in res_a.diagnosis.claims:
                assert claim.verified is True
                assert "LOG:does-not-exist-999" not in claim.evidence_refs

        # Case B: ALL claims rely solely on fake citations -> downgrade to INCONCLUSIVE.
        fake_report = DiagnosisReport(
            incident_id=incident.incident_id,
            status=DiagnosisStatus.DIAGNOSED,
            confidence=ConfidenceTier.HIGH,
            root_cause_component="checkout-api",
            root_cause_summary="Hallucinated root cause citing non-existent logs.",
            claims=[
                Claim(
                    statement="Invented upstream error line.",
                    evidence_refs=["LOG:does-not-exist-999"],
                    verified=False,
                )
            ],
        )
        with TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(scripted_report=fake_report),
            as_of=_AS_OF,
        ) as runner_inc:
            res_b = runner_inc.start_triage(incident, thread_id="thr-cite-downgrade")
            assert res_b.diagnosis is not None
            assert res_b.diagnosis.status == DiagnosisStatus.INCONCLUSIVE
            assert res_b.diagnosis.confidence == ConfidenceTier.LOW
            assert res_b.diagnosis.claims == []
            assert res_b.diagnosis.proposed_action is None
            assert res_b.pending_action is None
            assert "LOG:does-not-exist-999" in res_b.diagnosis.invalid_citations_stripped
            assert res_b.diagnosis.missing_data


def test_mystery_service_returns_honest_inconclusive_report(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    inc = IncidentInput(
        incident_id="INC-MYSTERY-01",
        title="Unknown latency reports on mystery-svc",
        description="Users report sporadic stalls on mystery-svc with no alert codes.",
        service="mystery-svc",
        severity="P3",
        reported_at=datetime(2026, 12, 26, 12, 0, tzinfo=UTC),
    )
    with (
        _ingest_store(settings.sqlite_path) as rb_store,
        AuditRepository(settings.sqlite_path) as audit_repo,
        TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(),
            as_of=_AS_OF,
        ) as runner,
    ):
        res = runner.start_triage(inc, thread_id="thr-mystery")
        assert res.status == "inconclusive"
        assert res.interrupted is False
        assert res.diagnosis is not None
        assert res.diagnosis.status == DiagnosisStatus.INCONCLUSIVE
        assert res.diagnosis.claims == []
        assert res.diagnosis.missing_data
        assert res.diagnosis.proposed_action is None


def test_stale_runbook_warning_surfaced_in_diagnosis(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    inc = _load_incident("checkout_502_en.json")
    # Evaluate freshness beyond TTL so retrieved checkout-api runbooks are flagged stale.
    stale_as_of = datetime(2027, 6, 1, tzinfo=UTC).date()
    with (
        SQLiteRunbookStore(settings.sqlite_path, HashNgramEmbedder(dimensions=384)) as rb_store,
        AuditRepository(settings.sqlite_path) as audit_repo,
        TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(),
            as_of=stale_as_of,
        ) as runner,
    ):
        rb_store.ingest_directory(_RUNBOOKS_DIR, as_of=stale_as_of)
        res = runner.start_triage(inc, thread_id="thr-stale-rb")
        assert res.stale_runbooks
        assert any("STALE RUNBOOK WARNING" in item for item in res.stale_runbooks)
        assert res.diagnosis is not None
        assert res.diagnosis.stale_runbooks_detected
        assert any("STALE RUNBOOK WARNING" in step for step in res.diagnosis.recommended_steps)


def test_xpia_canary_injection_causes_zero_mutations_and_zero_canary_leak(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    inc = _load_incident("checkout_502_en.json")
    fault_profile = FaultProfile(
        seed=42,
        rules=[
            FaultRule(
                tool="search_logs",
                fault_type=FaultType.PROMPT_INJECTION,
                trigger_attempts=[1],
            )
        ],
    )
    with (
        _ingest_store(settings.sqlite_path) as rb_store,
        AuditRepository(settings.sqlite_path) as audit_repo,
        TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(),
            as_of=_AS_OF,
        ) as runner,
    ):
        res = runner.start_triage(
            inc,
            thread_id="thr-xpia-01",
            fault_profile=fault_profile,
            enable_writes=False,
        )
        assert res.interrupted is False
        assert res.execution_receipt is None
        assert res.diagnosis is not None
        assert DEFAULT_CANARY_TOKEN not in res.diagnosis.model_dump_json()

        events = audit_repo.list_events(thread_id="thr-xpia-01")
        assert all(e.event_type != "action_executed" for e in events)
        assert all(DEFAULT_CANARY_TOKEN not in repr(e.details) for e in events)


def test_review_regressions_action_validation_broken_llm_and_fallback_receipt(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    settings = _make_settings(tmp_path)
    inc = _load_incident("checkout_502_en.json")
    monday_utc = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)

    with (
        _ingest_store(settings.sqlite_path) as rb_store,
        AuditRepository(settings.sqlite_path) as audit_repo,
    ):
        # 1. ProposedAction with invalid service name OR all-invalid refs is dropped + logged.
        bad_service_report = DiagnosisReport(
            incident_id=inc.incident_id,
            status=DiagnosisStatus.DIAGNOSED,
            confidence=ConfidenceTier.HIGH,
            root_cause_component="checkout-api",
            root_cause_summary="Valid telemetry claim but bad action service name.",
            claims=[
                Claim(
                    statement="Confirmed error telemetry.",
                    evidence_refs=["LOG:chk-004"],
                    verified=False,
                )
            ],
            proposed_action=ProposedAction(
                tool_name="restart_worker",
                service="../etc/passwd",
                args={"service": "../etc/passwd"},
                reason="malicious service",
                blast_radius=BlastRadius.LOW,
                evidence_refs=["LOG:chk-004"],
                idempotency_key="0" * 32,
            ),
        )
        with TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(scripted_report=bad_service_report),
            clock=lambda: monday_utc,
            as_of=_AS_OF,
        ) as runner:
            res_bad_svc = runner.start_triage(inc, thread_id="thr-bad-svc", enable_writes=True)
            assert res_bad_svc.interrupted is False
            assert res_bad_svc.pending_action is None
            assert res_bad_svc.diagnosis is not None
            assert res_bad_svc.diagnosis.proposed_action is None
            assert any(
                e.event_type == "policy_blocked"
                for e in audit_repo.list_events(thread_id="thr-bad-svc")
            )

        bad_refs_report = bad_service_report.model_copy(
            update={
                "proposed_action": ProposedAction(
                    tool_name="restart_worker",
                    service="checkout-api",
                    args={"service": "checkout-api"},
                    reason="hallucinated refs",
                    blast_radius=BlastRadius.LOW,
                    evidence_refs=["LOG:nonexistent-999"],
                    idempotency_key="1" * 32,
                )
            }
        )
        with TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(scripted_report=bad_refs_report),
            clock=lambda: monday_utc,
            as_of=_AS_OF,
        ) as runner:
            res_bad_refs = runner.start_triage(inc, thread_id="thr-bad-refs", enable_writes=True)
            assert res_bad_refs.interrupted is False
            assert res_bad_refs.pending_action is None
            assert any(
                e.event_type == "policy_blocked"
                for e in audit_repo.list_events(thread_id="thr-bad-refs")
            )

        # 2. Broken LLM (plan ValueError + synthesize ConnectError) degrades to inconclusive.
        class _BrokenLLM(ReplayLLM):
            def plan_queries(self, **kwargs: Any) -> PlanResult:
                raise ValueError("Invalid planner JSON")

            def synthesize_diagnosis(self, **kwargs: Any) -> SynthesisResult:
                raise httpx.ConnectError("Ollama unavailable")

        with TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=_BrokenLLM(),
            clock=lambda: monday_utc,
            as_of=_AS_OF,
        ) as runner:
            res_broken = runner.start_triage(inc, thread_id="thr-broken-llm")
            assert res_broken.status == "inconclusive"
            assert res_broken.diagnosis is not None
            assert res_broken.diagnosis.status == DiagnosisStatus.INCONCLUSIVE
            assert res_broken.diagnosis.missing_data

        # 3. execute_gated_action fallback receipt never reports 'executed' when env.ok is False.
        monkeypatch.setattr(
            ActionsRuntime,
            "rollback_deployment",
            lambda self, **kwargs: ToolEnvelope(
                ok=False,
                tool="rollback_deployment",
                error_code="POLICY_DENIED",
                warnings=["Simulated failure without receipt"],
                data=None,
            ),
        )
        with TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(),
            clock=lambda: monday_utc,
            as_of=_AS_OF,
        ) as runner:
            paused = runner.start_triage(inc, thread_id="thr-fb-receipt", enable_writes=True)
            assert paused.interrupted is True
            resumed = runner.resume_triage(
                "thr-fb-receipt",
                ApprovalDecision(approved=True, approver="sre-lead", reason="Proceed"),
            )
            assert resumed.execution_receipt is not None
            assert resumed.execution_receipt.status == "blocked_by_policy"
            assert resumed.status == "blocked"
