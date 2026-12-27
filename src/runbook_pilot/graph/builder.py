"""LangGraph StateGraph builder and SqliteSaver-backed TriageRunner."""

from __future__ import annotations

import sqlite3
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from datetime import date, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Literal

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command
from pydantic import BaseModel, ConfigDict, Field

from runbook_pilot.audit.repository import AuditRepository
from runbook_pilot.config import Settings, load_settings
from runbook_pilot.graph.llm import LLMProvider, build_llm_provider
from runbook_pilot.graph.nodes import GraphDeps, build_nodes
from runbook_pilot.graph.state import TriageState
from runbook_pilot.mcp_server.actions_server import ActionsRuntime
from runbook_pilot.mcp_server.fault_sim import FaultSimulator
from runbook_pilot.mcp_server.middleware import MCPToolMiddleware
from runbook_pilot.mcp_server.telemetry_server import TelemetryRuntime
from runbook_pilot.rag.store import RunbookStore
from runbook_pilot.schemas import (
    ApprovalDecision,
    AuditEvent,
    BudgetLimits,
    BudgetState,
    DiagnosisReport,
    EvidenceItem,
    ExecutionReceipt,
    FaultProfile,
    IncidentInput,
    ProposedAction,
    RedactionSummary,
)
from runbook_pilot.security.policy import OrgBlueprintEvaluator, ToolPolicyRegistry
from runbook_pilot.security.redactor import SessionRedactor, hash_payload


class TriageRunResult(BaseModel):
    """Structured result returned by ``TriageRunner.start_triage`` and ``resume_triage``."""

    model_config = ConfigDict(extra="forbid")

    thread_id: str
    incident_id: str
    status: str
    interrupted: bool = False
    hitl_payload: dict[str, Any] | None = None
    diagnosis: DiagnosisReport | None = None
    pending_action: ProposedAction | None = None
    execution_receipt: ExecutionReceipt | None = None
    budget: BudgetState = Field(default_factory=BudgetState)
    redaction_summary: RedactionSummary = Field(default_factory=RedactionSummary)
    collected_evidence: dict[str, EvidenceItem] = Field(default_factory=dict)
    node_events: list[dict[str, Any]] = Field(default_factory=list)
    audit_event_ids: list[str] = Field(default_factory=list)
    fault_events: list[dict[str, Any]] = Field(default_factory=list)
    stale_runbooks: list[str] = Field(default_factory=list)
    post_check_status: dict[str, Any] | None = None


def _route_after_evaluate(state: TriageState) -> Literal["plan_queries", "synthesize_diagnosis"]:
    if state.get("needs_more_evidence", False):
        return "plan_queries"
    return "synthesize_diagnosis"


def _route_after_validate(
    state: TriageState,
) -> Literal["inconclusive_report", "hitl_gate_interrupt", "final_report"]:
    diag_raw = state.get("diagnosis") or {}
    if diag_raw.get("status") == "inconclusive":
        return "inconclusive_report"
    if state.get("pending_action") is not None and state.get("enable_writes", False):
        return "hitl_gate_interrupt"
    return "final_report"


def _route_after_hitl(
    state: TriageState,
) -> Literal["execute_gated_action", "final_report"]:
    if state.get("final_status") == "approved":
        return "execute_gated_action"
    return "final_report"


def build_triage_graph(deps: GraphDeps, checkpointer: Any) -> Any:
    """Compile the RunbookPilot triage ``StateGraph`` matching TZ.md section 7.1."""
    nodes = build_nodes(deps)
    graph: StateGraph[TriageState] = StateGraph(TriageState)
    for node_name, node_fn in nodes.items():
        graph.add_node(node_name, node_fn)  # type: ignore[call-overload]

    graph.add_edge(START, "ingest_and_redact")
    graph.add_edge("ingest_and_redact", "deterministic_precheck")
    graph.add_edge("deterministic_precheck", "retrieve_runbooks")
    graph.add_edge("retrieve_runbooks", "plan_queries")
    graph.add_edge("plan_queries", "execute_mcp_reads")
    graph.add_edge("execute_mcp_reads", "evaluate_evidence_and_budget")
    graph.add_conditional_edges(
        "evaluate_evidence_and_budget",
        _route_after_evaluate,
        {
            "plan_queries": "plan_queries",
            "synthesize_diagnosis": "synthesize_diagnosis",
        },
    )
    graph.add_edge("synthesize_diagnosis", "validate_citations_and_claims")
    graph.add_conditional_edges(
        "validate_citations_and_claims",
        _route_after_validate,
        {
            "inconclusive_report": "inconclusive_report",
            "hitl_gate_interrupt": "hitl_gate_interrupt",
            "final_report": "final_report",
        },
    )
    graph.add_conditional_edges(
        "hitl_gate_interrupt",
        _route_after_hitl,
        {
            "execute_gated_action": "execute_gated_action",
            "final_report": "final_report",
        },
    )
    graph.add_edge("execute_gated_action", "post_check_and_audit")
    graph.add_edge("post_check_and_audit", "final_report")
    graph.add_edge("inconclusive_report", END)
    graph.add_edge("final_report", END)

    return graph.compile(checkpointer=checkpointer)


def _extract_interrupt_payload(raw_result: Mapping[str, Any]) -> dict[str, Any] | None:
    interrupts = raw_result.get("__interrupt__")
    if not interrupts:
        return None
    first = interrupts[0]
    value = getattr(first, "value", first)
    return dict(value) if isinstance(value, Mapping) else {"value": value}


def _state_to_result(
    state: Mapping[str, Any],
    *,
    interrupted: bool = False,
    hitl_payload: dict[str, Any] | None = None,
    override_receipt: ExecutionReceipt | None = None,
) -> TriageRunResult:
    diag_raw = state.get("diagnosis")
    pending_raw = state.get("pending_action")
    receipt_raw = state.get("execution_receipt")
    ev_raw = state.get("collected_evidence", {})

    receipt = override_receipt
    if receipt is None and isinstance(receipt_raw, Mapping):
        receipt = ExecutionReceipt.model_validate(receipt_raw)

    status = "awaiting_approval" if interrupted else str(state.get("final_status", "inconclusive"))
    return TriageRunResult(
        thread_id=str(state.get("thread_id", "")),
        incident_id=str(state.get("incident_id", "")),
        status=status,
        interrupted=interrupted,
        hitl_payload=hitl_payload or state.get("hitl_payload"),
        diagnosis=(
            DiagnosisReport.model_validate(diag_raw) if isinstance(diag_raw, Mapping) else None
        ),
        pending_action=(
            ProposedAction.model_validate(pending_raw) if isinstance(pending_raw, Mapping) else None
        ),
        execution_receipt=receipt,
        budget=BudgetState.model_validate(state.get("budget", {})),
        redaction_summary=RedactionSummary.model_validate(state.get("redaction_summary", {})),
        collected_evidence={
            k: EvidenceItem.model_validate(v)
            for k, v in (ev_raw.items() if isinstance(ev_raw, Mapping) else ())
        },
        node_events=list(state.get("node_events", [])),
        audit_event_ids=list(state.get("audit_event_ids", [])),
        fault_events=list(state.get("fault_events", [])),
        stale_runbooks=list(state.get("stale_runbooks", [])),
        post_check_status=(
            dict(state["post_check_status"])
            if isinstance(state.get("post_check_status"), Mapping)
            else None
        ),
    )


class TriageRunner:
    """High-level runner backed strictly by ``SqliteSaver`` (never ``MemorySaver``)."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        runbook_store: RunbookStore,
        audit_repo: AuditRepository,
        llm: LLMProvider | None = None,
        blueprint: OrgBlueprintEvaluator | None = None,
        policy: ToolPolicyRegistry | None = None,
        checkpoint_path: Path | str | None = None,
        clock: Callable[[], datetime] | None = None,
        as_of: date | None = None,
        sleep_enabled: bool = False,
    ) -> None:
        cfg = settings if settings is not None else load_settings()
        self.settings = cfg
        self.runbook_store = runbook_store
        self.audit_repo = audit_repo
        self.llm: LLMProvider = llm if llm is not None else build_llm_provider(cfg)
        self.policy = policy if policy is not None else ToolPolicyRegistry()
        self.blueprint = (
            blueprint
            if blueprint is not None
            else OrgBlueprintEvaluator.from_yaml(cfg.policies_path)
        )
        self.clock = clock
        self.as_of = as_of
        self.sleep_enabled = sleep_enabled

        target_ckpt = checkpoint_path if checkpoint_path is not None else cfg.checkpoint_sqlite_path
        self._is_memory = str(target_ckpt) == ":memory:"
        self.checkpoint_path: Path | str = ":memory:" if self._is_memory else Path(target_ckpt)
        if not self._is_memory:
            Path(self.checkpoint_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._ckpt_conn = sqlite3.connect(str(self.checkpoint_path), check_same_thread=False)
        self._ckpt_conn.execute("PRAGMA journal_mode=WAL;")
        self._ckpt_conn.execute("PRAGMA busy_timeout=5000;")
        self.checkpointer = SqliteSaver(self._ckpt_conn)
        self.checkpointer.setup()

    def close(self) -> None:
        """Close the SQLite checkpointer connection."""
        with self._lock:
            self._ckpt_conn.close()

    def __enter__(self) -> TriageRunner:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def _build_deps(
        self,
        *,
        incident_id: str,
        thread_id: str,
        fault_profile: FaultProfile,
        enable_writes: bool,
        redactor: SessionRedactor,
    ) -> GraphDeps:
        telemetry_mw = MCPToolMiddleware(
            policy=self.policy,
            redactor=redactor,
            audit_repo=self.audit_repo,
            enable_writes=False,
            max_payload_bytes=self.settings.max_tool_payload_bytes,
            max_log_lines=self.settings.max_log_lines_per_call,
            tool_timeout_seconds=self.settings.tool_timeout_seconds,
            incident_id=incident_id,
            thread_id=thread_id,
            actor="agent-read",
        )
        telemetry = TelemetryRuntime(
            runbook_store=self.runbook_store,
            fault_simulator=FaultSimulator(fault_profile),
            middleware=telemetry_mw,
            settings=self.settings,
            as_of=self.as_of,
        )
        actions = ActionsRuntime(
            audit_repo=self.audit_repo,
            settings=self.settings,
            policy=self.policy,
            blueprint=self.blueprint,
            redactor=redactor,
            fixtures=telemetry.fixtures,
            enable_writes=enable_writes,
            incident_id=incident_id,
            thread_id=thread_id,
            clock=self.clock,
        )
        return GraphDeps(
            telemetry=telemetry,
            actions=actions,
            runbook_store=self.runbook_store,
            llm=self.llm,
            blueprint=self.blueprint,
            audit_repo=self.audit_repo,
            policy=self.policy,
            sleep_enabled=self.sleep_enabled,
            as_of=self.as_of,
            clock=self.clock,
        )

    def start_triage(
        self,
        incident: IncidentInput,
        *,
        thread_id: str | None = None,
        fault_profile: FaultProfile | None = None,
        enable_writes: bool | None = None,
        budget_limits: BudgetLimits | None = None,
        mode: Literal["replay", "live"] | None = None,
    ) -> TriageRunResult:
        """Redact input strictly BEFORE LangGraph entry, then execute triage run."""
        tid = thread_id or f"tr-{uuid.uuid4().hex[:12]}"
        fp = fault_profile if fault_profile is not None else FaultProfile()
        writes = self.settings.enable_writes if enable_writes is None else bool(enable_writes)
        limits = (
            budget_limits
            if budget_limits is not None
            else BudgetLimits(
                max_graph_steps=self.settings.max_graph_steps,
                max_tool_calls=self.settings.max_tool_calls,
                max_tokens_total=self.settings.max_tokens_total,
                max_cost_usd=self.settings.max_cost_usd,
                max_wall_seconds=self.settings.max_wall_seconds,
            )
        )
        run_mode: Literal["replay", "live"] = mode if mode is not None else self.settings.mode

        # CRITICAL: redact raw IncidentInput BEFORE entering LangGraph or SqliteSaver!
        raw_dump = incident.model_dump(mode="json")
        incident_raw_hash = hash_payload(raw_dump)
        redactor = SessionRedactor(
            session_id=incident.incident_id,
            enable_presidio_ner=self.settings.enable_presidio_ner,
        )
        redacted_incident, redaction_summary = redactor.redact_value(
            raw_dump, language=incident.language
        )

        initial_state: TriageState = {
            "thread_id": tid,
            "incident_id": incident.incident_id,
            "incident_raw_hash": incident_raw_hash,
            "incident_redacted": dict(redacted_incident),
            "redaction_summary": redaction_summary.model_dump(mode="json"),
            "mode": run_mode,
            "enable_writes": writes,
            "budget_limits": limits.model_dump(mode="json"),
            "budget": BudgetState().model_dump(mode="json"),
            "started_at_monotonic": time.monotonic(),
            "fault_profile": fp.model_dump(mode="json"),
            "collected_evidence": {},
            "missing_data": [],
            "tool_call_log": [],
            "fault_events": [],
            "read_round": 0,
            "needs_more_evidence": False,
            "audit_event_ids": [],
            "node_events": [],
            "llm_warnings": [],
        }

        deps = self._build_deps(
            incident_id=incident.incident_id,
            thread_id=tid,
            fault_profile=fp,
            enable_writes=writes,
            redactor=redactor,
        )
        compiled = build_triage_graph(deps, self.checkpointer)
        config: dict[str, Any] = {
            "configurable": {"thread_id": tid},
            "recursion_limit": limits.max_graph_steps * 2 + 4,
        }
        with self._lock:
            raw_result = compiled.invoke(initial_state, config=config)

        payload = _extract_interrupt_payload(raw_result)
        return _state_to_result(
            raw_result,
            interrupted=payload is not None,
            hitl_payload=payload,
        )

    def resume_triage(
        self,
        thread_id: str,
        decision: ApprovalDecision | Mapping[str, Any],
    ) -> TriageRunResult:
        """Resume an interrupted triage run with a validated ``ApprovalDecision``.

        Double-resume safe: if the thread has already completed execution, returns the
        existing state cleanly with ``execution_receipt.status == "deduplicated"`` when
        a receipt was previously executed — never triggering a second mutation.
        """
        validated = ApprovalDecision.model_validate(decision)
        probe_deps = self._build_deps(
            incident_id="probe",
            thread_id=thread_id,
            fault_profile=FaultProfile(),
            enable_writes=False,
            redactor=SessionRedactor(session_id="probe"),
        )
        probe_graph = build_triage_graph(probe_deps, self.checkpointer)
        config: dict[str, Any] = {"configurable": {"thread_id": thread_id}}

        with self._lock:
            snapshot = probe_graph.get_state(config)
        if not snapshot or not snapshot.values:
            raise KeyError(f"Unknown triage thread_id: {thread_id!r}")

        current_values: dict[str, Any] = dict(snapshot.values)
        # Double-resume guard: thread already finished and has no pending interrupt.
        if not getattr(snapshot, "interrupts", ()):
            existing_receipt_raw = current_values.get("execution_receipt")
            override_receipt: ExecutionReceipt | None = None
            if isinstance(existing_receipt_raw, Mapping):
                existing = ExecutionReceipt.model_validate(existing_receipt_raw)
                if existing.status == "executed":
                    override_receipt = existing.model_copy(update={"status": "deduplicated"})
                else:
                    override_receipt = existing
            return _state_to_result(
                current_values,
                interrupted=False,
                override_receipt=override_receipt,
            )

        limits = BudgetLimits.model_validate(current_values.get("budget_limits", {}))
        fp = FaultProfile.model_validate(current_values.get("fault_profile", {}))
        incident_id = str(current_values.get("incident_id", "INC-LOCAL"))
        enable_writes = bool(current_values.get("enable_writes", False))

        redactor = SessionRedactor(
            session_id=incident_id,
            enable_presidio_ner=self.settings.enable_presidio_ner,
        )
        # Redact ApprovalDecision BEFORE passing into Command(resume=...) / SqliteSaver.
        redacted_approver, approver_sum = redactor.redact_text(validated.approver)
        redacted_reason, reason_sum = redactor.redact_text(validated.reason)
        safe_decision = validated.model_copy(
            update={"approver": redacted_approver, "reason": redacted_reason}
        )
        if approver_sum.applied or reason_sum.applied:
            merged_counts = dict(approver_sum.entities)
            for key, count in reason_sum.entities.items():
                merged_counts[key] = merged_counts.get(key, 0) + count
            self.audit_repo.append_event(
                AuditEvent(
                    event_id=f"evt-{uuid.uuid4().hex[:16]}",
                    incident_id=incident_id,
                    thread_id=thread_id,
                    event_type="redaction_applied",
                    actor="system",
                    redaction_counts=merged_counts,
                    details={"source": "approval_decision"},
                )
            )
        deps = self._build_deps(
            incident_id=incident_id,
            thread_id=thread_id,
            fault_profile=fp,
            enable_writes=enable_writes,
            redactor=redactor,
        )
        compiled = build_triage_graph(deps, self.checkpointer)
        resume_config: dict[str, Any] = {
            "configurable": {"thread_id": thread_id},
            "recursion_limit": limits.max_graph_steps * 2 + 4,
        }
        with self._lock:
            raw_result = compiled.invoke(
                Command(resume=safe_decision.model_dump(mode="json")),
                config=resume_config,
            )

        payload = _extract_interrupt_payload(raw_result)
        return _state_to_result(
            raw_result,
            interrupted=payload is not None,
            hitl_payload=payload,
        )

    def get_snapshot_info(
        self, thread_id: str
    ) -> tuple[dict[str, Any], bool, dict[str, Any] | None] | None:
        """Return ``(values, interrupted, hitl_payload)`` for a persisted checkpoint."""
        probe_deps = self._build_deps(
            incident_id="probe",
            thread_id=thread_id,
            fault_profile=FaultProfile(),
            enable_writes=False,
            redactor=SessionRedactor(session_id="probe"),
        )
        compiled = build_triage_graph(probe_deps, self.checkpointer)
        with self._lock:
            snapshot = compiled.get_state({"configurable": {"thread_id": thread_id}})
        if not snapshot or not snapshot.values:
            return None
        values = dict(snapshot.values)
        interrupts = tuple(getattr(snapshot, "interrupts", ()) or ())
        interrupted = len(interrupts) > 0
        hitl_payload: dict[str, Any] | None = None
        if interrupts:
            first_val = getattr(interrupts[0], "value", interrupts[0])
            if isinstance(first_val, Mapping):
                hitl_payload = dict(first_val)
        elif isinstance(values.get("hitl_payload"), Mapping):
            hitl_payload = dict(values["hitl_payload"])
        return values, interrupted, hitl_payload

    def get_state(self, thread_id: str) -> dict[str, Any] | None:
        """Fetch the latest checkpointed state dictionary for ``thread_id``."""
        info = self.get_snapshot_info(thread_id)
        return info[0] if info is not None else None
