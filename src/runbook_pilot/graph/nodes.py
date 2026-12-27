"""LangGraph triage nodes implementing deterministic precheck, RAG, recovery,
citation post-validation, isolated HITL interrupt, idempotent execution, and post-check.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

import httpx
from langgraph.types import interrupt
from pydantic import ValidationError

from runbook_pilot.audit.repository import AuditRepository
from runbook_pilot.graph.llm import LLMProvider
from runbook_pilot.graph.recovery import execute_with_recovery
from runbook_pilot.graph.state import TriageState, make_node_event
from runbook_pilot.mcp_server.actions_server import ActionsRuntime
from runbook_pilot.mcp_server.fixtures import normalize_iso_timestamp
from runbook_pilot.mcp_server.telemetry_server import TelemetryRuntime
from runbook_pilot.rag.store import RunbookStore, format_stale_warning
from runbook_pilot.schemas import (
    EVIDENCE_REF_RE,
    SERVICE_NAME_RE,
    ApprovalDecision,
    AuditEvent,
    BudgetLimits,
    BudgetState,
    Claim,
    ConfidenceTier,
    DiagnosisReport,
    DiagnosisStatus,
    EvidenceItem,
    ExecutionReceipt,
    ProposedAction,
    ToolEnvelope,
)
from runbook_pilot.security.policy import (
    OrgBlueprintEvaluator,
    ToolPolicyRegistry,
    detect_injection_signals,
)
from runbook_pilot.security.redactor import hash_payload

_ERROR_CODE_RE = re.compile(
    r"\b(?:ERR_[A-Z0-9_]{2,}|SQLSTATE_[A-Z0-9_]{2,}|HTTP[_\s]?5\d\d|x509:\s*[A-Za-z0-9 ]+|"
    r"OOM command not allowed)\b",
    re.IGNORECASE,
)
_REF_SANITIZE_RE = re.compile(r"[^A-Za-z0-9_.:/#-]+")
_TELEMETRY_PREFIXES = ("LOG:", "METRIC:", "DEPLOY:", "STATUS:")


@dataclass(slots=True)
class GraphDeps:
    """Per-run dependencies injected into compiled LangGraph node functions."""

    telemetry: TelemetryRuntime
    actions: ActionsRuntime
    runbook_store: RunbookStore
    llm: LLMProvider
    blueprint: OrgBlueprintEvaluator
    audit_repo: AuditRepository
    policy: ToolPolicyRegistry
    sleep_enabled: bool = False
    as_of: date | None = None
    clock: Callable[[], datetime] | None = None


def _safe_ref(prefix: str, raw_suffix: str) -> str:
    cleaned = _REF_SANITIZE_RE.sub("_", raw_suffix.strip()).strip("_") or "item"
    candidate = f"{prefix}:{cleaned}"
    if EVIDENCE_REF_RE.match(candidate):
        return candidate
    return f"{prefix}:item"


def _compact_ts(raw_ts: str) -> str:
    try:
        dt = normalize_iso_timestamp(raw_ts)
        return dt.strftime("%Y%m%dT%H%M%SZ")
    except ValueError:
        return _REF_SANITIZE_RE.sub("", raw_ts)[:20] or "ts"


def _bump_budget(state: TriageState, *, add_tokens: int = 0, add_cost: float = 0.0) -> BudgetState:
    budget = BudgetState.model_validate(state.get("budget", {}))
    budget.steps_used += 1
    budget.tokens_used += add_tokens
    budget.cost_usd = round(budget.cost_usd + add_cost, 6)
    started = float(state.get("started_at_monotonic", time.monotonic()))
    budget.elapsed_seconds = round(max(0.0, time.monotonic() - started), 4)
    return budget


def _merge_redaction_summary(
    current: Mapping[str, Any],
    delta: Any,
) -> tuple[dict[str, Any], bool]:
    """Merge an MCP ToolEnvelope ``RedactionSummary`` into graph ``redaction_summary``."""
    entities: dict[str, int] = {
        str(k): int(v) for k, v in dict(current.get("entities", {})).items()
    }
    applied = bool(current.get("applied", False))
    ruleset_version = str(current.get("ruleset_version", "1.0"))
    changed = False
    delta_entities = getattr(delta, "entities", {}) or {}
    if getattr(delta, "applied", False) and delta_entities:
        for key, count in delta_entities.items():
            if int(count) > 0:
                entities[str(key)] = entities.get(str(key), 0) + int(count)
                changed = True
        if changed:
            applied = True
    return (
        {
            "applied": applied,
            "ruleset_version": ruleset_version,
            "entities": entities,
        },
        changed,
    )


def _append_audit(
    deps: GraphDeps,
    state: TriageState,
    *,
    event_type: Literal[
        "triage_started",
        "redaction_applied",
        "tool_called",
        "fault_recovered",
        "diagnosis_validated",
        "hitl_requested",
        "hitl_decided",
        "action_executed",
        "policy_blocked",
    ],
    actor: str = "system",
    tool_name: str | None = None,
    args_hash: str | None = None,
    idempotency_key: str | None = None,
    redaction_counts: dict[str, int] | None = None,
    details: dict[str, Any] | None = None,
) -> str:
    event_id = f"evt-{uuid.uuid4().hex[:16]}"
    deps.audit_repo.append_event(
        AuditEvent(
            event_id=event_id,
            incident_id=state.get("incident_id", "INC-LOCAL"),
            thread_id=state.get("thread_id", "thread-local"),
            event_type=event_type,
            actor=actor,
            tool_name=tool_name,
            args_hash=args_hash,
            idempotency_key=idempotency_key,
            redaction_counts=dict(redaction_counts or {}),
            details=dict(details or {}),
        )
    )
    return event_id


def _extract_evidence_from_envelope(
    tool_name: str,
    args: Mapping[str, Any],
    envelope: ToolEnvelope[Any],
) -> dict[str, dict[str, Any]]:
    items: dict[str, dict[str, Any]] = {}
    if not envelope.ok or not isinstance(envelope.data, Mapping):
        return items

    if tool_name == "search_logs":
        for entry in envelope.data.get("entries", []):
            if not isinstance(entry, dict) or not entry.get("log_id"):
                continue
            ref_id = _safe_ref("LOG", str(entry["log_id"]))
            ts = None
            if isinstance(entry.get("ts"), str):
                try:
                    ts = normalize_iso_timestamp(entry["ts"])
                except ValueError:
                    ts = None
            summary = f"[{entry.get('level', 'INFO')}] {entry.get('message', '')}"[:512]
            item = EvidenceItem(
                ref_id=ref_id,
                source="log",
                summary=summary or "log entry",
                timestamp=ts,
                metadata={
                    "level": entry.get("level"),
                    "service": entry.get("service"),
                    "trace_id": entry.get("trace_id"),
                    "deployment_id": entry.get("deployment_id"),
                },
            )
            items[ref_id] = item.model_dump(mode="json")

    elif tool_name == "get_log_context":
        for line in envelope.data.get("lines", []):
            if not isinstance(line, dict) or not line.get("log_id"):
                continue
            ref_id = _safe_ref("LOG", str(line["log_id"]))
            summary = f"[{line.get('level', 'INFO')}] {line.get('message', '')}"[:512]
            item = EvidenceItem(
                ref_id=ref_id,
                source="log",
                summary=summary or "log context line",
                metadata={"level": line.get("level"), "anchor": envelope.data.get("anchor_log_id")},
            )
            items[ref_id] = item.model_dump(mode="json")

    elif tool_name == "query_metrics":
        points = envelope.data.get("points", [])
        metric = str(envelope.data.get("metric") or args.get("metric") or "metric")
        anomaly = bool(envelope.data.get("anomaly_detected", False))
        baseline = envelope.data.get("baseline_p95")
        if isinstance(points, list) and points:
            peak_pt = max(
                (p for p in points if isinstance(p, dict)),
                key=lambda p: float(p.get("value", 0.0)),
            )
            ts_tag = _compact_ts(str(peak_pt.get("ts", "peak")))
            ref_id = _safe_ref("METRIC", f"{metric}:{ts_tag}")
            item = EvidenceItem(
                ref_id=ref_id,
                source="metric",
                summary=(
                    f"{metric} peak={peak_pt.get('value')} baseline_p95={baseline} "
                    f"anomaly={anomaly}"
                ),
                metadata={
                    "metric": metric,
                    "peak_value": peak_pt.get("value"),
                    "baseline_p95": baseline,
                    "anomaly_detected": anomaly,
                    "point_count": len(points),
                },
            )
            items[ref_id] = item.model_dump(mode="json")

    elif tool_name == "get_recent_deployments":
        for dep in envelope.data.get("deployments", []):
            if not isinstance(dep, dict) or not dep.get("deploy_id"):
                continue
            ref_id = _safe_ref("DEPLOY", str(dep["deploy_id"]))
            ts = None
            if isinstance(dep.get("ts"), str):
                try:
                    ts = normalize_iso_timestamp(dep["ts"])
                except ValueError:
                    ts = None
            summary = (
                f"{dep.get('version', '?')} flags={dep.get('changed_flags', [])}: "
                f"{dep.get('summary', '')}"
            )[:512]
            item = EvidenceItem(
                ref_id=ref_id,
                source="deploy",
                summary=summary or "deployment",
                timestamp=ts,
                metadata={
                    "deploy_id": dep.get("deploy_id"),
                    "version": dep.get("version"),
                    "rollback_target": dep.get("rollback_target"),
                    "changed_flags": dep.get("changed_flags", []),
                },
            )
            items[ref_id] = item.model_dump(mode="json")

    elif tool_name == "get_service_status":
        service = str(envelope.data.get("service") or args.get("service") or "svc")
        ref_id = _safe_ref("STATUS", service)
        replicas_ready = envelope.data.get("replicas_ready")
        replicas_desired = envelope.data.get("replicas_desired")
        summary = (
            f"{service} health={envelope.data.get('health')} "
            f"replicas={replicas_ready}/{replicas_desired} "
            f"open_breakers={envelope.data.get('open_circuit_breakers', [])}"
        )[:512]
        item = EvidenceItem(
            ref_id=ref_id,
            source="status",
            summary=summary,
            metadata=dict(envelope.data),
        )
        items[ref_id] = item.model_dump(mode="json")

    return items


def _dispatch_read_tool(
    telemetry: TelemetryRuntime,
    tool_name: str,
    args: Mapping[str, Any],
) -> ToolEnvelope[Any]:
    if tool_name == "search_logs":
        return telemetry.search_logs(
            service=str(args["service"]),
            start_iso=str(args["start_iso"]),
            end_iso=str(args["end_iso"]),
            severity=args.get("severity"),
            query=args.get("query"),
            limit=int(args.get("limit", 25)),
            cursor=args.get("cursor"),
        )
    if tool_name == "get_log_context":
        return telemetry.get_log_context(
            log_id=str(args["log_id"]),
            before=int(args.get("before", 5)),
            after=int(args.get("after", 5)),
        )
    if tool_name == "query_metrics":
        return telemetry.query_metrics(
            service=str(args["service"]),
            metric=str(args["metric"]),
            start_iso=str(args["start_iso"]),
            end_iso=str(args["end_iso"]),
            step_sec=int(args.get("step_sec", 60)),
        )
    if tool_name == "get_service_status":
        return telemetry.get_service_status(service=str(args["service"]))
    if tool_name == "get_recent_deployments":
        return telemetry.get_recent_deployments(
            service=str(args["service"]),
            window_minutes=int(args.get("window_minutes", 180)),
        )
    return ToolEnvelope(
        ok=False,
        tool=tool_name,
        error_code="POLICY_DENIED",
        warnings=[f"Disallowed read tool in read loop: {tool_name!r}"],
    )


def build_nodes(deps: GraphDeps) -> dict[str, Callable[[TriageState], dict[str, Any]]]:
    """Create all LangGraph node callables bound to ``deps``."""

    def ingest_and_redact(state: TriageState) -> dict[str, Any]:
        budget = _bump_budget(state)
        redaction = state.get("redaction_summary", {})
        audit_ids = list(state.get("audit_event_ids", []))
        events = list(state.get("node_events", []))

        events.append(
            make_node_event(
                state,
                "run_started",
                node="ingest_and_redact",
                payload={
                    "mode": state.get("mode", "replay"),
                    "enable_writes": state.get("enable_writes", False),
                    "budget_limits": state.get("budget_limits", {}),
                    "fault_profile": state.get("fault_profile", {}),
                },
            )
        )
        audit_ids.append(
            _append_audit(
                deps,
                state,
                event_type="triage_started",
                details={
                    "incident_raw_hash": state.get("incident_raw_hash", ""),
                    "mode": state.get("mode", "replay"),
                    "enable_writes": state.get("enable_writes", False),
                },
            )
        )
        if redaction.get("applied"):
            entities = dict(redaction.get("entities", {}))
            audit_ids.append(
                _append_audit(
                    deps,
                    state,
                    event_type="redaction_applied",
                    redaction_counts=entities,
                    details={"ruleset_version": redaction.get("ruleset_version", "1.0")},
                )
            )
            events.append(
                make_node_event(
                    {**state, "node_events": events},
                    "redaction_applied",
                    node="ingest_and_redact",
                    payload={"summary": redaction},
                )
            )

        events.append(
            make_node_event(
                {**state, "node_events": events},
                "node_completed",
                node="ingest_and_redact",
                payload={"budget": budget.model_dump(mode="json"), "summary": "redacted"},
            )
        )
        return {
            "budget": budget.model_dump(mode="json"),
            "audit_event_ids": audit_ids,
            "node_events": events,
        }

    def deterministic_precheck(state: TriageState) -> dict[str, Any]:
        budget = _bump_budget(state)
        limits = BudgetLimits.model_validate(state.get("budget_limits", {}))
        incident = state.get("incident_redacted", {})
        service = str(incident.get("service", "checkout-api"))
        combined_text = f"{incident.get('title', '')}\n{incident.get('description', '')}"
        error_codes = sorted({m.group(0) for m in _ERROR_CODE_RE.finditer(combined_text)})
        injection_signals = detect_injection_signals(combined_text)

        ref_utc = deps.telemetry.fixtures.reference_utc
        try:
            reported_dt = normalize_iso_timestamp(
                str(incident.get("reported_at", ref_utc.isoformat())),
                reference_utc=ref_utc,
            )
        except ValueError:
            reported_dt = ref_utc
        window_minutes = int(incident.get("window_minutes", 60))
        # Include a generous pre-report buffer (min 180m) so leading deploys/errors are captured.
        lookback_minutes = max(window_minutes, 180)
        window_start_dt = reported_dt - timedelta(minutes=lookback_minutes)
        window_end_dt = max(reported_dt, ref_utc)

        evidence = dict(state.get("collected_evidence", {}))
        missing_data = list(state.get("missing_data", []))
        tool_log = list(state.get("tool_call_log", []))
        fault_events = list(state.get("fault_events", []))
        events = list(state.get("node_events", []))
        redaction_summary: dict[str, Any] = dict(state.get("redaction_summary", {}))
        redaction_changed = False

        recent_deploys: list[dict[str, Any]] = []
        spike_detected = False

        # Precheck 1: recent deployments (zero LLM tokens)
        dep_args: dict[str, Any] = {"service": service, "window_minutes": lookback_minutes}
        dep_env, dep_faults, dep_missing, dep_attempts = execute_with_recovery(
            "get_recent_deployments",
            dep_args,
            lambda a: _dispatch_read_tool(deps.telemetry, "get_recent_deployments", a),
            budget=budget,
            limits=limits,
            sleep_enabled=deps.sleep_enabled,
            window_start_dt=window_start_dt,
            window_end_dt=window_end_dt,
            reference_utc=ref_utc,
        )
        tool_log.append(
            {
                "tool": "get_recent_deployments",
                "args": dep_args,
                "attempt": dep_attempts,
                "ok": dep_env.ok,
                "phase": "precheck",
            }
        )
        fault_events.extend(dep_faults)
        missing_data.extend(dep_missing)
        if dep_env.ok and isinstance(dep_env.data, Mapping):
            recent_deploys = list(dep_env.data.get("deployments", []))
        dep_ev = _extract_evidence_from_envelope("get_recent_deployments", dep_args, dep_env)
        evidence.update(dep_ev)
        redaction_summary, ch = _merge_redaction_summary(redaction_summary, dep_env.redaction)
        redaction_changed = redaction_changed or ch

        # Precheck 2: baseline 5xx metric check (zero LLM tokens)
        metric_args: dict[str, Any] = {
            "service": service,
            "metric": "error_rate_5xx",
            "start_iso": window_start_dt.isoformat(),
            "end_iso": window_end_dt.isoformat(),
            "step_sec": 60,
        }
        met_env, met_faults, met_missing, met_attempts = execute_with_recovery(
            "query_metrics",
            metric_args,
            lambda a: _dispatch_read_tool(deps.telemetry, "query_metrics", a),
            budget=budget,
            limits=limits,
            sleep_enabled=deps.sleep_enabled,
            window_start_dt=window_start_dt,
            window_end_dt=window_end_dt,
            reference_utc=ref_utc,
        )
        tool_log.append(
            {
                "tool": "query_metrics",
                "args": metric_args,
                "attempt": met_attempts,
                "ok": met_env.ok,
                "phase": "precheck",
            }
        )
        fault_events.extend(met_faults)
        missing_data.extend(met_missing)
        if met_env.ok and isinstance(met_env.data, Mapping):
            spike_detected = bool(met_env.data.get("anomaly_detected", False))
        met_ev = _extract_evidence_from_envelope("query_metrics", metric_args, met_env)
        evidence.update(met_ev)
        redaction_summary, ch = _merge_redaction_summary(redaction_summary, met_env.redaction)
        redaction_changed = redaction_changed or ch

        precheck_facts = {
            "error_codes": error_codes,
            "spike_detected": spike_detected,
            "recent_deploys": recent_deploys,
            "window_start_iso": window_start_dt.isoformat(),
            "window_end_iso": window_end_dt.isoformat(),
            "injection_signals": injection_signals,
        }

        if dep_ev or met_ev:
            events.append(
                make_node_event(
                    {**state, "node_events": events},
                    "evidence_added",
                    node="deterministic_precheck",
                    payload={"items": list({**dep_ev, **met_ev}.values())},
                )
            )
        for fe in [*dep_faults, *met_faults]:
            events.append(
                make_node_event(
                    {**state, "node_events": events},
                    "fault_recovered",
                    node="deterministic_precheck",
                    payload=fe,
                )
            )
        if redaction_changed:
            events.append(
                make_node_event(
                    {**state, "node_events": events},
                    "redaction_applied",
                    node="deterministic_precheck",
                    payload={"summary": redaction_summary},
                )
            )
        events.append(
            make_node_event(
                {**state, "node_events": events},
                "node_completed",
                node="deterministic_precheck",
                payload={
                    "budget": budget.model_dump(mode="json"),
                    "summary": f"codes={error_codes} deploys={len(recent_deploys)}",
                },
            )
        )
        return {
            "budget": budget.model_dump(mode="json"),
            "precheck_facts": precheck_facts,
            "redaction_summary": redaction_summary,
            "collected_evidence": evidence,
            "missing_data": missing_data,
            "tool_call_log": tool_log,
            "fault_events": fault_events,
            "node_events": events,
        }

    def retrieve_runbooks(state: TriageState) -> dict[str, Any]:
        budget = _bump_budget(state)
        incident = state.get("incident_redacted", {})
        service = str(incident.get("service", ""))
        precheck = state.get("precheck_facts", {})
        codes = " ".join(str(c) for c in precheck.get("error_codes", []))
        query = f"{incident.get('title', '')} {codes} {incident.get('description', '')}"[:500]
        as_of = deps.as_of or deps.telemetry.fixtures.reference_utc.date()

        chunks = deps.runbook_store.search(query, service=service or None, top_k=4, as_of=as_of)
        if not chunks and service:
            chunks = deps.runbook_store.search(query, service=None, top_k=3, as_of=as_of)

        evidence = dict(state.get("collected_evidence", {}))
        rb_items: dict[str, dict[str, Any]] = {}
        stale_warnings: list[str] = []
        serialized_chunks: list[dict[str, Any]] = []

        for chunk in chunks:
            serialized_chunks.append(chunk.model_dump(mode="json"))
            badge = format_stale_warning(chunk)
            if badge:
                stale_warnings.append(f"{chunk.rb_ref}: {badge}")
            ref_id = _safe_ref("RB", chunk.rb_ref)
            summary = f"{chunk.title} [{chunk.section}]"
            if badge:
                summary = f"{summary} {badge}"
            item = EvidenceItem(
                ref_id=ref_id,
                source="runbook",
                summary=summary[:512],
                metadata={
                    "runbook_id": chunk.runbook_id,
                    "is_stale": chunk.is_stale,
                    "age_days": chunk.age_days,
                    "owner": chunk.owner,
                },
            ).model_dump(mode="json")
            rb_items[ref_id] = item
            evidence[ref_id] = item

        events = list(state.get("node_events", []))
        events.append(
            make_node_event(
                {**state, "node_events": events},
                "runbook_retrieved",
                node="retrieve_runbooks",
                payload={"chunks": serialized_chunks},
            )
        )
        if rb_items:
            events.append(
                make_node_event(
                    {**state, "node_events": events},
                    "evidence_added",
                    node="retrieve_runbooks",
                    payload={"items": list(rb_items.values())},
                )
            )
        events.append(
            make_node_event(
                {**state, "node_events": events},
                "node_completed",
                node="retrieve_runbooks",
                payload={
                    "budget": budget.model_dump(mode="json"),
                    "summary": f"chunks={len(serialized_chunks)} stale={len(stale_warnings)}",
                },
            )
        )
        return {
            "budget": budget.model_dump(mode="json"),
            "retrieved_runbooks": serialized_chunks,
            "stale_runbooks": stale_warnings,
            "collected_evidence": evidence,
            "node_events": events,
        }

    def plan_queries(state: TriageState) -> dict[str, Any]:
        limits = BudgetLimits.model_validate(state.get("budget_limits", {}))
        budget = BudgetState.model_validate(state.get("budget", {}))
        events = list(state.get("node_events", []))
        audit_ids = list(state.get("audit_event_ids", []))
        llm_warnings = list(state.get("llm_warnings", []))

        exceeded = budget.check_exceeded(limits)
        if exceeded is not None:
            budget.exhausted_reason = exceeded
            budget.steps_used += 1
            events.append(
                make_node_event(
                    {**state, "node_events": events},
                    "node_completed",
                    node="plan_queries",
                    payload={"budget": budget.model_dump(mode="json"), "summary": exceeded},
                )
            )
            return {
                "budget": budget.model_dump(mode="json"),
                "planned_queries": [],
                "node_events": events,
            }

        missing_data = list(state.get("missing_data", []))
        try:
            plan = deps.llm.plan_queries(
                incident=state.get("incident_redacted", {}),
                precheck_facts=state.get("precheck_facts", {}),
                runbooks=state.get("retrieved_runbooks", []),
                collected_evidence=state.get("collected_evidence", {}),
                read_round=int(state.get("read_round", 0)),
                missing_data=missing_data,
            )
        except (ValidationError, ValueError, httpx.HTTPError) as exc:
            err_msg = f"LLM query planning failed ({type(exc).__name__}); skipping extra reads"
            llm_warnings.append(err_msg)
            missing_data.append(err_msg)
            budget = _bump_budget(state)
            events.append(
                make_node_event(
                    {**state, "node_events": events},
                    "node_completed",
                    node="plan_queries",
                    payload={"budget": budget.model_dump(mode="json"), "summary": err_msg},
                )
            )
            return {
                "budget": budget.model_dump(mode="json"),
                "planned_queries": [],
                "missing_data": missing_data,
                "llm_warnings": llm_warnings,
                "node_events": events,
            }
        budget = _bump_budget(state, add_tokens=plan.tokens_used, add_cost=plan.cost_usd)
        llm_warnings.extend(plan.warnings)

        already_called = {
            (
                str(entry.get("tool")),
                json.dumps(entry.get("args", {}), sort_keys=True, default=str),
            )
            for entry in state.get("tool_call_log", [])
        }
        accepted_calls: list[dict[str, Any]] = []
        for call in plan.calls:
            # Zero-trust enforcement: LLM planner may ONLY emit registered read-only tools.
            if deps.policy.classify(call.tool) != "read":
                audit_ids.append(
                    _append_audit(
                        deps,
                        state,
                        event_type="policy_blocked",
                        tool_name=call.tool,
                        args_hash=hash_payload(call.args),
                        details={"reason": "Non-read tool rejected during query planning"},
                    )
                )
                continue
            sig = (call.tool, json.dumps(call.args, sort_keys=True, default=str))
            if sig in already_called:
                continue
            accepted_calls.append({"tool": call.tool, "args": dict(call.args)})

        events.append(
            make_node_event(
                {**state, "node_events": events},
                "node_completed",
                node="plan_queries",
                payload={
                    "budget": budget.model_dump(mode="json"),
                    "summary": f"planned={len(accepted_calls)}",
                },
            )
        )
        return {
            "budget": budget.model_dump(mode="json"),
            "planned_queries": accepted_calls,
            "audit_event_ids": audit_ids,
            "llm_warnings": llm_warnings,
            "node_events": events,
        }

    def execute_mcp_reads(state: TriageState) -> dict[str, Any]:
        budget = _bump_budget(state)
        limits = BudgetLimits.model_validate(state.get("budget_limits", {}))
        evidence = dict(state.get("collected_evidence", {}))
        missing_data = list(state.get("missing_data", []))
        tool_log = list(state.get("tool_call_log", []))
        fault_events = list(state.get("fault_events", []))
        events = list(state.get("node_events", []))
        redaction_summary: dict[str, Any] = dict(state.get("redaction_summary", {}))
        redaction_changed = False
        precheck = state.get("precheck_facts", {})
        ref_utc = deps.telemetry.fixtures.reference_utc

        win_start: datetime | None = None
        win_end: datetime | None = None
        try:
            if precheck.get("window_start_iso"):
                win_start = normalize_iso_timestamp(
                    str(precheck["window_start_iso"]), reference_utc=ref_utc
                )
            if precheck.get("window_end_iso"):
                win_end = normalize_iso_timestamp(
                    str(precheck["window_end_iso"]), reference_utc=ref_utc
                )
        except ValueError:
            win_start, win_end = None, None

        new_evidence_items: list[dict[str, Any]] = []
        for planned in state.get("planned_queries", []):
            tool_name = str(planned.get("tool", ""))
            args = dict(planned.get("args", {}))
            if deps.policy.classify(tool_name) != "read":
                continue

            def _invoke_read(
                call_args: dict[str, Any],
                *,
                _tn: str = tool_name,
            ) -> ToolEnvelope[Any]:
                return _dispatch_read_tool(deps.telemetry, _tn, call_args)

            started = time.monotonic()
            env, fe_list, m_notes, attempts = execute_with_recovery(
                tool_name,
                args,
                _invoke_read,
                budget=budget,
                limits=limits,
                sleep_enabled=deps.sleep_enabled,
                window_start_dt=win_start,
                window_end_dt=win_end,
                reference_utc=ref_utc,
            )
            dur_ms = round((time.monotonic() - started) * 1000.0, 2)
            tool_log.append(
                {
                    "tool": tool_name,
                    "args": args,
                    "attempt": attempts,
                    "ok": env.ok,
                    "fault_injected": str(env.fault_injected) if env.fault_injected else None,
                    "phase": "read_loop",
                }
            )
            events.append(
                make_node_event(
                    {**state, "node_events": events},
                    "tool_called",
                    node="execute_mcp_reads",
                    payload={
                        "call_id": f"{tool_name}-{len(tool_log)}",
                        "attempt": attempts,
                        "envelope": env.model_dump(mode="json"),
                        "duration_ms": dur_ms,
                    },
                )
            )
            for fe in fe_list:
                fault_events.append(fe)
                events.append(
                    make_node_event(
                        {**state, "node_events": events},
                        "fault_recovered",
                        node="execute_mcp_reads",
                        payload=fe,
                    )
                )
            for note in m_notes:
                if note not in missing_data:
                    missing_data.append(note)

            extracted = _extract_evidence_from_envelope(tool_name, args, env)
            for ref_id, item in extracted.items():
                if ref_id not in evidence:
                    new_evidence_items.append(item)
                evidence[ref_id] = item
            redaction_summary, ch = _merge_redaction_summary(redaction_summary, env.redaction)
            redaction_changed = redaction_changed or ch

        if redaction_changed:
            events.append(
                make_node_event(
                    {**state, "node_events": events},
                    "redaction_applied",
                    node="execute_mcp_reads",
                    payload={"summary": redaction_summary},
                )
            )
        if new_evidence_items:
            events.append(
                make_node_event(
                    {**state, "node_events": events},
                    "evidence_added",
                    node="execute_mcp_reads",
                    payload={"items": new_evidence_items},
                )
            )

        read_round = int(state.get("read_round", 0)) + 1
        events.append(
            make_node_event(
                {**state, "node_events": events},
                "node_completed",
                node="execute_mcp_reads",
                payload={
                    "budget": budget.model_dump(mode="json"),
                    "summary": f"round={read_round} new_evidence={len(new_evidence_items)}",
                },
            )
        )
        return {
            "budget": budget.model_dump(mode="json"),
            "redaction_summary": redaction_summary,
            "collected_evidence": evidence,
            "missing_data": missing_data,
            "tool_call_log": tool_log,
            "fault_events": fault_events,
            "read_round": read_round,
            "node_events": events,
        }

    def evaluate_evidence_and_budget(state: TriageState) -> dict[str, Any]:
        budget = _bump_budget(state)
        limits = BudgetLimits.model_validate(state.get("budget_limits", {}))
        exceeded = budget.check_exceeded(limits)
        if exceeded is not None:
            budget.exhausted_reason = exceeded

        read_round = int(state.get("read_round", 0))
        evidence = state.get("collected_evidence", {})
        has_error_log = any(
            item.get("source") == "log"
            and str(item.get("metadata", {}).get("level", "")).upper() == "ERROR"
            for item in evidence.values()
        )
        needs_more = False
        if (
            exceeded is None
            and read_round < 2
            and has_error_log
            and not any(c.get("tool") == "get_log_context" for c in state.get("tool_call_log", []))
        ):
            needs_more = True

        events = list(state.get("node_events", []))
        events.append(
            make_node_event(
                {**state, "node_events": events},
                "node_completed",
                node="evaluate_evidence_and_budget",
                payload={
                    "budget": budget.model_dump(mode="json"),
                    "summary": f"needs_more={needs_more} exhausted={budget.exhausted_reason}",
                },
            )
        )
        return {
            "budget": budget.model_dump(mode="json"),
            "needs_more_evidence": needs_more,
            "node_events": events,
        }

    def synthesize_diagnosis(state: TriageState) -> dict[str, Any]:
        budget_before = BudgetState.model_validate(state.get("budget", {}))
        missing_data = list(state.get("missing_data", []))
        llm_warnings = list(state.get("llm_warnings", []))
        events = list(state.get("node_events", []))
        try:
            synth = deps.llm.synthesize_diagnosis(
                incident=state.get("incident_redacted", {}),
                precheck_facts=state.get("precheck_facts", {}),
                runbooks=state.get("retrieved_runbooks", []),
                collected_evidence=state.get("collected_evidence", {}),
                missing_data=missing_data,
                stale_runbooks=list(state.get("stale_runbooks", [])),
                budget_exhausted=budget_before.exhausted_reason is not None,
            )
        except (ValidationError, ValueError, httpx.HTTPError) as exc:
            err_msg = (
                f"LLM diagnosis synthesis failed ({type(exc).__name__}); "
                "falling back to inconclusive"
            )
            llm_warnings.append(err_msg)
            missing_data.append(err_msg)
            budget = _bump_budget(state)
            events.append(
                make_node_event(
                    {**state, "node_events": events},
                    "node_completed",
                    node="synthesize_diagnosis",
                    payload={"budget": budget.model_dump(mode="json"), "summary": err_msg},
                )
            )
            return {
                "budget": budget.model_dump(mode="json"),
                "diagnosis_draft": None,
                "missing_data": missing_data,
                "llm_warnings": llm_warnings,
                "node_events": events,
            }
        budget = _bump_budget(state, add_tokens=synth.tokens_used, add_cost=synth.cost_usd)
        llm_warnings.extend(synth.warnings)
        events.append(
            make_node_event(
                {**state, "node_events": events},
                "node_completed",
                node="synthesize_diagnosis",
                payload={
                    "budget": budget.model_dump(mode="json"),
                    "summary": f"draft_status={synth.report.status.value}",
                },
            )
        )
        return {
            "budget": budget.model_dump(mode="json"),
            "diagnosis_draft": synth.report.model_dump(mode="json"),
            "llm_warnings": llm_warnings,
            "node_events": events,
        }

    def validate_citations_and_claims(state: TriageState) -> dict[str, Any]:
        budget = _bump_budget(state)
        evidence = state.get("collected_evidence", {})
        valid_ids = set(evidence.keys())
        stale_runbooks = list(state.get("stale_runbooks", []))
        missing_data = list(state.get("missing_data", []))
        incident_id = state.get("incident_id", "INC-LOCAL")
        audit_ids = list(state.get("audit_event_ids", []))
        events = list(state.get("node_events", []))

        draft_raw = state.get("diagnosis_draft")
        stripped_citations: list[str] = []
        verified_claims: list[Claim] = []
        draft_report: DiagnosisReport | None = None
        if isinstance(draft_raw, Mapping):
            try:
                draft_report = DiagnosisReport.model_validate(draft_raw)
            except ValueError:
                draft_report = None

        if draft_report is None:
            missing_data.append("Diagnosis draft failed strict schema validation")
            final_report = DiagnosisReport(
                incident_id=incident_id,
                status=DiagnosisStatus.INCONCLUSIVE,
                confidence=ConfidenceTier.LOW,
                root_cause_summary="Unable to validate diagnosis draft; returning inconclusive.",
                claims=[],
                missing_data=missing_data,
                stale_runbooks_detected=stale_runbooks,
                invalid_citations_stripped=[],
            )
        else:
            for claim in draft_report.claims:
                kept_refs: list[str] = []
                for ref in claim.evidence_refs:
                    if ref in valid_ids:
                        kept_refs.append(ref)
                    else:
                        stripped_citations.append(ref)
                if kept_refs:
                    verified_claims.append(
                        Claim(
                            statement=claim.statement,
                            evidence_refs=kept_refs,
                            verified=True,
                        )
                    )

            has_telemetry_citation = any(
                ref.startswith(_TELEMETRY_PREFIXES)
                for c in verified_claims
                for ref in c.evidence_refs
            )
            if not verified_claims or (
                draft_report.status == DiagnosisStatus.DIAGNOSED and not has_telemetry_citation
            ):
                downgrade_missing = list(dict.fromkeys([*missing_data, *draft_report.missing_data]))
                if stripped_citations:
                    downgrade_missing.append(
                        f"Stripped invalid citations: {', '.join(stripped_citations)}"
                    )
                if not downgrade_missing:
                    downgrade_missing.append("No verified telemetry evidence citations available")
                final_report = DiagnosisReport(
                    incident_id=incident_id,
                    status=DiagnosisStatus.INCONCLUSIVE,
                    confidence=ConfidenceTier.LOW,
                    root_cause_component=None,
                    root_cause_summary=(
                        "Evidence validation could not verify cited telemetry; "
                        "downgraded to inconclusive."
                    ),
                    claims=[],
                    missing_data=downgrade_missing,
                    stale_runbooks_detected=list(
                        dict.fromkeys([*stale_runbooks, *draft_report.stale_runbooks_detected])
                    ),
                    recommended_steps=[
                        "Inspect missing telemetry sources manually before any action.",
                    ],
                    proposed_action=None,
                    escalation_target=draft_report.escalation_target,
                    invalid_citations_stripped=stripped_citations,
                )
            else:
                # Re-validate proposed_action deterministically (never trust LLM metadata).
                validated_action: ProposedAction | None = None
                if draft_report.proposed_action is not None:
                    pa = draft_report.proposed_action
                    valid_pa_refs = [ref for ref in pa.evidence_refs if ref in valid_ids]
                    stripped_citations.extend(
                        ref for ref in pa.evidence_refs if ref not in valid_ids
                    )
                    if not SERVICE_NAME_RE.match(pa.service):
                        audit_ids.append(
                            _append_audit(
                                deps,
                                state,
                                event_type="policy_blocked",
                                tool_name=pa.tool_name,
                                args_hash=hash_payload(pa.args),
                                details={
                                    "reason": "ProposedAction rejected due to invalid service name"
                                },
                            )
                        )
                        missing_data.append(
                            "Proposed action dropped: invalid service identifier"
                        )
                    elif pa.evidence_refs and not valid_pa_refs:
                        audit_ids.append(
                            _append_audit(
                                deps,
                                state,
                                event_type="policy_blocked",
                                tool_name=pa.tool_name,
                                args_hash=hash_payload(pa.args),
                                details={
                                    "reason": (
                                        "ProposedAction rejected: all cited evidence_refs invalid"
                                    )
                                },
                            )
                        )
                        missing_data.append(
                            "Proposed action dropped: no valid evidence citations remained"
                        )
                    else:
                        at_utc = deps.clock() if deps.clock is not None else None
                        violations = deps.blueprint.evaluate(
                            pa.service, pa.tool_name, at_utc=at_utc
                        )
                        status_fix = deps.telemetry.fixtures.statuses.get(pa.service)
                        replicas = status_fix.replicas_desired if status_fix is not None else 1
                        blast = deps.blueprint.estimate_blast_radius(
                            pa.service, pa.tool_name, replicas_desired=replicas
                        )
                        idem_key = ProposedAction.build_idempotency_key(
                            incident_id, pa.tool_name, pa.args
                        )
                        preview = f"[DRY-RUN] {pa.tool_name} on '{pa.service}': {pa.reason}"
                        validated_action = ProposedAction(
                            tool_name=pa.tool_name,
                            service=pa.service,
                            args=dict(pa.args),
                            reason=pa.reason,
                            blast_radius=blast,
                            dry_run_preview=preview,
                            blueprint_violations=violations,
                            evidence_refs=valid_pa_refs,
                            idempotency_key=idem_key,
                        )

                next_status = draft_report.status
                next_confidence = draft_report.confidence
                if stripped_citations and next_status == DiagnosisStatus.DIAGNOSED:
                    next_status = DiagnosisStatus.PARTIAL
                    if next_confidence == ConfidenceTier.HIGH:
                        next_confidence = ConfidenceTier.MEDIUM

                final_report = DiagnosisReport(
                    incident_id=incident_id,
                    status=next_status,
                    confidence=next_confidence,
                    root_cause_component=draft_report.root_cause_component,
                    root_cause_summary=draft_report.root_cause_summary,
                    claims=verified_claims,
                    missing_data=list(dict.fromkeys([*missing_data, *draft_report.missing_data])),
                    stale_runbooks_detected=list(
                        dict.fromkeys([*stale_runbooks, *draft_report.stale_runbooks_detected])
                    ),
                    recommended_steps=list(draft_report.recommended_steps),
                    proposed_action=validated_action,
                    escalation_target=draft_report.escalation_target,
                    invalid_citations_stripped=stripped_citations,
                )

        pending_action_dump = (
            final_report.proposed_action.model_dump(mode="json")
            if final_report.proposed_action is not None
            else None
        )
        audit_ids.append(
            _append_audit(
                deps,
                state,
                event_type="diagnosis_validated",
                details={
                    "status": final_report.status.value,
                    "confidence": final_report.confidence.value,
                    "verified_claims": len(final_report.claims),
                    "invalid_citations_stripped": len(stripped_citations),
                    "has_proposed_action": pending_action_dump is not None,
                },
            )
        )

        # Log hitl_requested HERE (before entering hitl_gate_interrupt) so LangGraph resume replay
        # never duplicates audit events inside the interrupted node!
        if (
            final_report.status != DiagnosisStatus.INCONCLUSIVE
            and final_report.proposed_action is not None
            and state.get("enable_writes", False)
        ):
            pa = final_report.proposed_action
            audit_ids.append(
                _append_audit(
                    deps,
                    state,
                    event_type="hitl_requested",
                    tool_name=pa.tool_name,
                    args_hash=hash_payload(pa.args),
                    idempotency_key=pa.idempotency_key,
                    details={
                        "blast_radius": pa.blast_radius.value,
                        "blueprint_violations": pa.blueprint_violations,
                    },
                )
            )

        events.append(
            make_node_event(
                {**state, "node_events": events},
                "diagnosis_ready",
                node="validate_citations_and_claims",
                payload={"report": final_report.model_dump(mode="json")},
            )
        )
        events.append(
            make_node_event(
                {**state, "node_events": events},
                "node_completed",
                node="validate_citations_and_claims",
                payload={
                    "budget": budget.model_dump(mode="json"),
                    "summary": (
                        f"status={final_report.status.value} "
                        f"stripped={len(stripped_citations)}"
                    ),
                },
            )
        )
        return {
            "budget": budget.model_dump(mode="json"),
            "diagnosis": final_report.model_dump(mode="json"),
            "pending_action": pending_action_dump,
            "final_status": final_report.status.value,
            "audit_event_ids": audit_ids,
            "node_events": events,
        }

    def hitl_gate_interrupt(state: TriageState) -> dict[str, Any]:
        """Pure interrupt gate: executes ZERO mutations or audit writes before ``interrupt()``."""
        pending_raw = state.get("pending_action")
        if not isinstance(pending_raw, Mapping):
            return {"final_status": state.get("final_status", "diagnosed")}
        pending = ProposedAction.model_validate(pending_raw)
        expires_at = (datetime.now(UTC) + timedelta(minutes=30)).isoformat()
        hitl_payload: dict[str, Any] = {
            "pending_action": pending.model_dump(mode="json"),
            "blast_radius": pending.blast_radius.value,
            "blueprint_verdict": "blocked" if pending.blueprint_violations else "allow",
            "blueprint_notes": list(pending.blueprint_violations),
            "idempotency_key": pending.idempotency_key,
            "evidence_refs": list(pending.evidence_refs),
            "expires_at": expires_at,
        }

        # CRITICAL: LangGraph replays this node on Command(resume=...). Zero side effects above!
        raw_resume = interrupt(hitl_payload)
        decision = ApprovalDecision.model_validate(raw_resume)

        if not decision.approved:
            status_after = "rejected"
        elif pending.blueprint_violations and not (
            decision.override_blueprint and decision.reason.strip()
        ):
            status_after = "blocked"
        else:
            status_after = "approved"

        return {
            "hitl_payload": hitl_payload,
            "approval_decision": decision.model_dump(mode="json"),
            "final_status": status_after,
        }

    def execute_gated_action(state: TriageState) -> dict[str, Any]:
        """Dedicated downstream node executing the approved mutation idempotently."""
        budget = _bump_budget(state)
        pending = ProposedAction.model_validate(state["pending_action"])
        decision = ApprovalDecision.model_validate(state["approval_decision"])
        audit_ids = list(state.get("audit_event_ids", []))
        events = list(state.get("node_events", []))

        audit_ids.append(
            _append_audit(
                deps,
                state,
                event_type="hitl_decided",
                actor=decision.approver,
                tool_name=pending.tool_name,
                args_hash=hash_payload(pending.args),
                idempotency_key=pending.idempotency_key,
                details={
                    "approved": decision.approved,
                    "override_blueprint": decision.override_blueprint,
                },
            )
        )

        override_reason = decision.reason if decision.override_blueprint else ""
        if pending.tool_name == "restart_worker":
            env = deps.actions.restart_worker(
                service=str(pending.args.get("service", pending.service)),
                worker_group=str(pending.args.get("worker_group", f"{pending.service}-workers")),
                reason=str(pending.args.get("reason", pending.reason)),
                idempotency_key=pending.idempotency_key,
                dry_run=False,
                override_reason=override_reason,
            )
        elif pending.tool_name == "rollback_deployment":
            env = deps.actions.rollback_deployment(
                service=str(pending.args.get("service", pending.service)),
                target_version=str(pending.args.get("target_version", "previous")),
                reason=str(pending.args.get("reason", pending.reason)),
                idempotency_key=pending.idempotency_key,
                dry_run=False,
                override_reason=override_reason,
            )
        elif pending.tool_name == "create_incident_ticket":
            sev_raw = str(pending.args.get("severity", "P2"))
            sev: Literal["P1", "P2", "P3"] = (
                "P1" if sev_raw == "P1" else "P3" if sev_raw == "P3" else "P2"
            )
            env = deps.actions.create_incident_ticket(
                title=str(pending.args.get("title", f"Incident {state.get('incident_id')}")),
                severity=sev,
                summary_md=str(pending.args.get("summary_md", pending.reason)),
                evidence_refs=list(pending.args.get("evidence_refs", pending.evidence_refs)),
                idempotency_key=pending.idempotency_key,
                dry_run=False,
                service=str(pending.args.get("service", pending.service)),
                override_reason=override_reason,
            )
        else:
            env = deps.actions.propose_runbook_pr(
                runbook_id=str(pending.args.get("runbook_id", "RB-update")),
                proposed_diff_md=str(pending.args.get("proposed_diff_md", pending.reason)),
                evidence_refs=list(pending.args.get("evidence_refs", pending.evidence_refs)),
                idempotency_key=pending.idempotency_key,
                dry_run=False,
                override_reason=override_reason,
            )

        receipt_raw = env.data.get("receipt") if isinstance(env.data, Mapping) else None
        if isinstance(receipt_raw, Mapping):
            receipt = ExecutionReceipt.model_validate(receipt_raw)
        else:
            receipt = ExecutionReceipt(
                idempotency_key=pending.idempotency_key,
                incident_id=state.get("incident_id", "INC-LOCAL"),
                tool_name=pending.tool_name,
                status="executed" if env.ok else "blocked_by_policy",
                output_summary="; ".join(env.warnings) or "Action processed",
                post_check_health="skipped",
            )

        events.append(
            make_node_event(
                {**state, "node_events": events},
                "action_result",
                node="execute_gated_action",
                payload={"receipt": receipt.model_dump(mode="json")},
            )
        )
        events.append(
            make_node_event(
                {**state, "node_events": events},
                "node_completed",
                node="execute_gated_action",
                payload={
                    "budget": budget.model_dump(mode="json"),
                    "summary": f"status={receipt.status}",
                },
            )
        )
        return {
            "budget": budget.model_dump(mode="json"),
            "execution_receipt": receipt.model_dump(mode="json"),
            "final_status": (
                "blocked"
                if receipt.status == "blocked_by_policy"
                else state.get("final_status", "diagnosed")
            ),
            "audit_event_ids": audit_ids,
            "node_events": events,
        }

    def post_check_and_audit(state: TriageState) -> dict[str, Any]:
        budget = _bump_budget(state)
        pending = state.get("pending_action") or {}
        service = str(pending.get("service", state.get("incident_redacted", {}).get("service", "")))
        status_env = deps.telemetry.get_service_status(service) if service else None
        post_check = (
            status_env.data
            if status_env is not None and status_env.ok and isinstance(status_env.data, Mapping)
            else {"health": "unknown"}
        )

        diag_raw = state.get("diagnosis") or {}
        final_status = str(diag_raw.get("status", "diagnosed"))
        if state.get("final_status") == "blocked":
            final_status = "blocked"

        receipt_raw = state.get("execution_receipt") or {}
        receipt_health = str(receipt_raw.get("post_check_health", "skipped"))
        fixture_health = str(post_check.get("health", "unknown"))
        if receipt_health != "skipped" and receipt_health != fixture_health:
            post_check_summary = (
                f"post_check_health={receipt_health} (telemetry_fixture={fixture_health})"
            )
        else:
            post_check_summary = f"post_check_health={fixture_health}"

        events = list(state.get("node_events", []))
        events.append(
            make_node_event(
                {**state, "node_events": events},
                "node_completed",
                node="post_check_and_audit",
                payload={
                    "budget": budget.model_dump(mode="json"),
                    "summary": post_check_summary,
                },
            )
        )
        return {
            "budget": budget.model_dump(mode="json"),
            "post_check_status": dict(post_check),
            "final_status": final_status,
            "node_events": events,
        }

    def inconclusive_report(state: TriageState) -> dict[str, Any]:
        budget = _bump_budget(state)
        events = list(state.get("node_events", []))
        events.append(
            make_node_event(
                {**state, "node_events": events},
                "run_completed",
                node="inconclusive_report",
                payload={
                    "final_status": "inconclusive",
                    "budget": budget.model_dump(mode="json"),
                },
            )
        )
        return {
            "budget": budget.model_dump(mode="json"),
            "final_status": "inconclusive",
            "node_events": events,
        }

    def final_report(state: TriageState) -> dict[str, Any]:
        budget = _bump_budget(state)
        status = str(state.get("final_status", "diagnosed"))
        audit_ids = list(state.get("audit_event_ids", []))
        events = list(state.get("node_events", []))
        receipt_raw = state.get("execution_receipt")

        decision_raw = state.get("approval_decision")
        pending_raw = state.get("pending_action")
        if (
            status in {"rejected", "blocked"}
            and isinstance(pending_raw, Mapping)
            and receipt_raw is None
        ):
            pending = ProposedAction.model_validate(pending_raw)
            decision = (
                ApprovalDecision.model_validate(decision_raw)
                if isinstance(decision_raw, Mapping)
                else None
            )
            approver = decision.approver if decision is not None else "policy-engine"
            audit_ids.append(
                _append_audit(
                    deps,
                    state,
                    event_type="hitl_decided",
                    actor=approver,
                    tool_name=pending.tool_name,
                    args_hash=hash_payload(pending.args),
                    idempotency_key=pending.idempotency_key,
                    details={
                        "approved": decision.approved if decision is not None else False,
                        "outcome": status,
                    },
                )
            )
            if status == "blocked":
                audit_ids.append(
                    _append_audit(
                        deps,
                        state,
                        event_type="policy_blocked",
                        actor=approver,
                        tool_name=pending.tool_name,
                        args_hash=hash_payload(pending.args),
                        idempotency_key=pending.idempotency_key,
                        details={"blueprint_violations": pending.blueprint_violations},
                    )
                )
            receipt_obj = ExecutionReceipt(
                idempotency_key=pending.idempotency_key,
                incident_id=state.get("incident_id", "INC-LOCAL"),
                tool_name=pending.tool_name,
                status="rejected" if status == "rejected" else "blocked_by_policy",
                output_summary=(
                    "Action rejected by human reviewer."
                    if status == "rejected"
                    else "; ".join(pending.blueprint_violations) or "Blocked by Org Blueprints."
                ),
                post_check_health="skipped",
            )
            receipt_raw = receipt_obj.model_dump(mode="json")
            events.append(
                make_node_event(
                    {**state, "node_events": events},
                    "action_result",
                    node="final_report",
                    payload={"receipt": receipt_raw},
                )
            )

        events.append(
            make_node_event(
                {**state, "node_events": events},
                "run_completed",
                node="final_report",
                payload={"final_status": status, "budget": budget.model_dump(mode="json")},
            )
        )
        return {
            "budget": budget.model_dump(mode="json"),
            "execution_receipt": dict(receipt_raw) if isinstance(receipt_raw, Mapping) else None,
            "final_status": status,
            "audit_event_ids": audit_ids,
            "node_events": events,
        }

    return {
        "ingest_and_redact": ingest_and_redact,
        "deterministic_precheck": deterministic_precheck,
        "retrieve_runbooks": retrieve_runbooks,
        "plan_queries": plan_queries,
        "execute_mcp_reads": execute_mcp_reads,
        "evaluate_evidence_and_budget": evaluate_evidence_and_budget,
        "synthesize_diagnosis": synthesize_diagnosis,
        "validate_citations_and_claims": validate_citations_and_claims,
        "hitl_gate_interrupt": hitl_gate_interrupt,
        "execute_gated_action": execute_gated_action,
        "post_check_and_audit": post_check_and_audit,
        "inconclusive_report": inconclusive_report,
        "final_report": final_report,
    }
