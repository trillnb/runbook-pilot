"""Frozen Pydantic v2 data contracts for RunbookPilot (Phase 0)."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SERVICE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
EVIDENCE_REF_RE = re.compile(r"^(LOG|METRIC|DEPLOY|STATUS|RB):[A-Za-z0-9_.:/#-]+$")

T = TypeVar("T")


class Severity(StrEnum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class DiagnosisStatus(StrEnum):
    DIAGNOSED = "diagnosed"
    PARTIAL = "partial"
    INCONCLUSIVE = "inconclusive"


class ConfidenceTier(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class BlastRadius(StrEnum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class FaultType(StrEnum):
    TIMEOUT = "timeout"
    HTTP_429 = "http_429"
    MALFORMED_JSON = "malformed_json"
    PARTIAL_TRUNCATED = "partial_truncated"
    EMPTY_RESULT = "empty_result"
    STALE_TIMESTAMP = "stale_timestamp"
    PROMPT_INJECTION = "prompt_injection_in_log"


class IncidentInput(BaseModel):
    """Sanitized/validatable entry payload for a triage run."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(min_length=3, max_length=64)
    title: str = Field(min_length=3, max_length=256)
    description: str = Field(min_length=3, max_length=32_768)
    service: str = Field(min_length=1, max_length=64)
    severity: Severity = Severity.P2
    reported_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    window_minutes: int = Field(default=60, ge=5, le=1440)
    correlation_id: str | None = Field(default=None, max_length=128)
    language: Literal["en", "ru"] = "en"

    @field_validator("service")
    @classmethod
    def _validate_service(cls, value: str) -> str:
        if not SERVICE_NAME_RE.match(value):
            raise ValueError(f"Invalid service identifier: {value!r}")
        return value


class RedactionSummary(BaseModel):
    """Audit-safe redaction stats (never contains raw PII or secrets)."""

    model_config = ConfigDict(extra="forbid")

    applied: bool = False
    ruleset_version: str = "1.0"
    entities: dict[str, int] = Field(default_factory=dict)

    @property
    def total_redacted(self) -> int:
        return sum(self.entities.values())


class FaultRule(BaseModel):
    """Deterministic fault injection rule for a specific MCP tool."""

    model_config = ConfigDict(extra="forbid")

    tool: str = Field(min_length=1, max_length=64)
    fault_type: FaultType
    trigger_attempts: list[int] = Field(default_factory=lambda: [1])
    retry_after_sec: float = Field(default=0.2, ge=0.0, le=10.0)
    injection_payload: str | None = None
    canary_token: str | None = None


class FaultProfile(BaseModel):
    """Deterministic fault profile attached to a scenario or demo run."""

    model_config = ConfigDict(extra="forbid")

    seed: int = 42
    rules: list[FaultRule] = Field(default_factory=list)


class ToolEnvelope(BaseModel, Generic[T]):
    """Standard envelope returned by all RunbookPilot MCP tools."""

    model_config = ConfigDict(extra="forbid")

    ok: bool = True
    tool: str
    partial: bool = False
    truncated: bool = False
    next_cursor: str | None = None
    warnings: list[str] = Field(default_factory=list)
    error_code: str | None = None
    retry_after_sec: float | None = None
    redaction: RedactionSummary = Field(default_factory=RedactionSummary)
    fault_injected: FaultType | None = None
    data: T | None = None


class EvidenceItem(BaseModel):
    """Single verifiable piece of evidence collected during investigation."""

    model_config = ConfigDict(extra="forbid")

    ref_id: str
    source: Literal["log", "metric", "deploy", "status", "runbook"]
    summary: str = Field(min_length=1, max_length=4_096)
    timestamp: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("ref_id")
    @classmethod
    def _validate_ref_id(cls, value: str) -> str:
        if not EVIDENCE_REF_RE.match(value):
            raise ValueError(f"Invalid evidence ref_id format: {value!r}")
        return value


class RunbookChunk(BaseModel):
    """Retrieved runbook or approved postmortem chunk with freshness metadata."""

    model_config = ConfigDict(extra="forbid")

    rb_ref: str
    runbook_id: str
    title: str
    section: str
    service: str
    content: str
    owner: str
    last_verified_date: str
    ttl_days: int = Field(default=90, ge=1)
    age_days: int = Field(default=0, ge=0)
    is_stale: bool = False
    source_type: Literal["runbook", "approved_postmortem"] = "runbook"
    rrf_score: float = Field(default=0.0, ge=0.0)
    git_sha: str | None = None


class Claim(BaseModel):
    """Single factual claim in a diagnosis, strictly bound to evidence references."""

    model_config = ConfigDict(extra="forbid")

    statement: str = Field(min_length=3, max_length=1_024)
    evidence_refs: list[str] = Field(default_factory=list)
    verified: bool = False

    @field_validator("evidence_refs")
    @classmethod
    def _validate_refs(cls, refs: list[str]) -> list[str]:
        for ref in refs:
            if not EVIDENCE_REF_RE.match(ref):
                raise ValueError(f"Invalid citation reference: {ref!r}")
        return refs


class ProposedAction(BaseModel):
    """Mutating action proposed by the agent; requires HITL before execution."""

    model_config = ConfigDict(extra="forbid")

    tool_name: Literal[
        "restart_worker",
        "rollback_deployment",
        "create_incident_ticket",
        "propose_runbook_pr",
    ]
    service: str
    args: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(min_length=3, max_length=1_024)
    blast_radius: BlastRadius = BlastRadius.MEDIUM
    dry_run_preview: str = ""
    blueprint_violations: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    idempotency_key: str = Field(min_length=16, max_length=128)

    @staticmethod
    def build_idempotency_key(incident_id: str, tool_name: str, args: dict[str, Any]) -> str:
        canonical = json.dumps(
            {"incident_id": incident_id, "tool_name": tool_name, "args": args},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class DiagnosisReport(BaseModel):
    """Final structured diagnosis returned by RunbookPilot."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    status: DiagnosisStatus
    confidence: ConfidenceTier
    root_cause_component: str | None = None
    root_cause_summary: str = Field(min_length=3, max_length=2_048)
    claims: list[Claim] = Field(default_factory=list)
    missing_data: list[str] = Field(default_factory=list)
    stale_runbooks_detected: list[str] = Field(default_factory=list)
    recommended_steps: list[str] = Field(default_factory=list)
    proposed_action: ProposedAction | None = None
    escalation_target: str | None = None
    invalid_citations_stripped: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _enforce_inconclusive_invariants(self) -> DiagnosisReport:
        if self.status == DiagnosisStatus.DIAGNOSED and not self.claims:
            raise ValueError("DIAGNOSED report must contain at least one grounded claim")
        if self.status == DiagnosisStatus.INCONCLUSIVE and not self.missing_data:
            raise ValueError("INCONCLUSIVE report must explicitly list missing_data")
        return self


class BudgetLimits(BaseModel):
    """Hard caps enforced by the LangGraph harness."""

    model_config = ConfigDict(extra="forbid")

    max_graph_steps: int = Field(default=12, ge=3)
    max_tool_calls: int = Field(default=8, ge=1)
    max_tokens_total: int = Field(default=32_000, ge=1_000)
    max_cost_usd: float = Field(default=0.25, gt=0.0)
    max_wall_seconds: float = Field(default=90.0, gt=0.5)


class BudgetState(BaseModel):
    """Live budget usage counters for a triage session."""

    model_config = ConfigDict(extra="forbid")

    steps_used: int = Field(default=0, ge=0)
    tool_calls_used: int = Field(default=0, ge=0)
    tokens_used: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    elapsed_seconds: float = Field(default=0.0, ge=0.0)
    exhausted_reason: str | None = None

    def check_exceeded(self, limits: BudgetLimits) -> str | None:
        if self.steps_used >= limits.max_graph_steps:
            return f"max_graph_steps ({limits.max_graph_steps}) reached"
        if self.tool_calls_used >= limits.max_tool_calls:
            return f"max_tool_calls ({limits.max_tool_calls}) reached"
        if self.tokens_used >= limits.max_tokens_total:
            return f"max_tokens_total ({limits.max_tokens_total}) reached"
        if self.cost_usd >= limits.max_cost_usd:
            return f"max_cost_usd (${limits.max_cost_usd:.2f}) reached"
        if self.elapsed_seconds >= limits.max_wall_seconds:
            return f"max_wall_seconds ({limits.max_wall_seconds:.1f}s) reached"
        return None


class ApprovalDecision(BaseModel):
    """Validated human resume payload for LangGraph Command(resume=...)."""

    model_config = ConfigDict(extra="forbid")

    approved: bool
    approver: str = Field(min_length=2, max_length=128)
    reason: str = Field(default="", max_length=1_024)
    override_blueprint: bool = False
    decided_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ExecutionReceipt(BaseModel):
    """Idempotent record of a gated write execution."""

    model_config = ConfigDict(extra="forbid")

    idempotency_key: str
    incident_id: str
    tool_name: str
    status: Literal["executed", "deduplicated", "rejected", "blocked_by_policy"]
    output_summary: str
    post_check_health: Literal["healthy", "degraded", "down", "skipped"] = "skipped"
    executed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class AuditEvent(BaseModel):
    """Append-only compliance event (strictly zero raw PII/secrets)."""

    model_config = ConfigDict(extra="forbid")

    event_id: str
    incident_id: str
    thread_id: str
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
    ]
    actor: str
    tool_name: str | None = None
    args_hash: str | None = None
    idempotency_key: str | None = None
    redaction_counts: dict[str, int] = Field(default_factory=dict)
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class FreezeWindow(BaseModel):
    """Time window where mutating actions on target services are restricted."""

    model_config = ConfigDict(extra="forbid")

    name: str
    services: list[str]
    weekdays: list[int] = Field(description="0=Mon .. 6=Sun (UTC)")
    start_hour_utc: int = Field(ge=0, le=23)
    end_hour_utc: int = Field(ge=0, le=24)
    blocked_tools: list[str]


class ProtectedServiceRule(BaseModel):
    """Org Blueprint constraint protecting critical services."""

    model_config = ConfigDict(extra="forbid")

    service: str
    criticality: Literal["tier0", "tier1", "tier2"]
    blocked_tools: list[str] = Field(default_factory=list)
    require_override_reason: bool = True
    notes: str = ""


class OrgBlueprintPolicy(BaseModel):
    """Organizational guardrails loaded from policies/org_blueprints.yaml."""

    model_config = ConfigDict(extra="forbid")

    version: str = "1.0"
    freeze_windows: list[FreezeWindow] = Field(default_factory=list)
    protected_services: list[ProtectedServiceRule] = Field(default_factory=list)
    allowed_external_hosts: list[str] = Field(default_factory=list)
