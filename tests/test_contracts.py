"""Phase 0 contract tests: schemas, config defaults, and Org Blueprints policy."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from runbook_pilot.config import Settings
from runbook_pilot.schemas import (
    ApprovalDecision,
    BudgetLimits,
    BudgetState,
    Claim,
    ConfidenceTier,
    DiagnosisReport,
    DiagnosisStatus,
    EvidenceItem,
    IncidentInput,
    OrgBlueprintPolicy,
    ProposedAction,
    Severity,
    ToolEnvelope,
)


def test_default_settings_are_safe_read_only_and_zero_key() -> None:
    settings = Settings(_env_file=None)
    assert settings.mode == "replay"
    assert settings.llm_provider == "replay"
    assert settings.enable_writes is False
    assert settings.bind_host == "127.0.0.1"
    assert settings.enable_presidio_ner is False
    assert settings.embedder_backend == "fastembed"
    assert settings.max_graph_steps == 12
    assert settings.max_cost_usd == 0.25


def test_incident_input_rejects_invalid_service_name() -> None:
    with pytest.raises(ValidationError):
        IncidentInput(
            incident_id="INC-001",
            title="Checkout 502 spike",
            description="Orders fail with 502",
            service="../etc/passwd",
            severity=Severity.P1,
        )


def test_evidence_item_validates_strict_ref_prefix() -> None:
    item = EvidenceItem(ref_id="LOG:checkout-1042", source="log", summary="502 upstream timeout")
    assert item.ref_id == "LOG:checkout-1042"

    with pytest.raises(ValidationError):
        EvidenceItem(ref_id="INVALID_REF", source="log", summary="bad ref")


def test_diagnosis_report_enforces_grounded_and_inconclusive_invariants() -> None:
    with pytest.raises(ValidationError):
        DiagnosisReport(
            incident_id="INC-002",
            status=DiagnosisStatus.DIAGNOSED,
            confidence=ConfidenceTier.HIGH,
            root_cause_summary="No claims provided",
            claims=[],
        )

    with pytest.raises(ValidationError):
        DiagnosisReport(
            incident_id="INC-003",
            status=DiagnosisStatus.INCONCLUSIVE,
            confidence=ConfidenceTier.LOW,
            root_cause_summary="Not enough logs",
            missing_data=[],
        )

    valid_inc = DiagnosisReport(
        incident_id="INC-003",
        status=DiagnosisStatus.INCONCLUSIVE,
        confidence=ConfidenceTier.LOW,
        root_cause_summary="Insufficient telemetry to isolate root cause.",
        missing_data=["checkout-api logs for 02:00-02:15 UTC"],
    )
    assert valid_inc.status == DiagnosisStatus.INCONCLUSIVE

    valid_diag = DiagnosisReport(
        incident_id="INC-004",
        status=DiagnosisStatus.DIAGNOSED,
        confidence=ConfidenceTier.HIGH,
        root_cause_component="checkout-api",
        root_cause_summary="Retry storm without idempotency key after deploy v2.4.1.",
        claims=[
            Claim(
                statement="Upstream 502 surged immediately after deploy dpl-91.",
                evidence_refs=["LOG:chk-001", "DEPLOY:dpl-91"],
                verified=True,
            )
        ],
    )
    assert len(valid_diag.claims) == 1


def test_proposed_action_idempotency_key_is_deterministic() -> None:
    k1 = ProposedAction.build_idempotency_key("INC-1", "restart_worker", {"b": 2, "a": 1})
    k2 = ProposedAction.build_idempotency_key("INC-1", "restart_worker", {"a": 1, "b": 2})
    k3 = ProposedAction.build_idempotency_key("INC-2", "restart_worker", {"a": 1, "b": 2})
    assert k1 == k2
    assert k1 != k3
    assert len(k1) == 64


def test_budget_check_exceeded_triggers_on_any_limit() -> None:
    limits = BudgetLimits(max_graph_steps=5, max_tool_calls=4, max_tokens_total=2_000)
    state = BudgetState(steps_used=2, tool_calls_used=1, tokens_used=500, cost_usd=0.01)
    assert state.check_exceeded(limits) is None

    state.tool_calls_used = 4
    reason = state.check_exceeded(limits)
    assert reason is not None
    assert "max_tool_calls" in reason


def test_approval_decision_and_tool_envelope_forbid_extra_fields() -> None:
    env = ToolEnvelope[dict[str, int]](tool="search_logs", data={"count": 3})
    assert env.ok is True
    assert env.data == {"count": 3}

    with pytest.raises(ValidationError):
        ApprovalDecision(approved=True, approver="oncall-sre", extra_field="nope")  # type: ignore[call-arg]


def test_org_blueprints_policy_yaml_is_valid() -> None:
    policy_path = Path(__file__).resolve().parents[1] / "policies" / "org_blueprints.yaml"
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    policy = OrgBlueprintPolicy.model_validate(raw)
    assert len(policy.freeze_windows) >= 1
    assert any(rule.service == "auth-core" for rule in policy.protected_services)
