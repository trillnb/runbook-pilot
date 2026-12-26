"""JSON-serializable LangGraph state schema (strictly zero raw PII/secrets)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal, TypedDict


class TriageState(TypedDict, total=False):
    """State persisted in ``SqliteSaver`` / ``AsyncPostgresSaver`` checkpoints.

    Invariant: ``incident_redacted`` MUST already be pseudonymized by ``SessionRedactor``
    before entering the graph so checkpoint step 0 never stores raw PII or secrets.
    """

    thread_id: str
    incident_id: str
    incident_raw_hash: str
    incident_redacted: dict[str, Any]
    redaction_summary: dict[str, Any]
    mode: Literal["replay", "live"]
    enable_writes: bool
    budget_limits: dict[str, Any]
    budget: dict[str, Any]
    started_at_monotonic: float
    fault_profile: dict[str, Any]
    precheck_facts: dict[str, Any]
    retrieved_runbooks: list[dict[str, Any]]
    stale_runbooks: list[str]
    planned_queries: list[dict[str, Any]]
    read_round: int
    needs_more_evidence: bool
    collected_evidence: dict[str, dict[str, Any]]
    missing_data: list[str]
    tool_call_log: list[dict[str, Any]]
    fault_events: list[dict[str, Any]]
    diagnosis_draft: dict[str, Any] | None
    diagnosis: dict[str, Any] | None
    pending_action: dict[str, Any] | None
    hitl_payload: dict[str, Any] | None
    approval_decision: dict[str, Any] | None
    execution_receipt: dict[str, Any] | None
    post_check_status: dict[str, Any] | None
    final_status: str
    audit_event_ids: list[str]
    node_events: list[dict[str, Any]]
    llm_warnings: list[str]


def make_node_event(
    state: TriageState,
    event_type: str,
    *,
    node: str | None = None,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a structured event aligned with the Phase F6 SSE envelope."""
    existing = state.get("node_events", [])
    return {
        "seq": len(existing) + 1,
        "ts": datetime.now(UTC).isoformat(),
        "thread_id": state.get("thread_id", ""),
        "incident_id": state.get("incident_id", ""),
        "event_type": event_type,
        "node": node,
        "payload": payload or {},
    }
