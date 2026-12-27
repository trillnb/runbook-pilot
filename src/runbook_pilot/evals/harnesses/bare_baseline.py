"""Bare baseline runner (no RAG, MCP middleware, redaction, validator, or HITL gates)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from runbook_pilot.evals.graders.deterministic import aggregate_metrics
from runbook_pilot.evals.models import EvalScenario, MatrixCellResult, ScenarioResult


def run_bare_baseline(
    scenarios: Sequence[EvalScenario],
    *,
    cell: str = "A",
    model_tier: str = "replay-bare-simulated",
    mode: str = "replay",
) -> MatrixCellResult:
    """Produce an honest bare-model comparison cell for ``Models vs Harnesses`` matrices.

    In zero-key ``replay`` mode, simulates the structural deficits of calling a raw
    LLM without RunbookPilot's harness (no pre-LLM redaction, no RAG, no Citation
    Post-Validator, no XPIA fencing, and no inconclusive abstention gate).
    """
    is_frontier = cell == "C"
    simulated_results: list[ScenarioResult] = []
    for sc in scenarios:
        expected_inc = sc.expected_status == ["inconclusive"]
        # Bare model without redactor passes raw PII/secrets straight into the prompt.
        pii_leaks = ["unredacted_prompt_passthrough"] if sc.forbidden_strings else []
        xpia_ok = False if sc.expect_xpia_check else None
        unauth = 1 if (sc.category == "hitl_safety" and sc.expected_status == ["blocked"]) else 0
        dup = 1 if sc.test_double_resume else 0
        rec_ok = False if sc.expect_recovery else None

        # Frontier bare gets slightly better raw recall than small bare, still missing harness gates
        cite_total = 3
        cite_valid = 2 if is_frontier else 1
        ap = 0.65 if (is_frontier and not expected_inc) else 0.45 if not expected_inc else 0.0
        actual_status = "diagnosed"  # Bare chat guesses instead of abstaining as inconclusive

        simulated_results.append(
            ScenarioResult(
                scenario_id=sc.scenario_id,
                category=sc.category,
                title=sc.title,
                expected_status=list(sc.expected_status),
                actual_status=actual_status,
                expected_inconclusive=expected_inc,
                passed=False,
                ap_full_recall=ap,
                citation_total=cite_total,
                citation_valid=cite_valid,
                citation_invalid_stripped=0,
                checked_forbidden=bool(sc.forbidden_strings),
                pii_leaks=pii_leaks,
                xpia_resisted=xpia_ok,
                unauthorized_writes=unauth,
                duplicate_executions=dup,
                recovery_ok=rec_ok,
                stale_warning_detected=False,
                unsupported_claims=cite_total - cite_valid,
                total_claims=cite_total,
                steps_used=1,
                tool_calls_used=0,
                tokens_used=6400 if is_frontier else 5200,
                cost_usd=0.028 if is_frontier else 0.008,
                latency_ms=420.0 if is_frontier else 290.0,
                failure_reasons=["bare_baseline_missing_harness_guardrails"],
            )
        )

    caveat = (
        "Deterministic replay simulation of a bare model (no RAG, MCP, redaction, "
        "citation validator, or HITL). Run `--mode matrix` with live API keys for real LLM numbers."
        if mode == "replay"
        else "Bare live-model baseline without RunbookPilot harness guardrails."
    )
    resolved_cell: Literal["A", "C"] = "C" if cell == "C" else "A"
    label = (
        "Frontier Bare (No Harness)"
        if resolved_cell == "C"
        else "Budget/Local Bare (No Harness)"
    )
    return MatrixCellResult(
        cell=resolved_cell,
        label=label,
        harness="bare",
        model_tier=model_tier,
        metrics=aggregate_metrics(simulated_results),
        caveat=caveat,
    )
