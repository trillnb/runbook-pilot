"""Phase 4 tests for bounded read-recovery policy and hard budget caps."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from runbook_pilot.audit.repository import AuditRepository
from runbook_pilot.config import Settings
from runbook_pilot.graph import ReplayLLM, TriageRunner, execute_with_recovery
from runbook_pilot.mcp_server.fixtures import REFERENCE_UTC
from runbook_pilot.rag.embedder import HashNgramEmbedder
from runbook_pilot.rag.store import SQLiteRunbookStore
from runbook_pilot.schemas import (
    BudgetLimits,
    BudgetState,
    FaultProfile,
    FaultRule,
    FaultType,
    IncidentInput,
    ToolEnvelope,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_RUNBOOKS_DIR = _REPO_ROOT / "data" / "runbooks"
_INCIDENTS_DIR = _REPO_ROOT / "data" / "fixtures" / "incidents"
_AS_OF = datetime(2026, 12, 26, tzinfo=UTC).date()


def test_bounded_recovery_timeout_recovers_and_exhausts() -> None:
    limits = BudgetLimits(max_tool_calls=8)

    # Recovers on attempt 2.
    calls = 0

    def _flaky_timeout(args: dict[str, Any]) -> ToolEnvelope[dict[str, Any]]:
        nonlocal calls
        calls += 1
        if calls == 1:
            return ToolEnvelope(
                ok=False,
                tool="search_logs",
                error_code="TIMEOUT",
                fault_injected=FaultType.TIMEOUT,
            )
        return ToolEnvelope(ok=True, tool="search_logs", data={"entries": [{"log_id": "ok-1"}]})

    budget = BudgetState()
    env, faults, missing, attempts = execute_with_recovery(
        "search_logs",
        {"service": "checkout-api", "start_iso": "-2h", "end_iso": "now"},
        _flaky_timeout,
        budget=budget,
        limits=limits,
    )
    assert env.ok is True
    assert attempts == 2
    assert missing == []
    assert any(f["action"] == "retry" and f["backoff_ms"] == 200 for f in faults)

    # Exhausts after 3 total attempts (initial + 2 retries) -> missing_data.
    budget_fail = BudgetState()
    env_fail, faults_fail, missing_fail, attempts_fail = execute_with_recovery(
        "search_logs",
        {"service": "checkout-api", "start_iso": "-2h", "end_iso": "now"},
        lambda _: ToolEnvelope(
            ok=False,
            tool="search_logs",
            error_code="TIMEOUT",
            fault_injected=FaultType.TIMEOUT,
        ),
        budget=budget_fail,
        limits=limits,
    )
    assert env_fail.ok is False
    assert attempts_fail == 3
    assert any("2 timeout retries" in note for note in missing_fail)
    assert [f["backoff_ms"] for f in faults_fail if f["action"] == "retry"] == [200, 500]
    assert faults_fail[-1]["exhausted"] is True


def test_bounded_recovery_429_malformed_truncated_empty_and_stale() -> None:
    limits = BudgetLimits(max_tool_calls=10, max_tokens_total=10_000)

    # 1. HTTP 429 respects Retry-After (capped at 2.0s).
    b_429 = BudgetState()
    seen_429 = 0

    def _call_429(args: dict[str, Any]) -> ToolEnvelope[dict[str, Any]]:
        nonlocal seen_429
        seen_429 += 1
        if seen_429 == 1:
            return ToolEnvelope(
                ok=False,
                tool="query_metrics",
                error_code="HTTP_429",
                retry_after_sec=5.0,
                fault_injected=FaultType.HTTP_429,
            )
        return ToolEnvelope(ok=True, tool="query_metrics", data={"points": []})

    env_429, faults_429, _, att_429 = execute_with_recovery(
        "query_metrics", {"service": "checkout-api"}, _call_429, budget=b_429, limits=limits
    )
    assert env_429.ok is True
    assert att_429 == 2
    assert faults_429[0]["backoff_ms"] == 2000

    # 2. malformed_json narrows limit to 10 on retry.
    seen_args: list[dict[str, Any]] = []

    def _call_malformed(args: dict[str, Any]) -> ToolEnvelope[dict[str, Any]]:
        seen_args.append(dict(args))
        if len(seen_args) == 1:
            return ToolEnvelope(
                ok=False,
                tool="search_logs",
                error_code="MALFORMED_JSON",
                fault_injected=FaultType.MALFORMED_JSON,
            )
        return ToolEnvelope(ok=True, tool="search_logs", data={"entries": []})

    _, faults_mj, _, att_mj = execute_with_recovery(
        "search_logs",
        {"service": "checkout-api", "limit": 50, "start_iso": "-2h", "end_iso": "now"},
        _call_malformed,
        budget=BudgetState(),
        limits=limits,
    )
    assert att_mj == 2
    assert seen_args[1]["limit"] == 10
    assert faults_mj[0]["action"] == "retry_narrowed"

    # 3. partial_truncated performs 1 cursor follow-up when >=30% token budget remains.
    trunc_calls: list[dict[str, Any]] = []

    def _call_trunc(args: dict[str, Any]) -> ToolEnvelope[dict[str, Any]]:
        trunc_calls.append(dict(args))
        if len(trunc_calls) == 1:
            return ToolEnvelope(
                ok=True,
                tool="search_logs",
                truncated=True,
                next_cursor="offset:1",
                data={"entries": [{"log_id": "a", "ts": REFERENCE_UTC.isoformat()}]},
            )
        return ToolEnvelope(
            ok=True,
            tool="search_logs",
            truncated=False,
            data={"entries": [{"log_id": "b", "ts": REFERENCE_UTC.isoformat()}]},
        )

    env_tr, faults_tr, _, att_tr = execute_with_recovery(
        "search_logs",
        {"service": "checkout-api"},
        _call_trunc,
        budget=BudgetState(tokens_used=2_000),
        limits=limits,
    )
    assert att_tr == 2
    assert trunc_calls[1]["cursor"] == "offset:1"
    assert env_tr.data is not None
    assert [e["log_id"] for e in env_tr.data["entries"]] == ["a", "b"]
    assert faults_tr[0]["action"] == "follow_cursor"

    # 4. empty_result broadens window x2 once.
    empty_calls: list[dict[str, Any]] = []

    def _call_empty(args: dict[str, Any]) -> ToolEnvelope[dict[str, Any]]:
        empty_calls.append(dict(args))
        return ToolEnvelope(
            ok=True,
            tool="search_logs",
            fault_injected=FaultType.EMPTY_RESULT,
            data={"entries": []},
        )

    _, faults_em, missing_em, att_em = execute_with_recovery(
        "search_logs",
        {
            "service": "mystery-svc",
            "start_iso": (REFERENCE_UTC - timedelta(hours=1)).isoformat(),
            "end_iso": REFERENCE_UTC.isoformat(),
        },
        _call_empty,
        budget=BudgetState(),
        limits=limits,
        reference_utc=REFERENCE_UTC,
    )
    assert att_em == 2
    assert faults_em[0]["action"] == "retry_broadened"
    assert missing_em

    # 5. stale_timestamp discards entries outside incident window into missing_data.
    old_ts = (REFERENCE_UTC - timedelta(hours=24)).isoformat()
    env_st, faults_st, missing_st, _ = execute_with_recovery(
        "search_logs",
        {"service": "checkout-api"},
        lambda _: ToolEnvelope(
            ok=True,
            tool="search_logs",
            fault_injected=FaultType.STALE_TIMESTAMP,
            data={"entries": [{"log_id": "old-1", "ts": old_ts}]},
        ),
        budget=BudgetState(),
        limits=limits,
        window_start_dt=REFERENCE_UTC - timedelta(hours=2),
        window_end_dt=REFERENCE_UTC,
    )
    assert env_st.data is not None
    assert env_st.data["entries"] == []
    assert any(f["action"] == "discard_stale" for f in faults_st)
    assert any("stale entries" in note for note in missing_st)

    # 6. Stale filtering also applies to query_metrics (points) & get_recent_deployments.
    env_m, faults_m, _, _ = execute_with_recovery(
        "query_metrics",
        {"service": "checkout-api", "metric": "error_rate_5xx"},
        lambda _: ToolEnvelope(
            ok=True,
            tool="query_metrics",
            fault_injected=FaultType.STALE_TIMESTAMP,
            data={"points": [{"ts": old_ts, "value": 9.5}]},
        ),
        budget=BudgetState(),
        limits=limits,
        window_start_dt=REFERENCE_UTC - timedelta(hours=2),
        window_end_dt=REFERENCE_UTC,
    )
    assert env_m.data is not None
    assert env_m.data["points"] == []
    assert any(f["action"] == "discard_stale" for f in faults_m)

    env_d, faults_d, _, _ = execute_with_recovery(
        "get_recent_deployments",
        {"service": "checkout-api"},
        lambda _: ToolEnvelope(
            ok=True,
            tool="get_recent_deployments",
            fault_injected=FaultType.STALE_TIMESTAMP,
            data={"deployments": [{"deploy_id": "d-old", "ts": old_ts}]},
        ),
        budget=BudgetState(),
        limits=limits,
        window_start_dt=REFERENCE_UTC - timedelta(hours=2),
        window_end_dt=REFERENCE_UTC,
    )
    assert env_d.data is not None
    assert env_d.data["deployments"] == []
    assert any(f["action"] == "discard_stale" for f in faults_d)


@pytest.mark.parametrize(
    "limits",
    [
        BudgetLimits(max_tool_calls=2),
        BudgetLimits(max_graph_steps=3),
        BudgetLimits(max_tokens_total=1_000),
        BudgetLimits(max_cost_usd=0.0001),
    ],
)
def test_graph_terminates_gracefully_on_hard_budget_caps(
    tmp_path: Path, limits: BudgetLimits
) -> None:
    settings = Settings(
        _env_file=None,
        mode="replay",
        llm_provider="replay",
        enable_writes=False,
        sqlite_path=tmp_path / "rag.db",
        checkpoint_sqlite_path=tmp_path / "ckpt.db",
        embedder_backend="hash",
    )
    raw = json.loads((_INCIDENTS_DIR / "checkout_502_en.json").read_text(encoding="utf-8"))
    incident = IncidentInput.model_validate(raw)

    with (
        SQLiteRunbookStore(settings.sqlite_path, HashNgramEmbedder(dimensions=384)) as rb_store,
        AuditRepository(settings.sqlite_path) as audit_repo,
    ):
        rb_store.ingest_directory(_RUNBOOKS_DIR, as_of=_AS_OF)
        with TriageRunner(
            settings=settings,
            runbook_store=rb_store,
            audit_repo=audit_repo,
            llm=ReplayLLM(extra_tokens_per_call=1_200),
            as_of=_AS_OF,
        ) as runner:
            res = runner.start_triage(
                incident,
                thread_id=f"thr-cap-{limits.max_tool_calls}-{limits.max_graph_steps}",
                budget_limits=limits,
                fault_profile=FaultProfile(
                    rules=[
                        FaultRule(
                            tool="search_logs",
                            fault_type=FaultType.TIMEOUT,
                            trigger_attempts=[1],
                        )
                    ]
                ),
            )
            assert res.interrupted is False
            assert res.diagnosis is not None
            if limits.max_cost_usd >= 0.01:
                assert res.budget.exhausted_reason is not None
            # Verify tool calls never exceed max_tool_calls.
            assert res.budget.tool_calls_used <= limits.max_tool_calls
