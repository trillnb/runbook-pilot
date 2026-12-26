"""Bounded Read-Recovery policy matching TZ.md section 7.3."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from runbook_pilot.mcp_server.fixtures import normalize_iso_timestamp
from runbook_pilot.schemas import BudgetLimits, BudgetState, FaultType, ToolEnvelope

_TIMEOUT_BACKOFFS = (0.2, 0.5)
_MAX_RETRY_AFTER_CAP_SEC = 2.0
_MAX_BROADEN_SECONDS = 24 * 3600
_MIN_REMAINING_TOKEN_RATIO_FOR_CURSOR = 0.30

RecoveryActionKind = Literal[
    "none",
    "retry",
    "retry_narrowed",
    "follow_cursor",
    "retry_broadened",
    "discard_stale",
    "give_up",
    "budget_exhausted",
]


@dataclass(frozen=True, slots=True)
class RecoveryAction:
    """Decision returned by ``plan_recovery`` after a single MCP read attempt."""

    should_retry: bool
    action: RecoveryActionKind
    backoff_sec: float = 0.0
    max_attempts: int = 1
    updated_args: dict[str, Any] | None = None
    mark_partial: bool = False
    missing_data_note: str | None = None
    warning: str | None = None

    @property
    def backoff_ms(self) -> int:
        return round(self.backoff_sec * 1000)


def filter_stale_entries(
    entries: list[dict[str, Any]],
    *,
    window_start: datetime,
    window_end: datetime,
    tolerance_minutes: int = 30,
) -> tuple[list[dict[str, Any]], int]:
    """Drop entries whose timestamp lies outside ``[start - tol, end + tol]``."""
    lower = window_start.astimezone(UTC) - timedelta(minutes=tolerance_minutes)
    upper = window_end.astimezone(UTC) + timedelta(minutes=tolerance_minutes)
    kept: list[dict[str, Any]] = []
    discarded = 0
    for entry in entries:
        raw_ts = entry.get("ts")
        if not isinstance(raw_ts, str):
            kept.append(entry)
            continue
        try:
            ts = normalize_iso_timestamp(raw_ts)
        except ValueError:
            kept.append(entry)
            continue
        if lower <= ts <= upper:
            kept.append(entry)
        else:
            discarded += 1
    return kept, discarded


def _broaden_window_args(
    args: Mapping[str, Any],
    reference_utc: datetime,
) -> dict[str, Any] | None:
    updated = dict(args)
    if updated.get("query"):
        updated["query"] = None
        return updated

    start_raw = updated.get("start_iso")
    end_raw = updated.get("end_iso")
    if not isinstance(start_raw, str) or not isinstance(end_raw, str):
        return None
    try:
        start_dt = normalize_iso_timestamp(start_raw, reference_utc=reference_utc)
        end_dt = normalize_iso_timestamp(end_raw, reference_utc=reference_utc)
    except ValueError:
        return None
    current_span = max(60.0, (end_dt - start_dt).total_seconds())
    new_span = min(current_span * 2.0, float(_MAX_BROADEN_SECONDS))
    if new_span <= current_span:
        return None
    new_start = end_dt - timedelta(seconds=new_span)
    updated["start_iso"] = new_start.astimezone(UTC).isoformat()
    updated["end_iso"] = end_dt.astimezone(UTC).isoformat()
    return updated


def plan_recovery(
    tool_name: str,
    args: Mapping[str, Any],
    envelope: ToolEnvelope[Any],
    *,
    attempt: int,
    budget: BudgetState,
    limits: BudgetLimits,
    reference_utc: datetime | None = None,
) -> RecoveryAction:
    """Compute the bounded recovery action for a completed MCP read call."""
    ref = reference_utc if reference_utc is not None else datetime.now(UTC)

    # Hard budget gate: zero retries once any budget cap is reached.
    exceeded = budget.check_exceeded(limits)
    if exceeded is not None:
        return RecoveryAction(
            should_retry=False,
            action="budget_exhausted",
            missing_data_note=f"{tool_name} stopped: {exceeded}",
            warning=exceeded,
        )

    error_code = (envelope.error_code or "").upper()
    fault = envelope.fault_injected

    # 1. Transient timeout (<= 2 retries, backoff 0.2s -> 0.5s)
    if error_code == "TIMEOUT" or (fault == FaultType.TIMEOUT and not envelope.ok):
        max_attempts = 3
        if attempt <= 2:
            backoff = _TIMEOUT_BACKOFFS[attempt - 1]
            return RecoveryAction(
                should_retry=True,
                action="retry",
                backoff_sec=backoff,
                max_attempts=max_attempts,
                updated_args=dict(args),
                warning=f"{tool_name} timed out on attempt {attempt}; retrying after {backoff}s",
            )
        return RecoveryAction(
            should_retry=False,
            action="give_up",
            max_attempts=max_attempts,
            missing_data_note=f"{tool_name} unavailable after 2 timeout retries",
            warning=f"{tool_name} exhausted timeout retries",
        )

    # 2. HTTP 429 rate limit (<= 2 retries, wait min(Retry-After, 2.0s))
    if error_code == "HTTP_429" or (fault == FaultType.HTTP_429 and not envelope.ok):
        max_attempts = 3
        if attempt <= 2:
            raw_wait = envelope.retry_after_sec if envelope.retry_after_sec is not None else 0.2
            backoff = min(max(0.0, float(raw_wait)), _MAX_RETRY_AFTER_CAP_SEC)
            return RecoveryAction(
                should_retry=True,
                action="retry",
                backoff_sec=backoff,
                max_attempts=max_attempts,
                updated_args=dict(args),
                warning=f"{tool_name} hit HTTP 429 on attempt {attempt}; backing off {backoff}s",
            )
        return RecoveryAction(
            should_retry=False,
            action="give_up",
            max_attempts=max_attempts,
            missing_data_note=f"{tool_name} unavailable after 2 HTTP 429 retries",
            warning=f"{tool_name} exhausted HTTP 429 retries",
        )

    # 3. Malformed JSON / schema error (1 retry with narrowed limit=10)
    if error_code == "MALFORMED_JSON" or (fault == FaultType.MALFORMED_JSON and not envelope.ok):
        if attempt == 1:
            narrowed = dict(args)
            if tool_name == "search_logs":
                narrowed["limit"] = min(int(narrowed.get("limit", 10)), 10)
            elif tool_name == "get_log_context":
                narrowed["before"] = min(int(narrowed.get("before", 3)), 3)
                narrowed["after"] = min(int(narrowed.get("after", 3)), 3)
            return RecoveryAction(
                should_retry=True,
                action="retry_narrowed",
                max_attempts=2,
                updated_args=narrowed,
                warning=f"{tool_name} returned malformed JSON; retrying with narrowed scope",
            )
        return RecoveryAction(
            should_retry=False,
            action="give_up",
            max_attempts=2,
            missing_data_note=f"{tool_name} skipped due to malformed JSON payload",
            warning=f"{tool_name} malformed JSON persisted after retry",
        )

    # 4. Non-recoverable failure
    if not envelope.ok:
        return RecoveryAction(
            should_retry=False,
            action="give_up",
            max_attempts=attempt,
            missing_data_note=f"{tool_name} failed ({error_code or 'ERROR'})",
            warning="; ".join(envelope.warnings) if envelope.warnings else None,
        )

    # 5. Truncated pagination (1 cursor follow-up if >= 30% token budget remains)
    if envelope.truncated and envelope.next_cursor:
        remaining_tokens = limits.max_tokens_total - budget.tokens_used
        token_ratio = remaining_tokens / float(limits.max_tokens_total)
        if attempt == 1 and token_ratio >= _MIN_REMAINING_TOKEN_RATIO_FOR_CURSOR:
            follow_args = dict(args)
            follow_args["cursor"] = envelope.next_cursor
            return RecoveryAction(
                should_retry=True,
                action="follow_cursor",
                max_attempts=2,
                updated_args=follow_args,
                mark_partial=True,
                warning=f"{tool_name} truncated; fetching 1 follow-up page via cursor",
            )
        return RecoveryAction(
            should_retry=False,
            action="none",
            max_attempts=attempt,
            mark_partial=True,
            missing_data_note=f"{tool_name} response was truncated; additional pages omitted",
        )

    # 6. Legitimate empty result (1 broaden retry x2 capped at 24h or remove query)
    data = envelope.data if isinstance(envelope.data, Mapping) else {}
    entries = data.get("entries")
    is_empty_logs = (
        tool_name == "search_logs"
        and isinstance(entries, list)
        and len(entries) == 0
    )
    if is_empty_logs or fault == FaultType.EMPTY_RESULT:
        if attempt == 1 and tool_name == "search_logs":
            broadened = _broaden_window_args(args, ref)
            if broadened is not None:
                return RecoveryAction(
                    should_retry=True,
                    action="retry_broadened",
                    max_attempts=2,
                    updated_args=broadened,
                    warning=f"{tool_name} returned empty result; broadening query once",
                )
        return RecoveryAction(
            should_retry=False,
            action="none",
            max_attempts=attempt,
            missing_data_note=f"No {tool_name} entries found in requested window",
        )

    return RecoveryAction(should_retry=False, action="none", max_attempts=attempt)


def execute_with_recovery(
    tool_name: str,
    args: Mapping[str, Any],
    call_fn: Callable[[dict[str, Any]], ToolEnvelope[Any]],
    *,
    budget: BudgetState,
    limits: BudgetLimits,
    sleep_enabled: bool = False,
    window_start_dt: datetime | None = None,
    window_end_dt: datetime | None = None,
    reference_utc: datetime | None = None,
) -> tuple[ToolEnvelope[Any], list[dict[str, Any]], list[str], int]:
    """Execute an MCP read tool with bounded retries, cursor follow-up, and stale filtering."""
    current_args = dict(args)
    fault_events: list[dict[str, Any]] = []
    missing_notes: list[str] = []
    last_envelope: ToolEnvelope[Any] = ToolEnvelope(
        ok=False,
        tool=tool_name,
        error_code="BUDGET_EXHAUSTED",
        warnings=["Tool budget exhausted before execution"],
    )
    merged_entries: list[dict[str, Any]] = []
    seen_entry_ids: set[str] = set()
    attempt = 0

    while True:
        exceeded = budget.check_exceeded(limits)
        if exceeded is not None:
            budget.exhausted_reason = exceeded
            missing_notes.append(f"{tool_name} skipped: {exceeded}")
            fault_events.append(
                {
                    "tool": tool_name,
                    "fault_type": "budget_exhausted",
                    "attempt": attempt,
                    "max_attempts": attempt,
                    "action": "budget_exhausted",
                    "backoff_ms": 0,
                    "exhausted": True,
                    "warning": exceeded,
                }
            )
            break

        attempt += 1
        budget.tool_calls_used += 1
        envelope = call_fn(current_args)
        last_envelope = envelope

        # Accumulate paginated log entries across follow_cursor retries.
        if (
            envelope.ok
            and tool_name == "search_logs"
            and isinstance(envelope.data, Mapping)
            and isinstance(envelope.data.get("entries"), list)
        ):
            for entry in envelope.data["entries"]:
                if isinstance(entry, dict):
                    log_id = str(entry.get("log_id", ""))
                    if not log_id or log_id not in seen_entry_ids:
                        if log_id:
                            seen_entry_ids.add(log_id)
                        merged_entries.append(entry)

        recovery = plan_recovery(
            tool_name,
            current_args,
            envelope,
            attempt=attempt,
            budget=budget,
            limits=limits,
            reference_utc=reference_utc,
        )

        # Discard stale-timestamped items across logs, metrics, and deployments.
        if envelope.ok and window_start_dt is not None and window_end_dt is not None:
            if tool_name == "search_logs" and merged_entries:
                kept, discarded = filter_stale_entries(
                    merged_entries,
                    window_start=window_start_dt,
                    window_end=window_end_dt,
                )
                if discarded > 0:
                    merged_entries = kept
                    note = (
                        f"{tool_name}: discarded {discarded} stale entries outside incident window"
                    )
                    missing_notes.append(note)
                    fault_events.append(
                        {
                            "tool": tool_name,
                            "fault_type": str(envelope.fault_injected or FaultType.STALE_TIMESTAMP),
                            "attempt": attempt,
                            "max_attempts": attempt,
                            "action": "discard_stale",
                            "backoff_ms": 0,
                            "exhausted": False,
                            "warning": note,
                        }
                    )
            elif tool_name in {"query_metrics", "get_recent_deployments"} and isinstance(
                envelope.data, Mapping
            ):
                list_key = "points" if tool_name == "query_metrics" else "deployments"
                raw_items = envelope.data.get(list_key)
                if isinstance(raw_items, list) and raw_items:
                    dict_items = [item for item in raw_items if isinstance(item, dict)]
                    kept_items, discarded_items = filter_stale_entries(
                        dict_items,
                        window_start=window_start_dt,
                        window_end=window_end_dt,
                    )
                    if discarded_items > 0:
                        updated_payload = dict(envelope.data)
                        updated_payload[list_key] = kept_items
                        if tool_name == "query_metrics" and not kept_items:
                            updated_payload["anomaly_detected"] = False
                        last_envelope = envelope.model_copy(
                            update={"data": updated_payload, "partial": True}
                        )
                        envelope = last_envelope
                        note = (
                            f"{tool_name}: discarded {discarded_items} stale {list_key} "
                            "outside incident window"
                        )
                        missing_notes.append(note)
                        fault_events.append(
                            {
                                "tool": tool_name,
                                "fault_type": str(
                                    envelope.fault_injected or FaultType.STALE_TIMESTAMP
                                ),
                                "attempt": attempt,
                                "max_attempts": attempt,
                                "action": "discard_stale",
                                "backoff_ms": 0,
                                "exhausted": False,
                                "warning": note,
                            }
                        )

        if recovery.action != "none":
            fault_events.append(
                {
                    "tool": tool_name,
                    "fault_type": str(envelope.fault_injected or envelope.error_code or "unknown"),
                    "attempt": attempt,
                    "max_attempts": recovery.max_attempts,
                    "action": recovery.action,
                    "backoff_ms": recovery.backoff_ms,
                    "exhausted": not recovery.should_retry and recovery.action in {
                        "give_up",
                        "budget_exhausted",
                    },
                    "warning": recovery.warning,
                }
            )

        if recovery.missing_data_note:
            missing_notes.append(recovery.missing_data_note)

        if not recovery.should_retry or recovery.updated_args is None:
            if recovery.mark_partial:
                last_envelope = last_envelope.model_copy(update={"partial": True})
            break

        if sleep_enabled and recovery.backoff_sec > 0.0:
            time.sleep(min(recovery.backoff_sec, 0.5))
        current_args = recovery.updated_args

    if (
        tool_name == "search_logs"
        and last_envelope.ok
        and isinstance(last_envelope.data, Mapping)
    ):
        updated_data = dict(last_envelope.data)
        updated_data["entries"] = merged_entries
        last_envelope = last_envelope.model_copy(update={"data": updated_data})

    return last_envelope, fault_events, missing_notes, attempt
