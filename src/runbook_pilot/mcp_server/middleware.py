"""MCP tool execution middleware (policy, rate limit, timeout, cap, redaction, fencing, audit)
and ASGI Origin header check middleware for DNS rebinding protection.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from typing import Any, Literal, TypeVar

from runbook_pilot.audit.repository import AuditRepository
from runbook_pilot.schemas import AuditEvent, RedactionSummary, ToolEnvelope
from runbook_pilot.security.policy import (
    PolicyViolationError,
    ToolPolicyRegistry,
    detect_injection_signals,
    wrap_untrusted_telemetry,
)
from runbook_pilot.security.redactor import SessionRedactor, hash_payload

T = TypeVar("T")

_TRUNCABLE_LIST_KEYS = ("entries", "lines", "points", "deployments", "chunks", "items")


def _json_size_bytes(payload: Any) -> int:
    return len(json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str).encode())


def _collect_strings(value: Any, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, Mapping):
        for item in value.values():
            _collect_strings(item, out)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect_strings(item, out)


def _merge_redaction(base: RedactionSummary, extra: RedactionSummary) -> RedactionSummary:
    if not base.applied and not extra.applied:
        return RedactionSummary(applied=False, ruleset_version=base.ruleset_version)
    counts = dict(base.entities)
    for key, val in extra.entities.items():
        counts[key] = counts.get(key, 0) + val
    return RedactionSummary(
        applied=bool(counts),
        ruleset_version=extra.ruleset_version,
        entities=counts,
    )


class MCPToolMiddleware:
    """Enforces RunbookPilot's unified MCP security and reliability pipeline on every tool call."""

    def __init__(
        self,
        *,
        policy: ToolPolicyRegistry,
        redactor: SessionRedactor,
        audit_repo: AuditRepository | None = None,
        enable_writes: bool = False,
        max_payload_bytes: int = 32_768,
        max_log_lines: int = 200,
        tool_timeout_seconds: float = 5.0,
        rate_limit_per_minute: int = 120,
        incident_id: str = "INC-LOCAL",
        thread_id: str = "thread-local",
        actor: str = "agent",
    ) -> None:
        self.policy = policy
        self.redactor = redactor
        self.audit_repo = audit_repo
        self.enable_writes = enable_writes
        self.max_payload_bytes = max_payload_bytes
        self.max_log_lines = min(max_log_lines, 200)
        self.tool_timeout_seconds = tool_timeout_seconds
        self.rate_limit_per_minute = rate_limit_per_minute
        self.incident_id = incident_id
        self.thread_id = thread_id
        self.actor = actor
        self._rate_lock = threading.Lock()
        self._call_times: deque[float] = deque()

    def _allow_rate(self) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._rate_lock:
            while self._call_times and self._call_times[0] < cutoff:
                self._call_times.popleft()
            if len(self._call_times) >= self.rate_limit_per_minute:
                return False
            self._call_times.append(now)
            return True

    def _emit_audit(
        self,
        *,
        event_type: str,
        tool_name: str,
        args: Mapping[str, Any],
        redaction_counts: dict[str, int],
        details: dict[str, Any],
        idempotency_key: str | None = None,
    ) -> None:
        if self.audit_repo is None:
            return
        safe_event_type: Literal["policy_blocked", "action_executed", "tool_called"] = (
            "policy_blocked"
            if event_type == "policy_blocked"
            else "action_executed"
            if event_type == "action_executed"
            else "tool_called"
        )
        event = AuditEvent(
            event_id=f"evt-{uuid.uuid4().hex[:16]}",
            incident_id=self.incident_id,
            thread_id=self.thread_id,
            event_type=safe_event_type,
            actor=self.actor,
            tool_name=tool_name,
            args_hash=hash_payload(dict(args)),
            idempotency_key=idempotency_key,
            redaction_counts=dict(redaction_counts),
            details=details,
        )
        self.audit_repo.append_event(event)

    @staticmethod
    def _parse_base_offset(cursor: Any) -> int:
        if not isinstance(cursor, str) or not cursor.strip():
            return 0
        raw = cursor.strip()
        if raw.startswith("offset:"):
            raw = raw[len("offset:") :]
        return int(raw) if raw.isdigit() else 0

    def _enforce_payload_cap(
        self,
        envelope: ToolEnvelope[Any],
        *,
        max_bytes: int,
        base_offset: int = 0,
    ) -> ToolEnvelope[Any]:
        data = envelope.data
        truncated = envelope.truncated
        warnings = list(envelope.warnings)
        next_cursor = envelope.next_cursor

        if isinstance(data, Mapping):
            capped: dict[str, Any] = dict(data)
            entries_shrunk = False
            for list_key in _TRUNCABLE_LIST_KEYS:
                seq = capped.get(list_key)
                if isinstance(seq, list) and len(seq) > self.max_log_lines:
                    capped[list_key] = seq[: self.max_log_lines]
                    truncated = True
                    if list_key == "entries":
                        entries_shrunk = True
                    warnings.append(
                        f"Payload capped at {self.max_log_lines} items in '{list_key}'"
                    )

            temp = envelope.model_copy(
                update={
                    "data": capped,
                    "truncated": truncated,
                    "next_cursor": next_cursor,
                    "warnings": warnings,
                }
            )
            if _json_size_bytes(temp.model_dump(mode="json")) > max_bytes:
                truncated = True
                # Append warning BEFORE measuring/shrinking so final JSON strictly fits max_bytes.
                cap_warning = f"Payload truncated to enforce {max_bytes}-byte cap"
                if cap_warning not in warnings:
                    warnings.append(cap_warning)

                for list_key in _TRUNCABLE_LIST_KEYS:
                    seq = capped.get(list_key)
                    if not isinstance(seq, list):
                        continue
                    while len(seq) > 0:
                        candidate_cursor = (
                            f"offset:{base_offset + len(capped['entries'])}"
                            if (
                                list_key == "entries"
                                and entries_shrunk
                                and "total_matched" in capped
                                and len(capped["entries"]) < int(capped["total_matched"])
                            )
                            else next_cursor
                        )
                        candidate = envelope.model_copy(
                            update={
                                "data": capped,
                                "truncated": True,
                                "next_cursor": candidate_cursor,
                                "warnings": warnings,
                            }
                        )
                        if _json_size_bytes(candidate.model_dump(mode="json")) <= max_bytes:
                            break
                        seq.pop()
                        if list_key == "entries":
                            entries_shrunk = True

            if (
                entries_shrunk
                and "total_matched" in capped
                and isinstance(capped.get("entries"), list)
                and len(capped["entries"]) < int(capped["total_matched"])
            ):
                next_cursor = f"offset:{base_offset + len(capped['entries'])}"

            envelope = envelope.model_copy(
                update={
                    "data": capped,
                    "truncated": truncated,
                    "next_cursor": next_cursor,
                    "warnings": warnings,
                }
            )
            if _json_size_bytes(envelope.model_dump(mode="json")) > max_bytes:
                envelope = envelope.model_copy(
                    update={
                        "data": None,
                        "truncated": True,
                        "warnings": warnings[:1] if warnings else [],
                    }
                )
        elif _json_size_bytes(envelope.model_dump(mode="json")) > max_bytes:
            fallback_warnings = [
                *warnings[:1],
                f"Payload dropped to enforce {max_bytes}-byte cap",
            ]
            envelope = envelope.model_copy(
                update={
                    "data": None,
                    "truncated": True,
                    "warnings": fallback_warnings,
                }
            )

        if _json_size_bytes(envelope.model_dump(mode="json")) > max_bytes:
            envelope = envelope.model_copy(update={"data": None, "truncated": True, "warnings": []})
        return envelope

    @staticmethod
    def fence_envelope_text(envelope: ToolEnvelope[Any]) -> str:
        """Wrap an envelope's JSON payload in ``<untrusted_telemetry>`` fencing for LLM prompts."""
        serialized = json.dumps(envelope.data, ensure_ascii=False, default=str)
        return wrap_untrusted_telemetry(envelope.tool, serialized)

    def execute(
        self,
        tool_name: str,
        args: Mapping[str, Any],
        handler: Callable[[], ToolEnvelope[Any]],
        *,
        max_bytes_override: int | None = None,
        skip_audit_event_type: bool = False,
    ) -> ToolEnvelope[Any]:
        """Run a tool handler through policy, rate-limit, timeout, cap, redaction, and audit."""
        started = time.monotonic()
        idempotency_key = (
            str(args["idempotency_key"])
            if isinstance(args.get("idempotency_key"), str)
            else None
        )

        # 1. Zero-trust policy allowlist + argument validation
        try:
            self.policy.validate_tool_call(tool_name, args, enable_writes=self.enable_writes)
        except PolicyViolationError as exc:
            self._emit_audit(
                event_type="policy_blocked",
                tool_name=tool_name,
                args=args,
                redaction_counts={},
                details={"reason": str(exc)},
                idempotency_key=idempotency_key,
            )
            return ToolEnvelope(
                ok=False,
                tool=tool_name,
                error_code="POLICY_DENIED",
                warnings=[str(exc)],
            )

        # 2. Rate limiting
        if not self._allow_rate():
            msg = f"Rate limit exceeded ({self.rate_limit_per_minute}/min)"
            self._emit_audit(
                event_type="policy_blocked",
                tool_name=tool_name,
                args=args,
                redaction_counts={},
                details={"reason": msg},
                idempotency_key=idempotency_key,
            )
            return ToolEnvelope(
                ok=False,
                tool=tool_name,
                error_code="RATE_LIMITED",
                retry_after_sec=1.0,
                warnings=[msg],
            )

        # 3. Execute with bounded timeout guard
        executor = ThreadPoolExecutor(max_workers=1)
        try:
            future = executor.submit(handler)
            envelope = future.result(timeout=self.tool_timeout_seconds)
        except FuturesTimeoutError:
            executor.shutdown(wait=False, cancel_futures=True)
            msg = f"Tool execution timed out after {self.tool_timeout_seconds:.1f}s"
            self._emit_audit(
                event_type="tool_called",
                tool_name=tool_name,
                args=args,
                redaction_counts={},
                details={"ok": False, "error_code": "TIMEOUT"},
                idempotency_key=idempotency_key,
            )
            return ToolEnvelope(
                ok=False,
                tool=tool_name,
                error_code="TIMEOUT",
                warnings=[msg],
            )
        finally:
            executor.shutdown(wait=False)

        # 4. Pre-trace PII/Secret redaction (both data and warnings)
        redacted_data, data_redaction = self.redactor.redact_value(envelope.data)
        redacted_warnings_raw, warn_redaction = self.redactor.redact_value(envelope.warnings)
        merged_redaction = _merge_redaction(
            _merge_redaction(envelope.redaction, data_redaction),
            warn_redaction,
        )
        redacted_warnings = (
            list(redacted_warnings_raw)
            if isinstance(redacted_warnings_raw, list)
            else list(envelope.warnings)
        )

        # 5. Untrusted telemetry injection-signal scan
        texts: list[str] = []
        _collect_strings(redacted_data, texts)
        signals: list[str] = []
        seen_signals: set[str] = set()
        for snippet in texts:
            for sig in detect_injection_signals(snippet):
                if sig not in seen_signals:
                    seen_signals.add(sig)
                    signals.append(sig)
        if signals:
            redacted_warnings.append(
                f"Prompt injection signals detected in untrusted telemetry: {', '.join(signals)}"
            )

        envelope = envelope.model_copy(
            update={
                "data": redacted_data,
                "warnings": redacted_warnings,
                "redaction": merged_redaction,
            }
        )

        # 6. Hard payload cap enforcement
        cap_bytes = (
            min(self.max_payload_bytes, max_bytes_override)
            if max_bytes_override is not None
            else self.max_payload_bytes
        )
        envelope = self._enforce_payload_cap(
            envelope,
            max_bytes=cap_bytes,
            base_offset=self._parse_base_offset(args.get("cursor")),
        )

        # 7. Append-only audit emission (zero raw PII/secrets)
        duration_ms = round((time.monotonic() - started) * 1000.0, 2)
        if not skip_audit_event_type:
            self._emit_audit(
                event_type="tool_called",
                tool_name=tool_name,
                args=args,
                redaction_counts=envelope.redaction.entities,
                details={
                    "ok": envelope.ok,
                    "partial": envelope.partial,
                    "truncated": envelope.truncated,
                    "error_code": envelope.error_code,
                    "fault_injected": (
                        str(envelope.fault_injected) if envelope.fault_injected else None
                    ),
                    "injection_signals": signals,
                    "duration_ms": duration_ms,
                },
                idempotency_key=idempotency_key,
            )

        return envelope


def _normalize_origin(origin: str) -> str:
    return origin.strip().rstrip("/").lower()


class OriginCheckMiddleware:
    """ASGI middleware enforcing strict Origin allowlist checks (HTTP 403 on mismatch)."""

    def __init__(self, app: Any, allowed_origins: Sequence[str]) -> None:
        self.app = app
        self.allowed_origins: frozenset[str] = frozenset(
            _normalize_origin(o) for o in allowed_origins if o.strip()
        )

    async def __call__(
        self,
        scope: MutableMapping[str, Any],
        receive: Any,
        send: Any,
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        headers: list[tuple[bytes, bytes]] = list(scope.get("headers", ()))
        origin_values = [
            val.decode("latin-1") for key, val in headers if key.lower() == b"origin"
        ]
        if origin_values:
            invalid_origin = len(origin_values) > 1 or any(
                _normalize_origin(val) not in self.allowed_origins for val in origin_values
            )
            if invalid_origin:
                body = json.dumps(
                    {
                        "error": "forbidden_origin",
                        "message": "Origin header rejected by MCP DNS rebinding policy",
                    }
                ).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": 403,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode("ascii")),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
                return

        await self.app(scope, receive, send)
