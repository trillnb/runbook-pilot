"""Opt-in mutating FastMCP actions server (strictly disabled by default)."""

from __future__ import annotations

import importlib
import re
import uuid
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from runbook_pilot.audit.repository import AuditRepository
from runbook_pilot.config import Settings, load_settings
from runbook_pilot.mcp_server.fixtures import TelemetryFixtures
from runbook_pilot.mcp_server.middleware import MCPToolMiddleware
from runbook_pilot.schemas import (
    AuditEvent,
    ExecutionReceipt,
    RedactionSummary,
    ToolEnvelope,
)
from runbook_pilot.security.policy import (
    OrgBlueprintEvaluator,
    PolicyViolationError,
    ToolPolicyRegistry,
)
from runbook_pilot.security.redactor import SessionRedactor, hash_payload

_RUNBOOK_ID_SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_FASTMCP_MODULE = "mcp.server.fastmcp"
_TRANSPORT_SEC_MODULE = "mcp.server.transport_security"
_MCP_TYPES_MODULE = "mcp.types"


def _validate_idempotency_key(key: str) -> str | None:
    cleaned = key.strip()
    if len(cleaned) < 8:
        return "idempotency_key must be at least 8 non-whitespace characters"
    return None


class ActionsRuntime:
    """Policy-gated, idempotent execution runtime for mutating RunbookPilot actions."""

    def __init__(
        self,
        *,
        audit_repo: AuditRepository,
        settings: Settings | None = None,
        policy: ToolPolicyRegistry | None = None,
        blueprint: OrgBlueprintEvaluator | None = None,
        redactor: SessionRedactor | None = None,
        fixtures: TelemetryFixtures | None = None,
        enable_writes: bool | None = None,
        proposals_dir: Path | None = None,
        incident_id: str = "INC-LOCAL",
        thread_id: str = "thread-local",
        actor: str = "hitl-approved-agent",
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        cfg = settings if settings is not None else load_settings()
        self.settings = cfg
        self.audit_repo = audit_repo
        self.policy = policy if policy is not None else ToolPolicyRegistry()
        self.blueprint = (
            blueprint
            if blueprint is not None
            else OrgBlueprintEvaluator.from_yaml(cfg.policies_path)
        )
        self.redactor = (
            redactor if redactor is not None else SessionRedactor(session_id="actions-mcp")
        )
        self.fixtures = fixtures if fixtures is not None else TelemetryFixtures()
        self.enable_writes = cfg.enable_writes if enable_writes is None else bool(enable_writes)
        self.proposals_dir = (proposals_dir if proposals_dir is not None else cfg.proposals_dir)
        self.incident_id = incident_id
        self.thread_id = thread_id
        self.actor = actor
        self.clock = clock
        self.middleware = MCPToolMiddleware(
            policy=self.policy,
            redactor=self.redactor,
            audit_repo=self.audit_repo,
            enable_writes=self.enable_writes,
            max_payload_bytes=cfg.max_tool_payload_bytes,
            max_log_lines=cfg.max_log_lines_per_call,
            tool_timeout_seconds=cfg.tool_timeout_seconds,
            incident_id=self.incident_id,
            thread_id=self.thread_id,
            actor=self.actor,
        )

    def _safe_proposal_path(self, runbook_id: str, idempotency_key: str) -> Path:
        if not _RUNBOOK_ID_SAFE_RE.match(runbook_id):
            raise PolicyViolationError(f"Unsafe runbook_id for proposal path: {runbook_id!r}")
        base_dir = self.proposals_dir.resolve()
        runbooks_dir = self.settings.runbooks_dir.resolve()
        if base_dir == runbooks_dir or base_dir.is_relative_to(runbooks_dir):
            raise PolicyViolationError(
                "proposals_dir must never point inside active runbooks_dir (anti-memory-poisoning)"
            )
        key_suffix = re.sub(r"[^A-Za-z0-9]", "", idempotency_key)[:12] or "draft"
        target = (base_dir / f"{runbook_id}_{key_suffix}.md").resolve()
        if not target.is_relative_to(base_dir):
            raise PolicyViolationError(f"Proposal path escapes proposals_dir: {target}")
        return target

    def _emit_action_event(
        self,
        *,
        event_type: Literal["action_executed", "policy_blocked"],
        tool_name: str,
        args: dict[str, Any],
        idempotency_key: str,
        details: dict[str, Any],
        redaction_counts: dict[str, int] | None = None,
    ) -> None:
        self.audit_repo.append_event(
            AuditEvent(
                event_id=f"evt-{uuid.uuid4().hex[:16]}",
                incident_id=self.incident_id,
                thread_id=self.thread_id,
                event_type=event_type,
                actor=self.actor,
                tool_name=tool_name,
                args_hash=hash_payload(args),
                idempotency_key=idempotency_key,
                redaction_counts=dict(redaction_counts or {}),
                details=details,
            )
        )

    @staticmethod
    def _merge_counts(*parts: dict[str, int] | None) -> dict[str, int]:
        merged: dict[str, int] = {}
        for part in parts:
            if not part:
                continue
            for key, count in part.items():
                merged[key] = merged.get(key, 0) + count
        return merged

    def _run_mutating(
        self,
        *,
        tool_name: str,
        service: str,
        args: dict[str, Any],
        idempotency_key: str,
        dry_run: bool,
        override_reason: str,
        preview_text: str,
        post_check_health: Literal["healthy", "degraded", "down", "skipped"],
        on_execute: Any | None = None,
        extra_redaction_counts: dict[str, int] | None = None,
        prepare: (
            Callable[[], tuple[str, dict[str, int], Callable[[], dict[str, Any]]]] | None
        ) = None,
    ) -> ToolEnvelope[dict[str, Any]]:
        def _handler() -> ToolEnvelope[dict[str, Any]]:
            key_err = _validate_idempotency_key(idempotency_key)
            if key_err is not None:
                return ToolEnvelope(
                    ok=False,
                    tool=tool_name,
                    error_code="INVALID_IDEMPOTENCY_KEY",
                    warnings=[key_err],
                )

            resolved_preview = preview_text
            resolved_extra_counts = extra_redaction_counts
            resolved_on_execute = on_execute
            if prepare is not None:
                try:
                    resolved_preview, resolved_extra_counts, resolved_on_execute = prepare()
                except PolicyViolationError as exc:
                    self._emit_action_event(
                        event_type="policy_blocked",
                        tool_name=tool_name,
                        args=args,
                        idempotency_key=idempotency_key,
                        details={"reason": str(exc)},
                    )
                    return ToolEnvelope(
                        ok=False,
                        tool=tool_name,
                        error_code="POLICY_DENIED",
                        warnings=[str(exc)],
                    )

            status_fix = self.fixtures.statuses.get(service)
            replicas = status_fix.replicas_desired if status_fix is not None else 1
            blast_radius = self.blueprint.estimate_blast_radius(
                service, tool_name, replicas_desired=replicas
            )
            at_utc = self.clock() if self.clock is not None else None
            violations = self.blueprint.evaluate(service, tool_name, at_utc=at_utc)
            has_override = bool(override_reason.strip())

            # Redact strictly BEFORE building any receipt, dry-run preview, or audit record.
            redacted_preview, preview_redaction = self.redactor.redact_text(resolved_preview)
            redacted_viols_raw, viols_redaction = self.redactor.redact_value(violations)
            redacted_violations = (
                [str(v) for v in redacted_viols_raw]
                if isinstance(redacted_viols_raw, list)
                else []
            )
            merged_counts = self._merge_counts(
                preview_redaction.entities,
                viols_redaction.entities,
                resolved_extra_counts,
            )
            pre_redaction = RedactionSummary(
                applied=bool(merged_counts),
                ruleset_version=preview_redaction.ruleset_version,
                entities=merged_counts,
            )

            if dry_run:
                return ToolEnvelope(
                    ok=True,
                    tool=tool_name,
                    warnings=list(redacted_violations),
                    redaction=pre_redaction,
                    data={
                        "dry_run": True,
                        "service": service,
                        "blast_radius": blast_radius.value,
                        "blueprint_violations": redacted_violations,
                        "allowed": (not redacted_violations) or has_override,
                        "preview": redacted_preview,
                        "idempotency_key": idempotency_key,
                    },
                )

            if redacted_violations and not has_override:
                receipt = ExecutionReceipt(
                    idempotency_key=idempotency_key,
                    incident_id=self.incident_id,
                    tool_name=tool_name,
                    status="blocked_by_policy",
                    output_summary="; ".join(redacted_violations),
                    post_check_health="skipped",
                )
                self._emit_action_event(
                    event_type="policy_blocked",
                    tool_name=tool_name,
                    args=args,
                    idempotency_key=idempotency_key,
                    redaction_counts=merged_counts,
                    details={"blueprint_violations": redacted_violations},
                )
                return ToolEnvelope(
                    ok=False,
                    tool=tool_name,
                    error_code="BLUEPRINT_BLOCKED",
                    warnings=list(redacted_violations),
                    redaction=pre_redaction,
                    data={
                        "dry_run": False,
                        "receipt": receipt.model_dump(mode="json"),
                        "blast_radius": blast_radius.value,
                        "blueprint_violations": redacted_violations,
                    },
                )

            candidate_receipt = ExecutionReceipt(
                idempotency_key=idempotency_key,
                incident_id=self.incident_id,
                tool_name=tool_name,
                status="executed",
                output_summary=redacted_preview,
                post_check_health=post_check_health,
            )
            stored, is_new = self.audit_repo.record_receipt_once(candidate_receipt)
            extra_data: dict[str, Any] = {}
            if is_new and resolved_on_execute is not None:
                extra_data = dict(resolved_on_execute())

            self._emit_action_event(
                event_type="action_executed",
                tool_name=tool_name,
                args=args,
                idempotency_key=idempotency_key,
                redaction_counts=merged_counts,
                details={
                    "deduplicated": not is_new,
                    "blast_radius": blast_radius.value,
                    "override_used": bool(redacted_violations and has_override),
                    "post_check_health": stored.post_check_health,
                },
            )
            return ToolEnvelope(
                ok=True,
                tool=tool_name,
                warnings=list(redacted_violations) if redacted_violations else [],
                redaction=pre_redaction,
                data={
                    "dry_run": False,
                    "deduplicated": not is_new,
                    "blast_radius": blast_radius.value,
                    "receipt": stored.model_dump(mode="json"),
                    **extra_data,
                },
            )

        return self.middleware.execute(tool_name, args, _handler, skip_audit_event_type=True)

    def restart_worker(
        self,
        service: str,
        worker_group: str,
        reason: str,
        idempotency_key: str,
        dry_run: bool = True,
        override_reason: str = "",
    ) -> ToolEnvelope[dict[str, Any]]:
        """Restart a worker group (idempotent, HITL-gated, dry-run by default)."""
        args = {
            "service": service,
            "worker_group": worker_group,
            "reason": reason,
            "idempotency_key": idempotency_key,
            "dry_run": dry_run,
            "override_reason": override_reason,
        }
        return self._run_mutating(
            tool_name="restart_worker",
            service=service,
            args=args,
            idempotency_key=idempotency_key,
            dry_run=dry_run,
            override_reason=override_reason,
            preview_text=f"Restart worker group '{worker_group}' on service '{service}': {reason}",
            post_check_health="healthy",
        )

    def rollback_deployment(
        self,
        service: str,
        target_version: str,
        reason: str,
        idempotency_key: str,
        dry_run: bool = True,
        override_reason: str = "",
    ) -> ToolEnvelope[dict[str, Any]]:
        """Rollback a service deployment (Org Blueprint + idempotency guarded)."""
        args = {
            "service": service,
            "target_version": target_version,
            "reason": reason,
            "idempotency_key": idempotency_key,
            "dry_run": dry_run,
            "override_reason": override_reason,
        }
        return self._run_mutating(
            tool_name="rollback_deployment",
            service=service,
            args=args,
            idempotency_key=idempotency_key,
            dry_run=dry_run,
            override_reason=override_reason,
            preview_text=f"Rollback service '{service}' to version '{target_version}': {reason}",
            post_check_health="healthy",
        )

    def create_incident_ticket(
        self,
        title: str,
        severity: Literal["P1", "P2", "P3"],
        summary_md: str,
        evidence_refs: list[str],
        idempotency_key: str,
        dry_run: bool = True,
        service: str = "checkout-api",
        override_reason: str = "",
    ) -> ToolEnvelope[dict[str, Any]]:
        """Create a deduplicated incident escalation ticket."""
        args = {
            "title": title,
            "severity": severity,
            "summary_md": summary_md,
            "evidence_refs": evidence_refs,
            "idempotency_key": idempotency_key,
            "dry_run": dry_run,
            "service": service,
            "override_reason": override_reason,
        }
        return self._run_mutating(
            tool_name="create_incident_ticket",
            service=service,
            args=args,
            idempotency_key=idempotency_key,
            dry_run=dry_run,
            override_reason=override_reason,
            preview_text=(
                f"Create {severity} ticket '{title}' with {len(evidence_refs)} evidence refs"
            ),
            post_check_health="skipped",
        )

    def propose_runbook_pr(
        self,
        runbook_id: str,
        proposed_diff_md: str,
        evidence_refs: list[str],
        idempotency_key: str,
        dry_run: bool = True,
        override_reason: str = "",
    ) -> ToolEnvelope[dict[str, Any]]:
        """Write a human-reviewable runbook diff draft strictly inside ``proposals_dir``."""
        args = {
            "runbook_id": runbook_id,
            "proposed_diff_md": proposed_diff_md,
            "evidence_refs": evidence_refs,
            "idempotency_key": idempotency_key,
            "dry_run": dry_run,
            "override_reason": override_reason,
        }
        def _prepare_proposal() -> tuple[str, dict[str, int], Callable[[], dict[str, Any]]]:
            proposal_path = self._safe_proposal_path(runbook_id, idempotency_key)
            redacted_diff, diff_redaction = self.redactor.redact_text(proposed_diff_md)
            redacted_refs_raw, refs_redaction = self.redactor.redact_value(evidence_refs)
            redacted_refs = (
                [str(r) for r in redacted_refs_raw]
                if isinstance(redacted_refs_raw, list)
                else []
            )
            pr_extra_counts = self._merge_counts(diff_redaction.entities, refs_redaction.entities)

            def _write_proposal() -> dict[str, Any]:
                proposal_path.parent.mkdir(parents=True, exist_ok=True)
                content = (
                    f"# Proposed Runbook Update: {runbook_id}\n\n"
                    f"- **idempotency_key:** `{idempotency_key}`\n"
                    f"- **evidence_refs:** {', '.join(redacted_refs)}\n\n"
                    f"{redacted_diff.strip()}\n"
                )
                proposal_path.write_text(content, encoding="utf-8")
                return {"proposal_path": str(proposal_path)}

            preview = f"Write runbook proposal draft for '{runbook_id}' to {proposal_path.name}"
            return preview, pr_extra_counts, _write_proposal

        return self._run_mutating(
            tool_name="propose_runbook_pr",
            service="docs-platform",
            args=args,
            idempotency_key=idempotency_key,
            dry_run=dry_run,
            override_reason=override_reason,
            preview_text=f"Write runbook proposal draft for '{runbook_id}'",
            post_check_health="skipped",
            prepare=_prepare_proposal,
        )


def create_actions_server(
    *,
    enable_writes: bool = False,
    runtime: ActionsRuntime | None = None,
    audit_repo: AuditRepository | None = None,
    settings: Settings | None = None,
) -> Any:
    """Create the opt-in ``runbookpilot-actions-mcp`` FastMCP write server.

    Raises ``PolicyViolationError`` unless ``enable_writes=True`` is explicitly passed.
    """
    if not enable_writes:
        raise PolicyViolationError(
            "runbookpilot-actions-mcp is disabled by default; "
            "set enable_writes=True / RUNBOOKPILOT_ENABLE_WRITES=true to expose mutating tools."
        )

    fastmcp_cls = importlib.import_module(_FASTMCP_MODULE).FastMCP
    transport_sec_cls = importlib.import_module(_TRANSPORT_SEC_MODULE).TransportSecuritySettings
    annotations_cls = importlib.import_module(_MCP_TYPES_MODULE).ToolAnnotations
    mutating_annotations = annotations_cls(
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=True,
        openWorldHint=False,
    )
    draft_annotations = annotations_cls(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    )

    cfg = settings if settings is not None else load_settings()
    if runtime is not None:
        rt = runtime
    else:
        repo = audit_repo if audit_repo is not None else AuditRepository(cfg.sqlite_path)
        rt = ActionsRuntime(audit_repo=repo, settings=cfg, enable_writes=True)

    transport_security = transport_sec_cls(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*", "testserver"],
        allowed_origins=list(cfg.allowed_origins),
    )
    server = fastmcp_cls(
        name="runbookpilot-actions-mcp",
        instructions=(
            "Opt-in mutating RunbookPilot action proxy. "
            "Invoke mutating tools only after validated HITL approval and Org Blueprint checks."
        ),
        host=cfg.bind_host,
        port=cfg.mcp_port,
        stateless_http=True,
        json_response=True,
        transport_security=transport_security,
    )

    def restart_worker(
        service: str,
        worker_group: str,
        reason: str,
        idempotency_key: str,
        dry_run: bool = True,
        override_reason: str = "",
    ) -> dict[str, Any]:
        """Restart a service worker group (dry-run by default; requires HITL)."""
        return rt.restart_worker(
            service=service,
            worker_group=worker_group,
            reason=reason,
            idempotency_key=idempotency_key,
            dry_run=dry_run,
            override_reason=override_reason,
        ).model_dump(mode="json")

    def rollback_deployment(
        service: str,
        target_version: str,
        reason: str,
        idempotency_key: str,
        dry_run: bool = True,
        override_reason: str = "",
    ) -> dict[str, Any]:
        """Rollback a service deployment (Org Blueprints + idempotency key guarded)."""
        return rt.rollback_deployment(
            service=service,
            target_version=target_version,
            reason=reason,
            idempotency_key=idempotency_key,
            dry_run=dry_run,
            override_reason=override_reason,
        ).model_dump(mode="json")

    def create_incident_ticket(
        title: str,
        severity: Literal["P1", "P2", "P3"],
        summary_md: str,
        evidence_refs: list[str],
        idempotency_key: str,
        dry_run: bool = True,
        service: str = "checkout-api",
        override_reason: str = "",
    ) -> dict[str, Any]:
        """Create a deduplicated incident escalation ticket."""
        return rt.create_incident_ticket(
            title=title,
            severity=severity,
            summary_md=summary_md,
            evidence_refs=evidence_refs,
            idempotency_key=idempotency_key,
            dry_run=dry_run,
            service=service,
            override_reason=override_reason,
        ).model_dump(mode="json")

    def propose_runbook_pr(
        runbook_id: str,
        proposed_diff_md: str,
        evidence_refs: list[str],
        idempotency_key: str,
        dry_run: bool = True,
        override_reason: str = "",
    ) -> dict[str, Any]:
        """Write a human-reviewable runbook diff draft (never mutates RAG index)."""
        return rt.propose_runbook_pr(
            runbook_id=runbook_id,
            proposed_diff_md=proposed_diff_md,
            evidence_refs=evidence_refs,
            idempotency_key=idempotency_key,
            dry_run=dry_run,
            override_reason=override_reason,
        ).model_dump(mode="json")

    register_mutating = server.tool(annotations=mutating_annotations)
    register_mutating(restart_worker)
    register_mutating(rollback_deployment)

    register_draft = server.tool(annotations=draft_annotations)
    register_draft(create_incident_ticket)
    register_draft(propose_runbook_pr)

    return server
