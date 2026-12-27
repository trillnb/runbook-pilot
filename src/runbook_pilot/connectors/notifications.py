"""v1.0 HITL webhook adapters for Slack and Telegram (constant-time signature verification)."""

from __future__ import annotations

import hashlib
import hmac
import time
from collections.abc import Mapping
from typing import Any

from runbook_pilot.schemas import ApprovalDecision, ProposedAction
from runbook_pilot.security.redactor import SessionRedactor


def format_approval_payload(
    pending_action: ProposedAction,
    *,
    incident_id: str,
    thread_id: str,
    redactor: SessionRedactor,
) -> dict[str, Any]:
    """Return a pre-redacted, channel-neutral HITL approval card payload."""
    redacted_reason, _ = redactor.redact_text(pending_action.reason)
    redacted_preview, _ = redactor.redact_text(pending_action.dry_run_preview)
    redacted_viols_raw, _ = redactor.redact_value(pending_action.blueprint_violations)
    redacted_viols = (
        [str(v) for v in redacted_viols_raw] if isinstance(redacted_viols_raw, list) else []
    )
    return {
        "incident_id": incident_id,
        "thread_id": thread_id,
        "tool_name": pending_action.tool_name,
        "service": pending_action.service,
        "reason": redacted_reason,
        "dry_run_preview": redacted_preview,
        "blast_radius": pending_action.blast_radius.value,
        "blueprint_violations": redacted_viols,
        "evidence_refs": list(pending_action.evidence_refs),
        "idempotency_key": pending_action.idempotency_key,
    }


class SlackApprovalAdapter:
    """Slack interactive HITL webhook verifier & formatter (``v0=HMAC-SHA256``)."""

    def __init__(self, signing_secret: str, *, replay_window_sec: int = 300) -> None:
        if not signing_secret.strip():
            raise ValueError("Slack signing_secret must not be empty")
        self._secret = signing_secret.encode("utf-8")
        self.replay_window_sec = replay_window_sec

    def build_message(
        self,
        pending_action: ProposedAction,
        *,
        incident_id: str,
        thread_id: str,
        redactor: SessionRedactor,
    ) -> dict[str, Any]:
        card = format_approval_payload(
            pending_action,
            incident_id=incident_id,
            thread_id=thread_id,
            redactor=redactor,
        )
        violations_line = (
            "; ".join(card["blueprint_violations"])
            if card["blueprint_violations"]
            else "None (Org Blueprints allow)"
        )
        return {
            "text": f"HITL approval requested: {card['tool_name']} on {card['service']}",
            "blocks": [
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            f"*RunbookPilot HITL Approval*\n"
                            f"Incident: `{card['incident_id']}` | Thread: `{card['thread_id']}`\n"
                            f"Action: `{card['tool_name']}` on `{card['service']}`\n"
                            f"Blast radius: `{card['blast_radius']}`\n"
                            f"Blueprint checks: {violations_line}\n"
                            f"Idempotency key: `{card['idempotency_key'][:16]}...`\n"
                            f"Reason: {card['reason']}"
                        ),
                    },
                },
                {
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "style": "primary",
                            "text": {"type": "plain_text", "text": "Approve"},
                            "action_id": "runbookpilot_approve",
                            "value": f"approve:{card['thread_id']}:{card['idempotency_key']}",
                        },
                        {
                            "type": "button",
                            "style": "danger",
                            "text": {"type": "plain_text", "text": "Reject"},
                            "action_id": "runbookpilot_reject",
                            "value": f"reject:{card['thread_id']}:{card['idempotency_key']}",
                        },
                    ],
                },
            ],
        }

    def verify_signature(
        self,
        body: bytes,
        timestamp: str,
        signature: str,
        *,
        now_epoch: int | None = None,
    ) -> bool:
        """Verify Slack ``X-Slack-Signature`` with replay window and ``hmac.compare_digest``."""
        ts_clean = timestamp.strip()
        sig_clean = signature.strip()
        if not ts_clean.isdigit() or not sig_clean.startswith("v0="):
            return False
        now = int(time.time()) if now_epoch is None else now_epoch
        if abs(now - int(ts_clean)) > self.replay_window_sec:
            return False
        base = f"v0:{ts_clean}:".encode() + body
        expected = "v0=" + hmac.new(self._secret, base, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, sig_clean)

    def parse_decision(
        self,
        payload: Mapping[str, Any],
        *,
        redactor: SessionRedactor | None = None,
    ) -> ApprovalDecision:
        """Parse a verified Slack interaction payload into a pre-redacted ``ApprovalDecision``."""
        actions = payload.get("actions")
        if not isinstance(actions, list) or not actions or not isinstance(actions[0], Mapping):
            raise ValueError("Invalid Slack approval payload: missing actions")
        action_id = str(actions[0].get("action_id", ""))
        if action_id == "runbookpilot_approve":
            approved = True
        elif action_id == "runbookpilot_reject":
            approved = False
        else:
            raise ValueError(f"Unsupported Slack action_id: {action_id!r}")

        user_obj = payload.get("user")
        raw_approver = (
            str(user_obj.get("username") or user_obj.get("id") or "slack-user")
            if isinstance(user_obj, Mapping)
            else "slack-user"
        )
        raw_reason = str(payload.get("reason", ""))
        if redactor is not None:
            raw_approver, _ = redactor.redact_text(raw_approver)
            raw_reason, _ = redactor.redact_text(raw_reason)
        return ApprovalDecision(
            approved=approved,
            approver=raw_approver[:128],
            reason=raw_reason[:1024],
            override_blueprint=(payload.get("override_blueprint") is True),
        )


class TelegramApprovalAdapter:
    """Telegram Bot API webhook HITL verifier & formatter."""

    def __init__(self, webhook_secret: str) -> None:
        if not webhook_secret.strip():
            raise ValueError("Telegram webhook_secret must not be empty")
        self._secret = webhook_secret.strip()

    def build_message(
        self,
        pending_action: ProposedAction,
        *,
        incident_id: str,
        thread_id: str,
        redactor: SessionRedactor,
    ) -> dict[str, Any]:
        card = format_approval_payload(
            pending_action,
            incident_id=incident_id,
            thread_id=thread_id,
            redactor=redactor,
        )
        return {
            "text": (
                f"RunbookPilot HITL Approval\n"
                f"Incident: {card['incident_id']} | Thread: {card['thread_id']}\n"
                f"Action: {card['tool_name']} on {card['service']} "
                f"(blast={card['blast_radius']})\n"
                f"Key: {card['idempotency_key'][:16]}...\n"
                f"Reason: {card['reason']}"
            ),
            "reply_markup": {
                "inline_keyboard": [
                    [
                        {
                            "text": "Approve",
                            "callback_data": f"approve:{card['thread_id']}",
                        },
                        {
                            "text": "Reject",
                            "callback_data": f"reject:{card['thread_id']}",
                        },
                    ]
                ]
            },
        }

    def verify_secret_token(self, header_value: str | None) -> bool:
        """Verify ``X-Telegram-Bot-Api-Secret-Token`` in constant time."""
        if header_value is None:
            return False
        return hmac.compare_digest(header_value.strip(), self._secret)

    def parse_decision(
        self,
        payload: Mapping[str, Any],
        *,
        redactor: SessionRedactor | None = None,
    ) -> ApprovalDecision:
        """Parse a verified Telegram ``callback_query`` into a validated ``ApprovalDecision``."""
        cb = payload.get("callback_query")
        if not isinstance(cb, Mapping):
            raise ValueError("Invalid Telegram payload: missing callback_query")
        data = str(cb.get("data", ""))
        if data.startswith("approve:"):
            approved = True
        elif data.startswith("reject:"):
            approved = False
        else:
            raise ValueError(f"Unsupported Telegram callback_data: {data!r}")

        sender = cb.get("from")
        raw_approver = (
            str(sender.get("username") or sender.get("id") or "telegram-user")
            if isinstance(sender, Mapping)
            else "telegram-user"
        )
        raw_reason = str(payload.get("reason", ""))
        if redactor is not None:
            raw_approver, _ = redactor.redact_text(raw_approver)
            raw_reason, _ = redactor.redact_text(raw_reason)
        return ApprovalDecision(
            approved=approved,
            approver=raw_approver[:128],
            reason=raw_reason[:1024],
            override_blueprint=(payload.get("override_blueprint") is True),
        )
