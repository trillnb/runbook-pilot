"""v0.5 read-only connectors and v1.0 production observability/notification adapters."""

from runbook_pilot.connectors.github import GitHubConnector, GitHubConnectorError
from runbook_pilot.connectors.local_logs import LocalLogConnector
from runbook_pilot.connectors.notifications import (
    SlackApprovalAdapter,
    TelegramApprovalAdapter,
    format_approval_payload,
)
from runbook_pilot.connectors.observability import (
    LokiConnector,
    ObservabilityConnectorError,
    PrometheusConnector,
)

__all__ = [
    "GitHubConnector",
    "GitHubConnectorError",
    "LocalLogConnector",
    "LokiConnector",
    "ObservabilityConnectorError",
    "PrometheusConnector",
    "SlackApprovalAdapter",
    "TelegramApprovalAdapter",
    "format_approval_payload",
]
