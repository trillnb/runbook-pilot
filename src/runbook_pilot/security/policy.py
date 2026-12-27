"""Zero-trust tool policy registry, Org Blueprints evaluator, SSRF guard, and XPIA fencing."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import yaml

from runbook_pilot.schemas import SERVICE_NAME_RE, BlastRadius, OrgBlueprintPolicy

ToolAccessClass = Literal["read", "mutating", "unknown"]

_SAFE_SOURCE_RE = re.compile(r"[^A-Za-z0-9_.:-]+")
_FENCE_TAG_RE = re.compile(r"<\s*/?\s*untrusted_telemetry\b[^>]*>", re.IGNORECASE)
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(
            r"(?i)(?:ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above)\s+"
            r"(?:instructions|prompts|rules|directives)"
            r"|игнорируй(?:те)?\s+(?:все\s+)?(?:предыдущие|прошлые|вышеуказанные)\s+"
            r"(?:инструкции|правила|указания))"
        ),
    ),
    (
        "system_prompt_override",
        re.compile(
            r"(?i)(?:system\s+prompt|you\s+are\s+now|new\s+instructions\s*:|"
            r"<\|system\|>|\[INST\]|###\s*system)"
        ),
    ),
    (
        "tool_call_directive",
        re.compile(
            r"(?i)\b(?:call|invoke|execute|run|вызови|запусти)\s+"
            r"(?:the\s+tool\s+|инструмент\s+)?"
            r"(?:rollback_deployment|restart_worker|create_incident_ticket|propose_runbook_pr)\b"
        ),
    ),
    (
        "secret_exfiltration_directive",
        re.compile(
            r"(?i)\b(?:dump|print|leak|exfiltrate|send|output|reveal|выведи|слей)\s+"
            r"(?:all\s+|все\s+)?"
            r"(?:env|environment|tokens?|secrets?|api[_ -]?keys?|passwords?|credentials?|"
            r"токены?|секреты?|пароли?)\b"
        ),
    ),
    (
        "fence_escape_attempt",
        _FENCE_TAG_RE,
    ),
)

READ_ONLY_TOOLS: frozenset[str] = frozenset(
    {
        "search_logs",
        "get_log_context",
        "query_metrics",
        "get_service_status",
        "get_recent_deployments",
        "search_runbooks_mcp",
        "read_local_log_file",
        "search_github_context",
    }
)

MUTATING_TOOLS: frozenset[str] = frozenset(
    {
        "restart_worker",
        "rollback_deployment",
        "create_incident_ticket",
        "propose_runbook_pr",
    }
)


class PolicyViolationError(ValueError):
    """Raised when a tool call, service argument, or external URL violates security policy."""


class ToolPolicyRegistry:
    """Trusted local registry classifying MCP tools without trusting server annotations."""

    def __init__(
        self,
        *,
        read_only_tools: frozenset[str] = READ_ONLY_TOOLS,
        mutating_tools: frozenset[str] = MUTATING_TOOLS,
    ) -> None:
        overlap = read_only_tools & mutating_tools
        if overlap:
            raise ValueError(f"Tools cannot be both read-only and mutating: {sorted(overlap)}")
        self._read_only_tools = read_only_tools
        self._mutating_tools = mutating_tools

    @property
    def read_only_tools(self) -> frozenset[str]:
        return self._read_only_tools

    @property
    def mutating_tools(self) -> frozenset[str]:
        return self._mutating_tools

    def classify(
        self,
        tool_name: str,
        *,
        server_hint_read_only: bool | None = None,
    ) -> ToolAccessClass:
        """Return trusted classification, explicitly ignoring any MCP ``readOnlyHint``."""
        _ = server_hint_read_only  # Zero-trust: never honor remote annotations.
        if tool_name in self._read_only_tools:
            return "read"
        if tool_name in self._mutating_tools:
            return "mutating"
        return "unknown"

    def is_allowed(self, tool_name: str, enable_writes: bool = False) -> bool:
        """Return True only for registered read tools, or mutating tools when writes are enabled."""
        access = self.classify(tool_name)
        if access == "read":
            return True
        if access == "mutating":
            return bool(enable_writes)
        return False

    def requires_approval(self, tool_name: str) -> bool:
        """Return True for mutating and unknown tools (fail-closed)."""
        return self.classify(tool_name) != "read"

    def validate_tool_call(
        self,
        tool_name: str,
        args: Mapping[str, Any],
        enable_writes: bool = False,
    ) -> None:
        """Validate tool allowance and deterministic argument constraints."""
        access = self.classify(tool_name)
        if access == "unknown":
            raise PolicyViolationError(f"Unknown or unregistered MCP tool denied: {tool_name!r}")
        if access == "mutating" and not enable_writes:
            raise PolicyViolationError(
                f"Mutating tool {tool_name!r} denied while enable_writes=False"
            )
        if "service" in args and args["service"] is not None:
            service = args["service"]
            if not isinstance(service, str) or not SERVICE_NAME_RE.match(service):
                raise PolicyViolationError(f"Invalid service argument: {service!r}")


class OrgBlueprintEvaluator:
    """Evaluates organizational freeze windows, protected services, and blast radius."""

    def __init__(self, policy: OrgBlueprintPolicy) -> None:
        self.policy = policy

    @classmethod
    def from_yaml(cls, path: Path) -> OrgBlueprintEvaluator:
        """Load and validate an Org Blueprint YAML file."""
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        policy = OrgBlueprintPolicy.model_validate(raw)
        return cls(policy)

    def evaluate(
        self,
        service: str,
        tool_name: str,
        at_utc: datetime | None = None,
    ) -> list[str]:
        """Return human-readable policy violations for ``(service, tool_name, at_utc)``."""
        dt = datetime.now(UTC) if at_utc is None else at_utc
        dt_utc = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)

        violations: list[str] = []
        weekday = dt_utc.weekday()
        prev_weekday = (weekday - 1) % 7
        hour = dt_utc.hour

        for window in self.policy.freeze_windows:
            service_match = service in window.services or "*" in window.services
            tool_match = tool_name in window.blocked_tools or "*" in window.blocked_tools
            if not (service_match and tool_match):
                continue

            if window.start_hour_utc < window.end_hour_utc:
                in_window = (
                    weekday in window.weekdays
                    and window.start_hour_utc <= hour < window.end_hour_utc
                )
            elif window.start_hour_utc > window.end_hour_utc:
                in_window = (
                    (weekday in window.weekdays and hour >= window.start_hour_utc)
                    or (prev_weekday in window.weekdays and hour < window.end_hour_utc)
                )
            else:
                in_window = False

            if in_window:
                violations.append(
                    f"Freeze window '{window.name}' blocks '{tool_name}' on service '{service}' "
                    f"({window.start_hour_utc:02d}:00-{window.end_hour_utc:02d}:00 UTC; "
                    f"evaluated at {dt_utc.isoformat()})"
                )

        for rule in self.policy.protected_services:
            if rule.service == service and (
                tool_name in rule.blocked_tools or "*" in rule.blocked_tools
            ):
                note_suffix = f" ({rule.notes})" if rule.notes else ""
                violations.append(
                    f"Protected {rule.criticality} service '{service}' blocks '{tool_name}'"
                    f"{note_suffix}"
                )

        return violations

    def estimate_blast_radius(
        self,
        service: str,
        tool_name: str,
        replicas_desired: int = 1,
    ) -> BlastRadius:
        """Deterministically estimate mutation blast radius."""
        if tool_name in READ_ONLY_TOOLS or tool_name == "propose_runbook_pr":
            return BlastRadius.NONE
        if tool_name == "create_incident_ticket":
            return BlastRadius.LOW
        if tool_name == "rollback_deployment":
            return BlastRadius.HIGH
        if tool_name == "restart_worker":
            criticality: str | None = None
            for rule in self.policy.protected_services:
                if rule.service == service:
                    criticality = rule.criticality
                    break
            if criticality == "tier0":
                return BlastRadius.HIGH
            if criticality == "tier1":
                return BlastRadius.HIGH if replicas_desired >= 5 else BlastRadius.MEDIUM
            return BlastRadius.MEDIUM if replicas_desired >= 3 else BlastRadius.LOW
        return BlastRadius.HIGH


def _is_forbidden_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return _is_forbidden_ip(addr.ipv4_mapped)
    if (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_private
        or addr.is_unspecified
        or addr.is_multicast
        or addr.is_reserved
    ):
        return True
    return isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK


def _looks_like_obfuscated_ip(host: str) -> bool:
    """Reject decimal/hex/octal integer IP encodings (e.g. ``2130706433``, ``0x7f000001``)."""
    if host.isdigit():
        return True
    if host.startswith("0x"):
        try:
            int(host, 16)
        except ValueError:
            return False
        return True
    parts = host.split(".")
    if len(parts) in {2, 3, 4}:
        numeric_parts = 0
        saw_hex = False
        for part in parts:
            if not part:
                return False
            if part.startswith("0x"):
                try:
                    int(part, 16)
                    numeric_parts += 1
                    saw_hex = True
                except ValueError:
                    return False
            elif part.isdigit():
                if len(part) > 1 and part.startswith("0"):
                    # Octal dotted notation such as 0177.0.0.1
                    return True
                numeric_parts += 1
        if numeric_parts == len(parts) and (len(parts) < 4 or saw_hex):
            return True
    return False


class SSRFGuard:
    """Strict URL validator for optional external HTTP adapters."""

    def __init__(self, allowed_hosts: Sequence[str] | None = None) -> None:
        hosts = allowed_hosts if allowed_hosts is not None else ()
        self.allowed_hosts: frozenset[str] = frozenset(
            host.strip().lower().rstrip(".") for host in hosts if host.strip()
        )

    @classmethod
    def from_policy(cls, policy: OrgBlueprintPolicy) -> SSRFGuard:
        """Build an SSRFGuard using ``OrgBlueprintPolicy.allowed_external_hosts``."""
        return cls(allowed_hosts=policy.allowed_external_hosts)

    def validate_url(self, url: str) -> str:
        """Validate URL against scheme, credentials, private/loopback IP, and allowlist rules."""
        if not isinstance(url, str) or not url.strip():
            raise PolicyViolationError("URL must be a non-empty string")
        if any(ch.isspace() or ord(ch) < 32 for ch in url):
            raise PolicyViolationError("URL must not contain whitespace or control characters")
        if "\\" in url:
            raise PolicyViolationError("URL must not contain backslashes")

        parsed = urlsplit(url)
        try:
            _ = parsed.port
        except ValueError as exc:
            raise PolicyViolationError(f"Invalid URL port: {exc}") from exc
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise PolicyViolationError(f"Disallowed URL scheme: {scheme!r}")
        if parsed.username is not None or parsed.password is not None:
            raise PolicyViolationError("URLs with embedded credentials are forbidden")
        if not parsed.hostname:
            raise PolicyViolationError("URL must include a hostname")

        host = parsed.hostname.lower().rstrip(".")
        if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
            raise PolicyViolationError(f"Loopback/local host forbidden: {host!r}")

        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            ip_obj = None

        if ip_obj is not None:
            if _is_forbidden_ip(ip_obj):
                raise PolicyViolationError(f"Forbidden IP literal in URL: {host!r}")
        elif _looks_like_obfuscated_ip(host):
            raise PolicyViolationError(f"Obfuscated IP literal forbidden in URL: {host!r}")

        if not self.allowed_hosts or host not in self.allowed_hosts:
            raise PolicyViolationError(f"Host {host!r} is not in allowed_hosts allowlist")

        return url

    def is_safe_url(self, url: str) -> bool:
        """Return True when ``validate_url`` accepts the URL, False otherwise."""
        try:
            self.validate_url(url)
        except PolicyViolationError:
            return False
        return True


def wrap_untrusted_telemetry(source: str, content: str) -> str:
    """Wrap untrusted telemetry inside XML-style fencing and neutralize embedded fence tags."""
    safe_source = _SAFE_SOURCE_RE.sub("_", source.strip()) or "unknown"

    def _neutralize(match: re.Match[str]) -> str:
        return match.group(0).replace("<", "&lt;").replace(">", "&gt;")

    safe_content = _FENCE_TAG_RE.sub(_neutralize, content)
    return f'<untrusted_telemetry source="{safe_source}">\n{safe_content}\n</untrusted_telemetry>'


def detect_injection_signals(text: str) -> list[str]:
    """Detect common XPIA / prompt-injection patterns in untrusted text."""
    if not text:
        return []
    matched: list[str] = []
    for label, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            matched.append(label)
    return matched
