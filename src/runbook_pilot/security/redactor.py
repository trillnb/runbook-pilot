"""Pre-LLM & pre-trace format-preserving PII/secret redactor.

Uses HMAC-SHA256 with an ephemeral in-memory per-session salt so identical
values within a single triage session map to the exact same pseudonym token
(e.g. ``<EMAIL_a3f1>``) while preventing cross-session correlation and never
persisting raw secrets, raw PII, or the salt.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import re
import secrets
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from runbook_pilot.schemas import RedactionSummary
from runbook_pilot.security.presidio_adapter import PresidioAdapter

RULESET_VERSION = "1.0"

_EXISTING_TOKEN_RE = re.compile(r"<[A-Z][A-Z0-9_]*_[0-9a-f]{4}>")

# --- Secret scanner patterns (always on) ---
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_DSN_RE = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|rediss?|mongodb(?:\+srv)?|amqps?)://"
    r"(?:[^\s:@/?#]*:[^\s@/?#]+)@[^\s\"'<>)\]]+",
    re.IGNORECASE,
)
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])"
)
_BEARER_RE = re.compile(
    r"(?i)\b(Bearer\s+)(?!<[A-Z][A-Z0-9_]*_[0-9a-f]{4}>)([A-Za-z0-9._~+/=-]{8,})"
)
_AUTH_BASIC_RE = re.compile(
    r"(?i)\b(Authorization\s*[:=]\s*['\"]?Basic\s+)"
    r"(?!<[A-Z][A-Z0-9_]*_[0-9a-f]{4}>)([A-Za-z0-9+/=_-]{4,})"
)
_BARE_BASIC_RE = re.compile(
    r"(?<![A-Za-z0-9_])(Basic\s+)"
    r"(?!<[A-Z][A-Z0-9_]*_[0-9a-f]{4}>)([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=])"
)
_SIMPLE_WORD_RE = re.compile(r"^[A-Z]?[a-z]+$")
_API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?:"
    r"sk-[A-Za-z0-9_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r")"
    r"(?![A-Za-z0-9_-])"
)

_STRICT_SENSITIVE_KEY_NAMES = (
    r"api[_-]?key|x-api-key|password|passwd|pwd|secret|access[_-]?token|"
    r"refresh[_-]?token|private[_-]?key|client[_-]?secret|auth[_-]?token"
)
_GENERIC_SENSITIVE_KEY_NAMES = r"token|credentials?|signature|authorization"
_ALL_SENSITIVE_KEY_NAMES = rf"(?:{_STRICT_SENSITIVE_KEY_NAMES}|{_GENERIC_SENSITIVE_KEY_NAMES})"
_COMPOUND_SENSITIVE_KEY_RE = rf"(?:[A-Za-z0-9_-]+[_-])?(?:{_ALL_SENSITIVE_KEY_NAMES})"

_NORMALIZED_SENSITIVE_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "x_api_key",
        "password",
        "passwd",
        "pwd",
        "secret",
        "access_token",
        "refresh_token",
        "private_key",
        "client_secret",
        "auth_token",
    }
)
_NORMALIZED_GENERIC_KEYS = frozenset(
    {
        "token",
        "credential",
        "credentials",
        "signature",
        "authorization",
    }
)
# Quoted JSON/Python style: "db_password": "value", "token": "high-entropy"
_KV_QUOTED_RE = re.compile(
    rf"(?i)(['\"]?({_COMPOUND_SENSITIVE_KEY_RE})['\"]?\s*[:=]\s*)(['\"])([^'\"\r\n]{{1,512}})\3"
)
# Unquoted query param / env / log kv: DB_PASSWORD=value, token=9f8e7d6c5b4a3f2e1d0c
_KV_UNQUOTED_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_])(({_COMPOUND_SENSITIVE_KEY_RE})\s*=\s*)([^\s&;,'\"<>()\]}}]+)"
)

_BENIGN_SECRET_PLACEHOLDERS = frozenset(
    {
        "none",
        "null",
        "nil",
        "true",
        "false",
        "redacted",
        "masked",
        "placeholder",
        "changeme",
        "***",
    }
)

# --- Fast zero-key PII patterns (always on) ---
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_RU_SNILS_RE = re.compile(r"(?<!\d)\d{3}-\d{3}-\d{3}[ -]\d{2}(?!\d)")
_RU_PASSPORT_CONTEXT_RE = re.compile(
    r"(?i)((?:паспорт\w*|passport)[^\d\r\n]{0,24})(\d{2}\s?\d{2}[\s№-]\d{6})(?!\d)"
)
_RU_INN_CONTEXT_RE = re.compile(
    r"(?i)((?:\bинн\b|\binn\b)[\s:=№#-]{0,6})(\d{12}|\d{10})(?!\d)"
)
_RU_INN_BARE_RE = re.compile(r"(?<![A-Za-z0-9_.+-])(\d{12}|\d{10})(?![A-Za-z0-9_.-])")
_INN_PRECEDING_ID_RE = re.compile(
    r"(?i)(?:ts|timestamp|epoch|time|unix|order[_-]?id|trace[_-]?id|span[_-]?id|"
    r"request[_-]?id|req[_-]?id|event[_-]?id|id)\s*[:=]\s*$"
)
_CARD_CANDIDATE_RE = re.compile(
    r"(?<!\d)(?:\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,7}|\d{4}[ -]\d{6}[ -]\d{4,5}|\d{13,19})(?!\d)"
)
_RU_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9_+.-])"
    r"(?:\+7(?:[\s-]*\(\d{3}\)[\s-]*|[\s-]*\d{3}[\s-]*)\d{3}[\s-]?\d{2}[\s-]?\d{2}"
    r"|8(?:[\s-]*\(\d{3}\)[\s-]*|[\s-]+\d{3}[\s-]+)\d{3}[\s-]?\d{2}[\s-]?\d{2}"
    r"|89\d{9})"
    r"(?![A-Za-z0-9_-])"
)
_INTL_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9_+.-])"
    r"\+[1-9]\d{0,2}(?:[\s-]*\(\d{2,4}\)[\s-]*|[\s-]*\d{2,4}[\s-]*)"
    r"\d{2,4}(?:[\s-]?\d{2,4}){1,2}"
    r"(?![A-Za-z0-9_-])"
)
_IPV4_RE = re.compile(
    r"(?<![\d.vV])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])"
)
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(?![A-Za-z0-9:])"
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_valid_luhn(digits_or_text: str) -> bool:
    """Validate a candidate payment card number using the Luhn checksum."""
    digits = "".join(ch for ch in digits_or_text if ch.isdigit())
    if not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def is_valid_ru_inn(digits_or_text: str) -> bool:
    """Validate a 10-digit (legal entity) or 12-digit (individual) Russian INN."""
    digits = "".join(ch for ch in digits_or_text if ch.isdigit())
    if len(digits) == 10:
        if digits.startswith("00"):
            return False
        weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        checksum = sum(int(d) * w for d, w in zip(digits[:9], weights, strict=True)) % 11 % 10
        return checksum == int(digits[9])
    if len(digits) == 12:
        if digits.startswith("00"):
            return False
        weights_11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        weights_12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        c11 = sum(int(d) * w for d, w in zip(digits[:10], weights_11, strict=True)) % 11 % 10
        c12 = sum(int(d) * w for d, w in zip(digits[:11], weights_12, strict=True)) % 11 % 10
        return c11 == int(digits[10]) and c12 == int(digits[11])
    return False


def hash_payload(payload: Any) -> str:
    """Return canonical SHA-256 hex digest of an arbitrary payload for audit trails."""
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _normalize_sensitive_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", key.strip().lower()).strip("_")


def _classify_sensitive_key(key: str) -> str | None:
    """Classify a key name as ``"strict"``, ``"generic"``, or ``None``."""
    norm = _normalize_sensitive_key(key)
    if norm in _NORMALIZED_SENSITIVE_KEYS or any(
        norm.endswith(f"_{suffix}") for suffix in _NORMALIZED_SENSITIVE_KEYS
    ):
        return "strict"
    if norm in _NORMALIZED_GENERIC_KEYS or any(
        norm.endswith(f"_{suffix}") for suffix in _NORMALIZED_GENERIC_KEYS
    ):
        return "generic"
    return None


def _normalize_digits(value: str) -> str:
    return "".join(ch for ch in value if ch.isdigit())


def _is_high_entropy_secret(value: str) -> bool:
    """Heuristic for random secrets near generic sensitive keys."""
    entropy = shannon_entropy(value)
    has_digit = any(ch.isdigit() for ch in value)
    has_alpha = any(ch.isalpha() for ch in value)
    if len(value) >= 20 and entropy >= 3.5:
        return True
    if len(value) >= 12 and entropy >= 3.2 and has_digit and has_alpha:
        return True
    return len(value) >= 16 and entropy >= 3.9


def _should_redact_kv_value(value: str, *, key_class: str = "strict") -> bool:
    stripped = value.strip()
    if len(stripped) < 4:
        return False
    if _EXISTING_TOKEN_RE.fullmatch(stripped):
        return False
    if stripped.lower() in _BENIGN_SECRET_PLACEHOLDERS:
        return False
    if stripped.startswith("$") and not stripped.startswith("${"):
        # Likely an env-var reference like $API_KEY
        return False
    if stripped.startswith("${") and stripped.endswith("}"):
        return False
    if set(stripped) <= {"*"}:
        return False
    if key_class == "generic":
        return _is_high_entropy_secret(stripped)
    return True


def _looks_like_basic_b64(token: str) -> bool:
    if _SIMPLE_WORD_RE.fullmatch(token):
        return False
    has_upper = any(ch.isupper() for ch in token)
    has_lower = any(ch.islower() for ch in token)
    has_digit = any(ch.isdigit() for ch in token)
    return "=" in token or (has_upper and has_lower) or has_digit


class SessionRedactor:
    """Stateful-per-session format-preserving redactor for secrets and PII."""

    def __init__(
        self,
        *,
        session_id: str | None = None,
        session_salt: bytes | None = None,
        allowed_ip_prefixes: Sequence[str] = (),
        enable_presidio_ner: bool = False,
        ruleset_version: str = RULESET_VERSION,
        presidio_adapter: PresidioAdapter | None = None,
    ) -> None:
        self.session_id = session_id
        self._session_salt: bytes = (
            session_salt if session_salt is not None else secrets.token_bytes(32)
        )
        self._ruleset_version = ruleset_version
        self._allowed_networks = tuple(
            ipaddress.ip_network(prefix, strict=False) for prefix in allowed_ip_prefixes
        )
        self._enable_presidio_ner = enable_presidio_ner
        self._presidio = (
            presidio_adapter
            if presidio_adapter is not None
            else PresidioAdapter()
            if enable_presidio_ner
            else None
        )

    def __repr__(self) -> str:
        # Never leak the ephemeral session salt in logs, reprs, or tracebacks.
        return (
            f"SessionRedactor(session_id={self.session_id!r}, "
            f"ruleset_version={self._ruleset_version!r}, "
            f"enable_presidio_ner={self._enable_presidio_ner!r})"
        )

    def _pseudonym(self, label: str, normalized_value: str) -> str:
        message = f"{label}:{normalized_value}".encode()
        digest = hmac.new(self._session_salt, message, hashlib.sha256).hexdigest()[:4]
        return f"<{label}_{digest}>"

    def _ip_is_allowed(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return any(address in network for network in self._allowed_networks)

    def _redact_secrets_pass(self, text: str, counts: Counter[str]) -> str:
        def _sub_pem(match: re.Match[str]) -> str:
            counts["PEM"] += 1
            return self._pseudonym("PEM", match.group(0).strip())

        def _sub_dsn(match: re.Match[str]) -> str:
            counts["DSN"] += 1
            return self._pseudonym("DSN", match.group(0).strip())

        def _sub_jwt(match: re.Match[str]) -> str:
            counts["JWT"] += 1
            return self._pseudonym("JWT", match.group(0).strip())

        def _sub_bearer(match: re.Match[str]) -> str:
            prefix, token = match.group(1), match.group(2)
            counts["SECRET"] += 1
            return f"{prefix}{self._pseudonym('SECRET', token.strip())}"

        def _sub_auth_basic(match: re.Match[str]) -> str:
            prefix, token = match.group(1), match.group(2)
            counts["SECRET"] += 1
            return f"{prefix}{self._pseudonym('SECRET', token.strip())}"

        def _sub_bare_basic(match: re.Match[str]) -> str:
            prefix, token = match.group(1), match.group(2)
            if not _looks_like_basic_b64(token):
                return match.group(0)
            counts["SECRET"] += 1
            return f"{prefix}{self._pseudonym('SECRET', token.strip())}"

        def _sub_api_key(match: re.Match[str]) -> str:
            counts["SECRET"] += 1
            return self._pseudonym("SECRET", match.group(0).strip())

        def _sub_kv_quoted(match: re.Match[str]) -> str:
            prefix, key_name, quote, val = (
                match.group(1),
                match.group(2),
                match.group(3),
                match.group(4),
            )
            key_class = _classify_sensitive_key(key_name)
            if key_class is None or not _should_redact_kv_value(val, key_class=key_class):
                return match.group(0)
            counts["SECRET"] += 1
            return f"{prefix}{quote}{self._pseudonym('SECRET', val.strip())}{quote}"

        def _sub_kv_unquoted(match: re.Match[str]) -> str:
            prefix, key_name, val = match.group(1), match.group(2), match.group(3)
            key_class = _classify_sensitive_key(key_name)
            if key_class is None or not _should_redact_kv_value(val, key_class=key_class):
                return match.group(0)
            counts["SECRET"] += 1
            return f"{prefix}{self._pseudonym('SECRET', val.strip())}"

        text = _PEM_RE.sub(_sub_pem, text)
        text = _DSN_RE.sub(_sub_dsn, text)
        text = _JWT_RE.sub(_sub_jwt, text)
        text = _BEARER_RE.sub(_sub_bearer, text)
        text = _AUTH_BASIC_RE.sub(_sub_auth_basic, text)
        text = _BARE_BASIC_RE.sub(_sub_bare_basic, text)
        text = _API_KEY_RE.sub(_sub_api_key, text)
        text = _KV_QUOTED_RE.sub(_sub_kv_quoted, text)
        text = _KV_UNQUOTED_RE.sub(_sub_kv_unquoted, text)
        return text

    def _redact_pii_pass(self, text: str, counts: Counter[str]) -> str:
        def _sub_email(match: re.Match[str]) -> str:
            counts["EMAIL"] += 1
            return self._pseudonym("EMAIL", match.group(0).strip().lower())

        def _sub_snils(match: re.Match[str]) -> str:
            digits = _normalize_digits(match.group(0))
            counts["RU_SNILS"] += 1
            return self._pseudonym("RU_SNILS", digits)

        def _sub_passport(match: re.Match[str]) -> str:
            prefix, number = match.group(1), match.group(2)
            digits = _normalize_digits(number)
            counts["RU_PASSPORT"] += 1
            return f"{prefix}{self._pseudonym('RU_PASSPORT', digits)}"

        def _sub_inn_context(match: re.Match[str]) -> str:
            prefix, number = match.group(1), match.group(2)
            counts["RU_INN"] += 1
            return f"{prefix}{self._pseudonym('RU_INN', number)}"

        def _sub_inn_bare(match: re.Match[str]) -> str:
            number = match.group(1)
            if not is_valid_ru_inn(number):
                return match.group(0)
            preceding = text[max(0, match.start() - 32) : match.start()]
            if _INN_PRECEDING_ID_RE.search(preceding):
                return match.group(0)
            counts["RU_INN"] += 1
            return self._pseudonym("RU_INN", number)

        def _sub_card(match: re.Match[str]) -> str:
            raw = match.group(0)
            if not is_valid_luhn(raw):
                return raw
            digits = _normalize_digits(raw)
            counts["CARD"] += 1
            return self._pseudonym("CARD", digits)

        def _sub_ru_phone(match: re.Match[str]) -> str:
            raw = match.group(0)
            digits = _normalize_digits(raw)
            if len(digits) != 11:
                return raw
            normalized = "7" + digits[1:] if digits.startswith("8") else digits
            counts["PHONE"] += 1
            return self._pseudonym("PHONE", normalized)

        def _sub_intl_phone(match: re.Match[str]) -> str:
            raw = match.group(0)
            digits = _normalize_digits(raw)
            if not (10 <= len(digits) <= 15):
                return raw
            counts["PHONE"] += 1
            return self._pseudonym("PHONE", digits)

        def _sub_ipv4(match: re.Match[str]) -> str:
            raw = match.group(0)
            try:
                address = ipaddress.IPv4Address(raw)
            except ValueError:
                return raw
            if self._ip_is_allowed(address):
                return raw
            counts["IP"] += 1
            return self._pseudonym("IP", str(address))

        def _sub_ipv6(match: re.Match[str]) -> str:
            raw = match.group(0)
            if raw == "::":
                before = text[match.start() - 1 : match.start()] if match.start() > 0 else " "
                after = text[match.end() : match.end() + 1] if match.end() < len(text) else " "
                if before not in " ([=\"'" or after not in " )],\"'\r\n":
                    return raw
            try:
                address = ipaddress.IPv6Address(raw)
            except ValueError:
                return raw
            if self._ip_is_allowed(address):
                return raw
            counts["IP"] += 1
            return self._pseudonym("IP", str(address))

        text = _EMAIL_RE.sub(_sub_email, text)
        text = _RU_SNILS_RE.sub(_sub_snils, text)
        text = _RU_PASSPORT_CONTEXT_RE.sub(_sub_passport, text)
        text = _RU_INN_CONTEXT_RE.sub(_sub_inn_context, text)
        text = _CARD_CANDIDATE_RE.sub(_sub_card, text)
        text = _RU_PHONE_RE.sub(_sub_ru_phone, text)
        text = _INTL_PHONE_RE.sub(_sub_intl_phone, text)
        text = _RU_INN_BARE_RE.sub(_sub_inn_bare, text)
        text = _IPV4_RE.sub(_sub_ipv4, text)
        text = _IPV6_CANDIDATE_RE.sub(_sub_ipv6, text)
        return text

    def _redact_presidio_pass(self, text: str, counts: Counter[str], language: str) -> str:
        if not self._enable_presidio_ner or self._presidio is None:
            return text
        if not self._presidio.is_available():
            return text
        findings = self._presidio.analyze(text, language=language)
        if not findings:
            return text

        protected_spans = [match.span() for match in _EXISTING_TOKEN_RE.finditer(text)]
        accepted: list[tuple[int, int, str]] = []
        for item in sorted(findings, key=lambda e: (e.start, -e.end)):
            overlaps_protected = any(
                not (item.end <= p_start or item.start >= p_end)
                for p_start, p_end in protected_spans
            )
            if overlaps_protected:
                continue
            if accepted and item.start < accepted[-1][1]:
                continue
            accepted.append((item.start, item.end, item.entity_type))

        for start, end, entity_type in reversed(accepted):
            raw_span = text[start:end]
            label = re.sub(r"[^A-Z0-9]+", "_", entity_type.upper()).strip("_") or "PII"
            counts[label] += 1
            replacement = self._pseudonym(label, raw_span.strip().lower())
            text = f"{text[:start]}{replacement}{text[end:]}"
        return text

    def redact_text(self, text: str, *, language: str = "en") -> tuple[str, RedactionSummary]:
        """Redact secrets and PII from a string and return ``(redacted_text, summary)``."""
        counts: Counter[str] = Counter()
        if not text:
            return text, RedactionSummary(applied=False, ruleset_version=self._ruleset_version)

        redacted = self._redact_secrets_pass(text, counts)
        redacted = self._redact_pii_pass(redacted, counts)
        redacted = self._redact_presidio_pass(redacted, counts, language=language)

        summary = RedactionSummary(
            applied=bool(counts),
            ruleset_version=self._ruleset_version,
            entities=dict(counts),
        )
        return redacted, summary

    def _redact_recursive(
        self,
        value: Any,
        counts: Counter[str],
        *,
        language: str,
        parent_key: str | None = None,
    ) -> Any:
        if isinstance(value, str):
            if parent_key is not None:
                key_class = _classify_sensitive_key(parent_key)
                if key_class is not None and _should_redact_kv_value(value, key_class=key_class):
                    counts["SECRET"] += 1
                    return self._pseudonym("SECRET", value.strip())
            redacted, sub_summary = self.redact_text(value, language=language)
            counts.update(sub_summary.entities)
            return redacted

        if isinstance(value, Mapping):
            return {
                k: self._redact_recursive(
                    v,
                    counts,
                    language=language,
                    parent_key=str(k) if isinstance(k, str) else None,
                )
                for k, v in value.items()
            }

        if isinstance(value, list):
            return [
                self._redact_recursive(item, counts, language=language)
                for item in value
            ]

        if isinstance(value, tuple):
            return tuple(
                self._redact_recursive(item, counts, language=language)
                for item in value
            )

        if isinstance(value, set):
            return {
                self._redact_recursive(item, counts, language=language)
                for item in value
            }

        return value

    def redact_value(self, value: Any, *, language: str = "en") -> tuple[Any, RedactionSummary]:
        """Recursively redact secrets and PII inside dicts, lists, tuples, sets, and strings."""
        counts: Counter[str] = Counter()
        redacted = self._redact_recursive(value, counts, language=language)
        summary = RedactionSummary(
            applied=bool(counts),
            ruleset_version=self._ruleset_version,
            entities=dict(counts),
        )
        return redacted, summary
