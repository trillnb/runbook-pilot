"""Phase 1 unit & security tests for format-preserving PII/secret redaction."""

from __future__ import annotations

import importlib.util
import re
import sys
from typing import Any

import pytest

from runbook_pilot.security.presidio_adapter import PresidioAdapter, PresidioEntity
from runbook_pilot.security.redactor import (
    RULESET_VERSION,
    SessionRedactor,
    hash_payload,
    is_valid_luhn,
    is_valid_ru_inn,
    shannon_entropy,
)

# Synthetic test fixtures (zero real credentials).
_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6InNyZSJ9."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
_BEARER_TOKEN = "tok_live_9f8e7d6c5b4a3210abcdef12"
_OPENAI_LIKE = "sk-" + "testmock0123456789abcdef012345"
_GOOGLE_LIKE = "AIza" + "SyFakeTestKey0123456789abcdefghijkl"
_GH_LIKE = "ghp_" + "0123456789abcdef0123456789ABCDEF"
_AWS_LIKE = "AKIA" + "IOSFODNN7EXAMPLE"
_SLACK_LIKE = "xoxb" + "-1234567890-1234567890-FakeSlackToken"
_PEM_KEY = (
    "-----BEGIN " + "RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEAvfakeKeyMaterial0123456789abcdef\n"
    "-----END " + "RSA PRIVATE KEY-----"
)
_PG_DSN = "postgres://app_user:Sup3rS3cretPass@db.internal:5432/orders?sslmode=require"
_REDIS_DSN = "redis://:r3disPass99@cache.internal:6379/0"
_QUERY_SECRET = "https://service.internal/cb?api_key=qSecretVal987654&ok=1"
_JSON_SECRET = '{"password": "JsonPassword42!", "secret": "TopSecretValue99"}'
_EMAIL = "alice.oncall@corp.example"
_RU_PHONE_PLUS7 = "+7 (999) 555-01-42"
_RU_PHONE_8 = "8 999 555 01 42"
_RU_PHONE_COMPACT = "89995550142"
_INTL_PHONE_US = "+1 (415) 555-0199"
_INTL_PHONE_UK = "+44 20 7946 0958"
_VALID_CARD_VISA = "4111-1111-1111-1111"
_VALID_CARD_SPACED = "4111 1111 1111 1111"
_VALID_CARD_COMPACT = "4111111111111111"
_VALID_CARD_AMEX = "3782 822463 10005"
_INVALID_CARD_LUHN = "4111-1111-1111-1112"
_IPV4 = "192.168.42.17"
_IPV6_SHORT = "2001:db8::1"
_IPV6_LOOPBACK = "::1"
_RU_SNILS = "123-456-789 01"
_RU_INN_LEGAL_VALID = "7707083893"
_RU_INN_INDIV_VALID = "500100732259"
_RU_INN_INVALID = "7707083894"
_RU_PASSPORT = "паспорт РФ: 45 10 123456"

_TOKEN_RE = re.compile(r"<[A-Z][A-Z0-9_]*_[0-9a-f]{4}>")


def test_zero_leakage_across_all_secret_and_pii_classes() -> None:
    redactor = SessionRedactor(session_id="inc-leak-check")
    raw_items: list[tuple[str, str, str]] = [
        ("jwt", _JWT, "JWT"),
        ("bearer", f"Authorization: Bearer {_BEARER_TOKEN}", "SECRET"),
        ("sk", _OPENAI_LIKE, "SECRET"),
        ("aiza", _GOOGLE_LIKE, "SECRET"),
        ("ghp", _GH_LIKE, "SECRET"),
        ("akia", _AWS_LIKE, "SECRET"),
        ("xoxb", _SLACK_LIKE, "SECRET"),
        ("pem", _PEM_KEY, "PEM"),
        ("pg_dsn", _PG_DSN, "DSN"),
        ("redis_dsn", _REDIS_DSN, "DSN"),
        ("query", _QUERY_SECRET, "SECRET"),
        ("json", _JSON_SECRET, "SECRET"),
        ("email", f"contact {_EMAIL}", "EMAIL"),
        ("ru_phone", f"call {_RU_PHONE_PLUS7}", "PHONE"),
        ("intl_us", f"us {_INTL_PHONE_US}", "PHONE"),
        ("intl_uk", f"uk {_INTL_PHONE_UK}", "PHONE"),
        ("card_visa", f"card {_VALID_CARD_VISA}", "CARD"),
        ("card_amex", f"amex {_VALID_CARD_AMEX}", "CARD"),
        ("ipv4", f"src={_IPV4}", "IP"),
        ("ipv6", f"ip6={_IPV6_SHORT}", "IP"),
        ("ipv6_lo", f"lo={_IPV6_LOOPBACK}", "IP"),
        ("snils", f"СНИЛС {_RU_SNILS}", "RU_SNILS"),
        ("inn_legal", f"ИНН {_RU_INN_LEGAL_VALID}", "RU_INN"),
        ("inn_indiv", f"bare {_RU_INN_INDIV_VALID}", "RU_INN"),
        ("passport", _RU_PASSPORT, "RU_PASSPORT"),
    ]
    sensitive_substrings = [
        _JWT,
        _BEARER_TOKEN,
        _OPENAI_LIKE,
        _GOOGLE_LIKE,
        _GH_LIKE,
        _AWS_LIKE,
        _SLACK_LIKE,
        "MIIEowIBAAKCAQEAvfakeKeyMaterial0123456789abcdef",
        "Sup3rS3cretPass",
        "r3disPass99",
        "qSecretVal987654",
        "JsonPassword42!",
        "TopSecretValue99",
        _EMAIL,
        _RU_PHONE_PLUS7,
        _INTL_PHONE_US,
        _INTL_PHONE_UK,
        _VALID_CARD_VISA,
        _VALID_CARD_AMEX,
        _IPV4,
        _IPV6_SHORT,
        _RU_SNILS,
        _RU_INN_LEGAL_VALID,
        _RU_INN_INDIV_VALID,
        "123456",
    ]

    payload = "\n".join(text for _, text, _ in raw_items)
    redacted, summary = redactor.redact_text(payload)

    assert summary.applied is True
    assert summary.ruleset_version == RULESET_VERSION
    assert summary.total_redacted >= len(raw_items)

    for needle in sensitive_substrings:
        assert needle not in redacted, f"Leaked raw value: {needle!r}"

    # Ensure summary JSON never leaks raw values or session salt.
    summary_json = summary.model_dump_json()
    for needle in sensitive_substrings:
        assert needle not in summary_json
    for _, _, expected_entity in raw_items:
        assert summary.entities.get(expected_entity, 0) >= 1

    # Bearer with JWT should not leak the JWT and should avoid double-wrapping.
    bearer_jwt_redacted, bearer_jwt_summary = redactor.redact_text(f"Authorization: Bearer {_JWT}")
    assert _JWT not in bearer_jwt_redacted
    assert bearer_jwt_summary.entities == {"JWT": 1}


def test_luhn_and_ru_inn_validators_reject_invalid_numbers() -> None:
    assert is_valid_luhn(_VALID_CARD_VISA) is True
    assert is_valid_luhn(_VALID_CARD_AMEX) is True
    assert is_valid_luhn(_INVALID_CARD_LUHN) is False
    assert is_valid_luhn("1111111111111111") is False
    assert is_valid_luhn("12345") is False

    assert is_valid_ru_inn(_RU_INN_LEGAL_VALID) is True
    assert is_valid_ru_inn(_RU_INN_INDIV_VALID) is True
    assert is_valid_ru_inn(_RU_INN_INVALID) is False
    assert is_valid_ru_inn("0000000000") is False
    assert is_valid_ru_inn("12345") is False

    redactor = SessionRedactor(session_id="neg-check")
    text = (
        f"Non-Luhn ref={_INVALID_CARD_LUHN}; "
        f"order_id={_RU_INN_LEGAL_VALID}; "
        f"bad_inn={_RU_INN_INVALID}; "
        "build=v1.2.3.4"
    )
    redacted, summary = redactor.redact_text(text)
    assert _INVALID_CARD_LUHN in redacted
    assert _RU_INN_LEGAL_VALID in redacted
    assert _RU_INN_INVALID in redacted
    assert "v1.2.3.4" in redacted
    assert summary.applied is False
    assert summary.entities == {}


def test_format_preserving_hmac_correlation_within_and_across_sessions() -> None:
    session_a = SessionRedactor(session_id="inc-A")
    session_b = SessionRedactor(session_id="inc-B")

    out_a1, _ = session_a.redact_text(f"first={_EMAIL} second={_EMAIL.upper()}")
    out_a2, _ = session_a.redact_text(f"later={_EMAIL}")
    tokens_a1 = _TOKEN_RE.findall(out_a1)
    tokens_a2 = _TOKEN_RE.findall(out_a2)
    assert len(tokens_a1) == 2
    assert tokens_a1[0] == tokens_a1[1] == tokens_a2[0]
    assert tokens_a1[0].startswith("<EMAIL_")

    # Phone format normalization (+7 vs 8 vs compact) maps to the same token.
    p1, _ = session_a.redact_text(_RU_PHONE_PLUS7)
    p2, _ = session_a.redact_text(_RU_PHONE_8)
    p3, _ = session_a.redact_text(_RU_PHONE_COMPACT)
    assert p1 == p2 == p3
    assert p1.startswith("<PHONE_")

    # Card formatting normalization maps to the same token.
    c1, _ = session_a.redact_text(_VALID_CARD_VISA)
    c2, _ = session_a.redact_text(_VALID_CARD_SPACED)
    c3, _ = session_a.redact_text(_VALID_CARD_COMPACT)
    assert c1 == c2 == c3
    assert c1.startswith("<CARD_")

    # Different sessions must use different salts (test deterministic distinct salts).
    fixed_a = SessionRedactor(session_id="fixed-a", session_salt=b"A" * 32)
    fixed_b = SessionRedactor(session_id="fixed-b", session_salt=b"B" * 32)
    ta, _ = fixed_a.redact_text(_EMAIL)
    tb, _ = fixed_b.redact_text(_EMAIL)
    assert ta != tb

    # Salt must never appear in repr().
    assert repr(fixed_a).find("AAAA") == -1

    # Random sessions also differ from each other (collision prob 1/65536).
    out_b, _ = session_b.redact_text(_EMAIL)
    assert _EMAIL not in out_b
    assert out_b.startswith("<EMAIL_")

    # Re-redacting an already pseudonymized string is idempotent.
    re_out, re_summary = session_a.redact_text(out_a1)
    assert re_out == out_a1
    assert re_summary.applied is False
    assert re_summary.total_redacted == 0


def test_recursive_dict_list_tuple_set_redaction_preserves_original() -> None:
    redactor = SessionRedactor(session_id="rec-01")
    payload: dict[str, Any] = {
        "user": {"email": _EMAIL, "phone": _RU_PHONE_PLUS7},
        "api_key": "plain-short-secret-value",
        "headers": [f"Authorization: Bearer {_BEARER_TOKEN}", "X-Safe: ok"],
        "nested_tuple": (_IPV4, {"password": "another-secret-value"}),
        "tags": {_EMAIL, "checkout-api"},
        "count": 42,
        "ok": True,
        "empty": None,
        "benign_env": {"api_key": "$API_KEY", "secret": "placeholder"},
    }
    redacted, summary = redactor.redact_value(payload)

    # Original structure is untouched.
    assert payload["user"]["email"] == _EMAIL
    assert payload["api_key"] == "plain-short-secret-value"

    assert summary.applied is True
    assert redacted["user"]["email"].startswith("<EMAIL_")
    assert redacted["user"]["phone"].startswith("<PHONE_")
    assert redacted["api_key"].startswith("<SECRET_")
    assert _BEARER_TOKEN not in redacted["headers"][0]
    assert redacted["headers"][1] == "X-Safe: ok"
    assert isinstance(redacted["nested_tuple"], tuple)
    assert redacted["nested_tuple"][0].startswith("<IP_")
    assert redacted["nested_tuple"][1]["password"].startswith("<SECRET_")
    assert isinstance(redacted["tags"], set)
    assert _EMAIL not in redacted["tags"]
    assert "checkout-api" in redacted["tags"]
    assert redacted["count"] == 42
    assert redacted["ok"] is True
    assert redacted["empty"] is None
    assert redacted["benign_env"]["api_key"] == "$API_KEY"
    assert redacted["benign_env"]["secret"] == "placeholder"

    # Cross-field correlation within the same nested structure.
    email_tokens = [tok for tok in redacted["tags"] if tok.startswith("<EMAIL_")]
    assert email_tokens == [redacted["user"]["email"]]

    # Summary contains only counts, never raw values.
    summary_text = summary.model_dump_json()
    for raw in (_EMAIL, _RU_PHONE_PLUS7, _BEARER_TOKEN, _IPV4, "plain-short-secret-value"):
        assert raw not in summary_text


def test_allowed_ip_prefixes_and_helpers() -> None:
    redactor = SessionRedactor(session_id="ip-allow", allowed_ip_prefixes=["10.20.0.0/16"])
    redacted, summary = redactor.redact_text("src=10.20.1.5 dst=192.168.1.9")
    assert "10.20.1.5" in redacted
    assert "192.168.1.9" not in redacted
    assert summary.entities == {"IP": 1}

    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("aB3$xY9!qW2@") > 3.0

    h1 = hash_payload({"b": 2, "a": 1})
    h2 = hash_payload({"a": 1, "b": 2})
    assert h1 == h2
    assert len(h1) == 64


def test_presidio_adapter_degrades_cleanly_without_optional_dependency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter = PresidioAdapter()
    if importlib.util.find_spec("presidio_analyzer") is None:
        assert adapter.is_available() is False
        assert adapter.analyze("John Doe visited Moscow", language="en") == []

    # Simulate Presidio being absent even if installed in another environment.
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)
    missing_adapter = PresidioAdapter()
    assert missing_adapter.is_available() is False
    assert missing_adapter.analyze("John Doe", language="en") == []

    redactor = SessionRedactor(
        session_id="presidio-missing",
        enable_presidio_ner=True,
        presidio_adapter=missing_adapter,
    )
    redacted, summary = redactor.redact_text(f"Customer John Doe ({_EMAIL})")
    assert _EMAIL not in redacted
    assert "John Doe" in redacted
    assert summary.entities == {"EMAIL": 1}


def test_presidio_hook_skips_already_redacted_spans() -> None:
    class _StubPresidioAdapter(PresidioAdapter):
        def is_available(self) -> bool:
            return True

        def analyze(self, text: str, language: str = "en") -> list[PresidioEntity]:
            person_start = text.index("John Doe")
            email_tok_start = text.index("<EMAIL_")
            return [
                PresidioEntity(
                    entity_type="PERSON",
                    start=person_start,
                    end=person_start + len("John Doe"),
                    score=0.9,
                ),
                PresidioEntity(
                    entity_type="EMAIL_ADDRESS",
                    start=email_tok_start,
                    end=email_tok_start + len("<EMAIL_0000>"),
                    score=0.95,
                ),
            ]

    redactor = SessionRedactor(
        session_id="presidio-stub",
        enable_presidio_ner=True,
        presidio_adapter=_StubPresidioAdapter(),
    )
    redacted, summary = redactor.redact_text(f"John Doe email {_EMAIL}")
    assert "John Doe" not in redacted
    assert _EMAIL not in redacted
    assert "<PERSON_" in redacted
    assert "<EMAIL_" in redacted
    assert summary.entities == {"EMAIL": 1, "PERSON": 1}


def test_presidio_adapter_handles_import_failure_gracefully(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: object())  # type: ignore[arg-type,return-value]
    monkeypatch.setitem(sys.modules, "presidio_analyzer", None)
    adapter = PresidioAdapter()
    assert adapter.analyze("John Doe", language="en") == []
    assert adapter.is_available() is False


def test_redactor_handles_empty_and_russian_text() -> None:
    redactor = SessionRedactor(session_id="ru-empty")
    empty_out, empty_summary = redactor.redact_text("")
    assert empty_out == ""
    assert empty_summary.applied is False
    assert empty_summary.total_redacted == 0

    ru_text = f"Клиент {_EMAIL}, тел. {_RU_PHONE_PLUS7}, {_RU_PASSPORT}, СНИЛС {_RU_SNILS}."
    ru_out, ru_summary = redactor.redact_text(ru_text, language="ru")
    assert _EMAIL not in ru_out
    assert _RU_PHONE_PLUS7 not in ru_out
    assert "123456" not in ru_out
    assert _RU_SNILS not in ru_out
    assert "Клиент" in ru_out
    assert ru_summary.entities == {"EMAIL": 1, "PHONE": 1, "RU_PASSPORT": 1, "RU_SNILS": 1}


def test_review_regressions_compound_keys_basic_auth_jwt_boundary_and_plus_inn() -> None:
    redactor = SessionRedactor(session_id="f1-review-regressions")

    # 1. Compound/prefixed sensitive keys in text and nested dicts.
    env_text = (
        "DB_PASSWORD=pgSecretPass99 STRIPE_SECRET=whsec_mock123456789 "
        "GITHUB_API_KEY=ghFakeKey12345678 REDIS_AUTH_TOKEN=redisTok98765"
    )
    env_out, env_summary = redactor.redact_text(env_text)
    for raw in ("pgSecretPass99", "whsec_mock123456789", "ghFakeKey12345678", "redisTok98765"):
        assert raw not in env_out
    assert env_summary.entities.get("SECRET", 0) == 4

    dict_out, dict_summary = redactor.redact_value(
        {
            "db_password": "DbDictPassword1!",
            "webhook_secret": "WebhookSecretVal!",
            "token": "9f8e7d6c5b4a3f2e1d0c",
            "status_note": {"token": "expired"},
        }
    )
    assert dict_out["db_password"].startswith("<SECRET_")
    assert dict_out["webhook_secret"].startswith("<SECRET_")
    assert dict_out["token"].startswith("<SECRET_")
    assert dict_out["status_note"]["token"] == "expired"
    assert dict_summary.entities == {"SECRET": 3}

    # Authorization: Basic and bare base64 Basic vs plain prose.
    basic_text = (
        "Authorization: Basic dXNlcjpzZWNyZXQ=\n"
        "header Basic YWJjZGVmOnBhc3N3b3Jk\n"
        "Basic configuration guide"
    )
    basic_out, basic_summary = redactor.redact_text(basic_text)
    assert "dXNlcjpzZWNyZXQ=" not in basic_out
    assert "YWJjZGVmOnBhc3N3b3Jk" not in basic_out
    assert "Basic configuration guide" in basic_out
    assert basic_summary.entities == {"SECRET": 2}

    # Generic token= entropy gating: high-entropy redacted, benign words preserved.
    tok_out, tok_summary = redactor.redact_text(
        "token=9f8e7d6c5b4a3f2e1d0c error_token=expired debug_token=missing_header"
    )
    assert "9f8e7d6c5b4a3f2e1d0c" not in tok_out
    assert "error_token=expired" in tok_out
    assert "debug_token=missing_header" in tok_out
    assert tok_summary.entities == {"SECRET": 1}

    # 2. JWT ending with '-' base64url char is fully redacted.
    jwt_dash = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sigValueEndWithDash-"
    jwt_out, jwt_summary = redactor.redact_text(f"jwt={jwt_dash} end")
    assert jwt_dash not in jwt_out
    assert "- end" not in jwt_out
    assert jwt_summary.entities == {"JWT": 1}

    # 3. International phone sharing digits with a valid RU INN stays <PHONE_xxxx>.
    plus_inn = f"+{_RU_INN_INDIV_VALID}"
    phone_out, phone_summary = redactor.redact_text(f"caller={plus_inn}")
    assert plus_inn not in phone_out
    assert _RU_INN_INDIV_VALID not in phone_out
    assert "<PHONE_" in phone_out
    assert "<RU_INN_" not in phone_out
    assert phone_summary.entities == {"PHONE": 1}
