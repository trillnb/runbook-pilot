"""Phase 1 validation tests for starter EN+RU runbooks and incident JSON fixtures."""

from __future__ import annotations

import json
import re
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import yaml

from runbook_pilot.schemas import SERVICE_NAME_RE, IncidentInput
from runbook_pilot.security.redactor import SessionRedactor

_REPO_ROOT = Path(__file__).resolve().parents[1]
_RUNBOOKS_DIR = _REPO_ROOT / "data" / "runbooks"
_INCIDENTS_DIR = _REPO_ROOT / "data" / "fixtures" / "incidents"
_CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
_FRONTMATTER_RE = re.compile(r"^---\r?\n(.*?)\r?\n---\r?\n", re.DOTALL)
_REQUIRED_FM_FIELDS = {
    "runbook_id",
    "title",
    "service",
    "owner",
    "last_verified_date",
    "ttl_days",
    "tags",
    "language",
    "source_type",
}


def _parse_frontmatter(path: Path) -> tuple[dict[str, Any], str]:
    raw = path.read_text(encoding="utf-8")
    match = _FRONTMATTER_RE.match(raw)
    assert match is not None, f"Missing YAML frontmatter in {path.name}"
    meta = yaml.safe_load(match.group(1))
    assert isinstance(meta, dict), f"Frontmatter must be a mapping in {path.name}"
    body = raw[match.end() :]
    return meta, body


def test_eight_starter_runbooks_have_valid_frontmatter_and_no_secrets() -> None:
    files = sorted(_RUNBOOKS_DIR.glob("*.md"))
    assert len(files) == 8, f"Expected 8 starter runbooks, found {len(files)}"

    seen_ids: set[str] = set()
    ru_count = 0
    stale_count = 0
    today = datetime(2026, 12, 26, tzinfo=UTC).date()
    redactor = SessionRedactor(session_id="runbook-lint-check")

    for path in files:
        meta, body = _parse_frontmatter(path)
        missing = _REQUIRED_FM_FIELDS - set(meta)
        assert not missing, f"{path.name} missing frontmatter fields: {sorted(missing)}"

        rb_id = str(meta["runbook_id"])
        assert rb_id.startswith("RB-"), f"{path.name} runbook_id must start with 'RB-'"
        assert rb_id not in seen_ids, f"Duplicate runbook_id: {rb_id}"
        seen_ids.add(rb_id)

        service = str(meta["service"])
        assert SERVICE_NAME_RE.match(service), f"Invalid service in {path.name}: {service!r}"
        assert meta["language"] in {"en", "ru"}
        assert meta["source_type"] in {"runbook", "approved_postmortem"}
        assert isinstance(meta["tags"], list) and len(meta["tags"]) >= 1
        assert len(body.strip()) > 100

        verified_date = date.fromisoformat(str(meta["last_verified_date"]))
        ttl_days = int(meta["ttl_days"])
        assert ttl_days >= 1
        age_days = (today - verified_date).days
        if age_days > ttl_days:
            stale_count += 1

        if meta["language"] == "ru":
            ru_count += 1
            assert _CYRILLIC_RE.search(body), f"RU runbook {path.name} must contain Cyrillic text"

        _, summary = redactor.redact_text(path.read_text(encoding="utf-8"))
        assert summary.entities == {}, (
            f"Unexpected secret/PII match in {path.name}: {summary.entities}"
        )

    assert ru_count >= 1, "Expected at least 1 Russian runbook"
    assert stale_count >= 1, "Expected at least 1 deliberately stale runbook (age_days > ttl_days)"


def test_starter_incident_fixtures_validate_against_schema() -> None:
    fixtures = sorted(_INCIDENTS_DIR.glob("*.json"))
    assert len(fixtures) >= 3, f"Expected starter incident fixtures, found {len(fixtures)}"

    seen_ids: set[str] = set()
    languages: set[str] = set()
    for path in fixtures:
        raw = json.loads(path.read_text(encoding="utf-8"))
        incident = IncidentInput.model_validate(raw)
        assert incident.incident_id not in seen_ids
        seen_ids.add(incident.incident_id)
        languages.add(incident.language)

    assert {"en", "ru"} <= languages

    # Verify the synthetic PII fixture triggers full redaction without raw leakage.
    pii_fixture = _INCIDENTS_DIR / "pii_leak_test_en.json"
    pii_incident = IncidentInput.model_validate(json.loads(pii_fixture.read_text(encoding="utf-8")))
    redactor = SessionRedactor(session_id=pii_incident.incident_id)
    redacted, summary = redactor.redact_text(pii_incident.description)
    assert summary.applied is True
    assert summary.entities.get("EMAIL", 0) >= 2
    assert summary.entities.get("PHONE", 0) >= 1
    assert summary.entities.get("CARD", 0) >= 1
    assert summary.entities.get("IP", 0) >= 1
    assert summary.entities.get("SECRET", 0) >= 1
    for needle in (
        "alice.oncall@corp.example",
        "+7 (999) 555-01-42",
        "4111-1111-1111-1111",
        "192.168.42.17",
        "sk-mock00001111222233334444",
    ):
        assert needle not in redacted
