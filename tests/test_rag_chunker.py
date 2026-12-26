"""Phase 2 tests for runbook frontmatter parsing, chunking, and freshness logic."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest
from pydantic import ValidationError

from runbook_pilot.rag.chunker import (
    chunk_markdown,
    chunk_markdown_text,
    compute_freshness,
    parse_frontmatter,
    parse_runbook_text,
    slugify_section,
)
from runbook_pilot.schemas import EVIDENCE_REF_RE

_REPO_ROOT = Path(__file__).resolve().parents[1]
_RUNBOOKS_DIR = _REPO_ROOT / "data" / "runbooks"


def test_parse_frontmatter_and_validation() -> None:
    raw = (
        "---\n"
        'runbook_id: "RB-test-1"\n'
        'title: "Test Runbook"\n'
        'service: "checkout-api"\n'
        'owner: "sre-team"\n'
        'last_verified_date: "2026-12-01"\n'
        "ttl_days: 60\n"
        'tags: ["checkout", "502"]\n'
        'language: "en"\n'
        'source_type: "runbook"\n'
        "---\n\n"
        "# Test Runbook\n\n"
        "## Symptoms\nError 502 spike.\n"
    )
    fm, body = parse_frontmatter(raw)
    assert fm["runbook_id"] == "RB-test-1"
    assert "## Symptoms" in body

    parsed = parse_runbook_text(raw, as_of=date(2026, 12, 26))
    assert parsed.frontmatter.ttl_days == 60
    assert len(parsed.chunks) == 1
    assert parsed.chunks[0].age_days == 25
    assert parsed.chunks[0].is_stale is False

    # Missing opening delimiter or closing delimiter fails cleanly.
    with pytest.raises(ValueError, match="opening"):
        parse_frontmatter("# No frontmatter here\n")
    with pytest.raises(ValueError, match="closing"):
        parse_frontmatter("---\nrunbook_id: RB-x\n")

    # Invalid service identifier rejected by RunbookFrontmatter.
    bad_service = raw.replace('service: "checkout-api"', 'service: "../escape"')
    with pytest.raises(ValidationError):
        parse_runbook_text(bad_service)


def test_heading_splits_preserve_code_fences_and_ignore_hash_comments() -> None:
    raw = (
        "---\n"
        'runbook_id: "RB-fence-test"\n'
        'title: "Fence Preservation"\n'
        'service: "orders-api"\n'
        'owner: "sre-core"\n'
        'last_verified_date: "2026-12-20"\n'
        "ttl_days: 90\n"
        "---\n\n"
        "# Top H1 Ignored as Section\n\n"
        "## Diagnostics\n"
        "Run script:\n\n"
        "```bash\n"
        "# shell comment must not split\n"
        "## fake h2 inside fence\n"
        "### fake h3 inside fence\n"
        "kubectl get pods -n prod\n"
        "```\n\n"
        "### Nested Outer Fence\n"
        "````markdown\n"
        "```yaml\n"
        "## inner heading inside 4-backtick fence\n"
        "```\n"
        "still inside outer fence\n"
        "````\n\n"
        "## Diagnostics\n"
        "Duplicate heading gets unique suffix.\n"
    )
    chunks = chunk_markdown_text(raw, as_of=date(2026, 12, 26))
    assert len(chunks) == 3

    diag, nested, diag_dup = chunks
    assert diag.section == "Diagnostics"
    assert "# shell comment must not split" in diag.content
    assert "## fake h2 inside fence" in diag.content
    assert "### fake h3 inside fence" in diag.content
    assert diag.content.count("```") == 2

    assert nested.section == "Diagnostics / Nested Outer Fence"
    assert "## inner heading inside 4-backtick fence" in nested.content
    assert "still inside outer fence" in nested.content
    assert nested.content.count("````") == 2

    assert diag_dup.rb_ref == "RB-fence-test#diagnostics-2"
    assert diag.rb_ref != diag_dup.rb_ref
    for chunk in chunks:
        assert EVIDENCE_REF_RE.match(f"RB:{chunk.rb_ref}")


def test_cyrillic_headings_transliterate_to_valid_ascii_evidence_refs() -> None:
    assert slugify_section("Диагностика L2") == "diagnostika-l2"
    assert slugify_section("Таймаут платёжного вебхука") == "taymaut-platyozhnogo-vebkhuka"
    assert slugify_section("!!!") == "overview"

    ru_path = _RUNBOOKS_DIR / "ru_payment_webhook_timeout.md"
    chunks = chunk_markdown(ru_path, as_of=date(2026, 12, 26))
    assert len(chunks) >= 4
    for chunk in chunks:
        assert chunk.rb_ref.isascii()
        assert EVIDENCE_REF_RE.match(f"RB:{chunk.rb_ref}")


def test_compute_freshness_boundaries_and_all_starter_runbooks() -> None:
    age_fresh, stale_fresh = compute_freshness("2026-09-27", ttl_days=90, as_of=date(2026, 12, 26))
    assert age_fresh == 90
    assert stale_fresh is False

    age_stale, stale_flag = compute_freshness("2026-09-26", ttl_days=90, as_of=date(2026, 12, 26))
    assert age_stale == 91
    assert stale_flag is True

    # Future date clamps age_days at 0.
    age_future, stale_future = compute_freshness(
        "2027-01-10", ttl_days=90, as_of=date(2026, 12, 26)
    )
    assert age_future == 0
    assert stale_future is False

    for path in sorted(_RUNBOOKS_DIR.glob("*.md")):
        chunks = chunk_markdown(path, as_of=date(2026, 12, 26))
        assert len(chunks) >= 1
        for chunk in chunks:
            assert chunk.rb_ref.isascii()
            assert EVIDENCE_REF_RE.match(f"RB:{chunk.rb_ref}")


def test_review_regressions_malformed_yaml_unquoted_date_and_inline_backticks() -> None:
    # 1. Malformed YAML raises ValueError cleanly (not raw yaml.YAMLError).
    with pytest.raises(ValueError, match="Malformed YAML"):
        parse_frontmatter("---\ntitle: [unclosed\n---\n\n## Body\n")

    # 2. Unquoted YAML date is accepted and normalized to ISO string.
    unquoted = (
        "---\n"
        'runbook_id: "RB-unquoted-date"\n'
        'title: "Unquoted Date"\n'
        'service: "checkout-api"\n'
        'owner: "sre"\n'
        "last_verified_date: 2026-12-01\n"
        "ttl_days: 90\n"
        "---\n\n"
        "## First\n"
        "Check ```inline``` token here.\n\n"
        "## Second\n"
        "This heading must still split after inline triple backticks.\n"
    )
    parsed = parse_runbook_text(unquoted, as_of=date(2026, 12, 26))
    assert parsed.frontmatter.last_verified_date == "2026-12-01"
    # 3. Inline triple-backtick did NOT open a fence, so ## Second splits cleanly.
    assert [chunk.section for chunk in parsed.chunks] == ["First", "Second"]
    assert parsed.chunks[0].age_days == 25

    # Datetime (with time component) is still rejected for last_verified_date.
    bad_dt = unquoted.replace("last_verified_date: 2026-12-01",
                              "last_verified_date: 2026-12-01T12:00:00Z")
    with pytest.raises(ValidationError):
        parse_runbook_text(bad_dt)

    # Leading inline triple-backtick line (` ```inline``` `) also does not open a fence.
    leading_inline = unquoted.replace("Check ```inline``` token here.", "```inline```")
    parsed_leading = parse_runbook_text(leading_inline, as_of=date(2026, 12, 26))
    assert [chunk.section for chunk in parsed_leading.chunks] == ["First", "Second"]
