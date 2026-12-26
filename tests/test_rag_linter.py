"""Phase 2 tests for runbook linter and Typer CLI ingest/lint-runbooks commands."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from typer.testing import CliRunner

from runbook_pilot.cli import app
from runbook_pilot.rag.embedder import HashNgramEmbedder
from runbook_pilot.rag.linter import lint_runbooks
from runbook_pilot.rag.store import SQLiteRunbookStore

_REPO_ROOT = Path(__file__).resolve().parents[1]
_RUNBOOKS_DIR = _REPO_ROOT / "data" / "runbooks"
_AS_OF = date(2026, 12, 26)
_runner = CliRunner()


def test_lint_starter_runbooks_has_zero_errors_and_one_stale_warning() -> None:
    report = lint_runbooks(_RUNBOOKS_DIR, as_of=_AS_OF)
    assert report.files_checked == 8
    assert report.error_count == 0
    assert report.warning_count == 1
    assert report.ok is True

    issue = report.issues[0]
    assert issue.file == "stale_legacy_checkout_v1_en.md"
    assert issue.severity == "warning"
    assert issue.code == "stale_runbook"


def test_lint_catches_missing_frontmatter_secrets_and_broken_links(tmp_path: Path) -> None:
    # 1. Invalid frontmatter (missing ---).
    (tmp_path / "no_fm.md").write_text("# Just markdown\nNo frontmatter.", encoding="utf-8")

    # 2. Missing required frontmatter field (owner, ttl_days).
    (tmp_path / "missing_fields.md").write_text(
        "---\n"
        'runbook_id: "RB-missing"\n'
        'title: "Missing Fields"\n'
        'service: "checkout-api"\n'
        'last_verified_date: "2026-12-20"\n'
        "---\n\n"
        "## Body\nIncomplete.\n",
        encoding="utf-8",
    )

    # 3. Leaked secret/PII (linter must flag error WITHOUT echoing raw secret).
    fake_secret = "sk-linterleaktest0123456789abcdef"
    (tmp_path / "secret.md").write_text(
        "---\n"
        'runbook_id: "RB-secret"\n'
        'title: "Secret Leak"\n'
        'service: "checkout-api"\n'
        'owner: "sec-ops"\n'
        'last_verified_date: "2026-12-20"\n'
        "ttl_days: 90\n"
        "---\n\n"
        f"## Oops\nDo not paste {fake_secret} or alice@corp.example.\n",
        encoding="utf-8",
    )

    # 4. Broken relative link outside code fence (but code-fence & https links ignored).
    (tmp_path / "links.md").write_text(
        "---\n"
        'runbook_id: "RB-links"\n'
        'title: "Broken Link"\n'
        'service: "checkout-api"\n'
        'owner: "docs"\n'
        'last_verified_date: "2026-12-20"\n'
        "ttl_days: 90\n"
        "---\n\n"
        "## Refs\n"
        "Valid external: [Docs](https://example.com/runbook)\n"
        "Broken local: [Missing](./does_not_exist.md)\n\n"
        "```markdown\n"
        "Ignored in fence: [Fake](./also_missing_ignored.md)\n"
        "```\n",
        encoding="utf-8",
    )

    report = lint_runbooks(tmp_path, as_of=_AS_OF)
    assert report.files_checked == 4
    assert report.ok is False

    by_file = {(issue.file, issue.code): issue for issue in report.issues}
    assert ("no_fm.md", "invalid_frontmatter") in by_file
    assert ("missing_fields.md", "missing_frontmatter") in by_file
    assert ("secret.md", "secret_or_pii_detected") in by_file
    assert ("links.md", "broken_link") in by_file

    # Ensure raw secret and email never appear in lint message.
    secret_msg = by_file[("secret.md", "secret_or_pii_detected")].message
    assert fake_secret not in secret_msg
    assert "alice@corp.example" not in secret_msg
    assert "SECRET=1" in secret_msg
    assert "EMAIL=1" in secret_msg

    # Ensure fenced fake link was ignored.
    broken_msgs = [i.message for i in report.issues if i.file == "links.md"]
    assert len(broken_msgs) == 1
    assert "does_not_exist.md" in broken_msgs[0]
    assert "also_missing_ignored.md" not in broken_msgs[0]


def test_cli_lint_runbooks_and_ingest_offline_embed(tmp_path: Path) -> None:
    ok_result = _runner.invoke(
        app,
        ["lint-runbooks", "--path", str(_RUNBOOKS_DIR), "--as-of", "2026-12-26"],
    )
    assert ok_result.exit_code == 0, ok_result.stdout
    assert "Checked 8 runbooks: 0 error(s), 1 warning(s)." in ok_result.stdout
    assert "stale_legacy_checkout_v1_en.md" in ok_result.stdout

    # CLI exits with code 1 when an error is detected.
    bad_dir = tmp_path / "bad_runbooks"
    bad_dir.mkdir()
    (bad_dir / "bad.md").write_text("no frontmatter", encoding="utf-8")
    fail_result = _runner.invoke(app, ["lint-runbooks", "--path", str(bad_dir)])
    assert fail_result.exit_code == 1
    assert "1 error(s)" in fail_result.stdout

    # Offline ingest CLI populates SQLite WAL store cleanly without API keys or downloads.
    db_path = tmp_path / "cli_rag.db"
    ingest_result = _runner.invoke(
        app,
        [
            "ingest",
            "--path",
            str(_RUNBOOKS_DIR),
            "--db-path",
            str(db_path),
            "--offline-embed",
        ],
    )
    assert ingest_result.exit_code == 0, ingest_result.stdout
    assert "embedder=hash" in ingest_result.stdout
    assert db_path.exists()

    with SQLiteRunbookStore(db_path, HashNgramEmbedder(dimensions=384)) as store:
        assert store.count_chunks() > 8
        hits = store.search("ERR_CHECKOUT_502", service="checkout-api", top_k=1, as_of=_AS_OF)
        assert hits and hits[0].runbook_id == "RB-checkout-502"


def test_lint_review_regressions_yaml_error_duplicates_and_inline_code_links(
    tmp_path: Path,
) -> None:
    # 1. Malformed YAML reported as invalid_frontmatter (no crash).
    (tmp_path / "malformed.md").write_text(
        "---\ntitle: [unclosed\n---\n\n## Body\nBroken YAML.\n",
        encoding="utf-8",
    )

    # 2. Duplicate runbook_id across files.
    dup_doc = (
        "---\n"
        'runbook_id: "RB-same-id"\n'
        'title: "Dup Runbook"\n'
        'service: "checkout-api"\n'
        'owner: "sre"\n'
        'last_verified_date: "2026-12-20"\n'
        "ttl_days: 90\n"
        "---\n\n"
        "## Overview\nBody text.\n"
    )
    (tmp_path / "dup_1.md").write_text(dup_doc, encoding="utf-8")
    (tmp_path / "dup_2.md").write_text(dup_doc, encoding="utf-8")

    # 3. Inline triple-backtick does not hide a subsequent real broken link;
    #    inline-code link `[x](./missing_inline.md)` IS ignored.
    (tmp_path / "inline_links.md").write_text(
        "---\n"
        'runbook_id: "RB-inline-links"\n'
        'title: "Inline Links"\n'
        'service: "checkout-api"\n'
        'owner: "docs"\n'
        'last_verified_date: "2026-12-20"\n'
        "ttl_days: 90\n"
        "---\n\n"
        "## Refs\n"
        "```inline```\n"
        "Ignored inline code: `[x](./missing_inline.md)`\n"
        "Real broken link: [Bad](./real_missing.md)\n",
        encoding="utf-8",
    )

    report = lint_runbooks(tmp_path, as_of=_AS_OF)
    assert report.files_checked == 4
    assert report.ok is False

    by_file = {(issue.file, issue.code): issue for issue in report.issues}
    assert ("malformed.md", "invalid_frontmatter") in by_file
    assert ("dup_2.md", "duplicate_runbook_id") in by_file
    assert by_file[("dup_2.md", "duplicate_runbook_id")].severity == "error"

    inline_issues = [i.message for i in report.issues if i.file == "inline_links.md"]
    assert len(inline_issues) == 1
    assert "real_missing.md" in inline_issues[0]
    assert "missing_inline.md" not in inline_issues[0]
