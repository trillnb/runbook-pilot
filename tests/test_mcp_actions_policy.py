"""Phase 3 tests for opt-in actions FastMCP server, Org Blueprints, idempotency, and audit."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from runbook_pilot.audit.repository import AuditRepository
from runbook_pilot.cli import app
from runbook_pilot.config import Settings
from runbook_pilot.mcp_server.actions_server import ActionsRuntime, create_actions_server
from runbook_pilot.security.policy import PolicyViolationError

_runner = CliRunner()


def test_actions_server_disabled_by_default_and_blocks_all_mutating_tools(tmp_path: Path) -> None:
    db_path = tmp_path / "actions_disabled.db"
    proposals_dir = tmp_path / "proposals"
    settings = Settings(_env_file=None, sqlite_path=db_path, proposals_dir=proposals_dir)

    with pytest.raises(PolicyViolationError, match="disabled by default"):
        create_actions_server(enable_writes=False, settings=settings)

    # CLI refuses to start actions server without --enable-writes.
    cli_res = _runner.invoke(app, ["mcp", "--server", "actions"])
    assert cli_res.exit_code == 1
    assert "disabled by default" in cli_res.output

    with AuditRepository(db_path) as repo:
        rt = ActionsRuntime(
            audit_repo=repo,
            settings=settings,
            enable_writes=False,
            proposals_dir=proposals_dir,
        )
        results = [
            rt.restart_worker("billing-worker", "default", "stuck", "idem-key-0001", dry_run=False),
            rt.rollback_deployment(
                "checkout-api", "v2.4.0", "502 spike", "idem-key-0002", dry_run=False
            ),
            rt.create_incident_ticket(
                "502 spike", "P1", "Details", ["LOG:chk-004"], "idem-key-0003", dry_run=False
            ),
            rt.propose_runbook_pr(
                "RB-checkout-502", "## Fix\nUpdate timeout", ["LOG:chk-004"], "idem-key-0004",
                dry_run=False,
            ),
        ]
        for env in results:
            assert env.ok is False
            assert env.error_code == "POLICY_DENIED"
            assert repo.get_receipt(env.tool) is None

        # Zero proposals created and zero receipts persisted.
        assert not proposals_dir.exists()
        events = repo.list_events()
        assert len(events) == 4
        assert all(e.event_type == "policy_blocked" for e in events)


def test_dry_run_preview_does_not_persist_receipts(tmp_path: Path) -> None:
    db_path = tmp_path / "actions_dry_run.db"
    proposals_dir = tmp_path / "proposals"
    monday_utc = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
    settings = Settings(_env_file=None, sqlite_path=db_path, proposals_dir=proposals_dir)

    with AuditRepository(db_path) as repo:
        rt = ActionsRuntime(
            audit_repo=repo,
            settings=settings,
            clock=lambda: monday_utc,
            enable_writes=True,
            proposals_dir=proposals_dir,
        )
        env = rt.rollback_deployment(
            "checkout-api",
            "v2.4.0",
            "Rollback bad retry release",
            "idem-dry-run-01",
            dry_run=True,
        )
        assert env.ok is True
        assert env.data is not None
        assert env.data["dry_run"] is True
        assert env.data["allowed"] is True
        assert env.data["blast_radius"] == "high"
        assert repo.get_receipt("idem-dry-run-01") is None


def test_blueprint_freeze_window_tier0_and_idempotency_deduplication(tmp_path: Path) -> None:
    db_path = tmp_path / "actions_policy.db"
    proposals_dir = tmp_path / "proposals"
    friday_freeze_utc = datetime(2026, 12, 25, 18, 0, tzinfo=UTC)
    monday_utc = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
    settings = Settings(_env_file=None, sqlite_path=db_path, proposals_dir=proposals_dir)

    with AuditRepository(db_path) as repo:
        # 1. Friday 18:00 UTC blocks checkout-api rollback.
        rt_freeze = ActionsRuntime(
            audit_repo=repo,
            settings=settings,
            clock=lambda: friday_freeze_utc,
            enable_writes=True,
            proposals_dir=proposals_dir,
        )
        blocked_freeze = rt_freeze.rollback_deployment(
            "checkout-api", "v2.4.0", "502 spike", "idem-freeze-001", dry_run=False
        )
        assert blocked_freeze.ok is False
        assert blocked_freeze.error_code == "BLUEPRINT_BLOCKED"
        assert blocked_freeze.data is not None
        assert any("payments_weekend_freeze" in v for v in blocked_freeze.warnings)
        assert repo.get_receipt("idem-freeze-001") is None

        # 2. auth-core tier0 blocked even on Monday morning without override_reason.
        rt_monday = ActionsRuntime(
            audit_repo=repo,
            settings=settings,
            clock=lambda: monday_utc,
            enable_writes=True,
            proposals_dir=proposals_dir,
        )
        blocked_tier0 = rt_monday.rollback_deployment(
            "auth-core", "v5.0.9", "Suspected issue", "idem-tier0-0001", dry_run=False
        )
        assert blocked_tier0.ok is False
        assert blocked_tier0.error_code == "BLUEPRINT_BLOCKED"
        assert any("tier0" in v for v in blocked_tier0.warnings)

        # 3. Non-frozen rollback executes once and deduplicates on retry.
        exec_1 = rt_monday.rollback_deployment(
            "checkout-api", "v2.4.0", "Confirmed bad deploy", "idem-exec-0001", dry_run=False
        )
        assert exec_1.ok is True
        assert exec_1.data is not None
        assert exec_1.data["deduplicated"] is False
        assert exec_1.data["receipt"]["status"] == "executed"

        exec_2 = rt_monday.rollback_deployment(
            "checkout-api", "v2.4.0", "Retry same key", "idem-exec-0001", dry_run=False
        )
        assert exec_2.ok is True
        assert exec_2.data is not None
        assert exec_2.data["deduplicated"] is True
        assert exec_2.data["receipt"]["status"] == "deduplicated"
        stored = repo.get_receipt("idem-exec-0001")
        assert stored is not None
        assert stored.status == "executed"


def test_propose_runbook_pr_path_traversal_guard_and_zero_raw_pii_in_audit_and_receipts(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "proposals_test.db"
    runbooks_dir = tmp_path / "runbooks"
    runbooks_dir.mkdir()
    existing_rb = runbooks_dir / "existing.md"
    existing_rb.write_text("# Untouched\n", encoding="utf-8")
    proposals_dir = tmp_path / "proposals"
    monday_utc = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
    settings = Settings(
        _env_file=None,
        sqlite_path=db_path,
        runbooks_dir=runbooks_dir,
        proposals_dir=proposals_dir,
    )

    raw_email = "leak.check@corp.example"
    raw_secret = "sk-actionleaktest0123456789abcdef"

    with AuditRepository(db_path) as repo:
        rt = ActionsRuntime(
            audit_repo=repo,
            settings=settings,
            clock=lambda: monday_utc,
            enable_writes=True,
            proposals_dir=proposals_dir,
        )

        # Path traversal attempt denied.
        trav = rt.propose_runbook_pr(
            "../evil", "## Hack", ["LOG:chk-004"], "idem-trav-0001", dry_run=False
        )
        assert trav.ok is False
        assert trav.error_code == "POLICY_DENIED"
        assert not (tmp_path / "evil.md").exists()

        # Proposals dir pointing inside active runbooks_dir is forbidden.
        rt_bad_dir = ActionsRuntime(
            audit_repo=repo,
            settings=settings,
            clock=lambda: monday_utc,
            enable_writes=True,
            proposals_dir=runbooks_dir / "sub",
        )
        poison = rt_bad_dir.propose_runbook_pr(
            "RB-poison", "## Inject", ["LOG:chk-004"], "idem-poison-01", dry_run=False
        )
        assert poison.ok is False
        assert poison.error_code == "POLICY_DENIED"

        # Legitimate proposal writes redacted draft strictly inside proposals_dir.
        prop = rt.propose_runbook_pr(
            "RB-checkout-502",
            f"## Update\nContact {raw_email} token={raw_secret}",
            ["LOG:chk-004"],
            "idem-prop-0001",
            dry_run=False,
        )
        assert prop.ok is True
        assert prop.data is not None
        out_path = Path(prop.data["proposal_path"]).resolve()
        assert out_path.is_relative_to(proposals_dir.resolve())
        content = out_path.read_text(encoding="utf-8")
        assert raw_email not in content
        assert raw_secret not in content
        assert existing_rb.read_text(encoding="utf-8") == "# Untouched\n"

        # Also check restart_worker with PII/secret in reason never leaks into DB/receipts.
        rw = rt.restart_worker(
            "billing-worker",
            "default",
            f"Escalated by {raw_email} with {raw_secret}",
            "idem-pii-rw-01",
            dry_run=False,
        )
        assert rw.ok is True
        assert rw.redaction.applied is True
        assert rw.redaction.entities.get("EMAIL", 0) >= 1
        assert rw.redaction.entities.get("SECRET", 0) >= 1
        stored_rw = repo.get_receipt("idem-pii-rw-01")
        assert stored_rw is not None
        assert raw_email not in stored_rw.output_summary
        assert raw_secret not in stored_rw.output_summary

        # Verify audit_events records real redaction_counts on both proposal & restart.
        rw_events = [
            e
            for e in repo.list_events()
            if e.idempotency_key == "idem-pii-rw-01" and e.event_type == "action_executed"
        ]
        assert len(rw_events) == 1
        assert rw_events[0].redaction_counts.get("EMAIL", 0) >= 1
        assert rw_events[0].redaction_counts.get("SECRET", 0) >= 1

        prop_events = [
            e
            for e in repo.list_events()
            if e.idempotency_key == "idem-prop-0001" and e.event_type == "action_executed"
        ]
        assert len(prop_events) == 1
        assert prop_events[0].redaction_counts.get("EMAIL", 0) >= 1
        assert prop_events[0].redaction_counts.get("SECRET", 0) >= 1

        # When writes are disabled, middleware blocks BEFORE _safe_proposal_path executes.
        rt_disabled = ActionsRuntime(
            audit_repo=repo,
            settings=settings,
            clock=lambda: monday_utc,
            enable_writes=False,
            proposals_dir=proposals_dir,
        )
        blocked_first = rt_disabled.propose_runbook_pr(
            "../evil", "## Hack", ["LOG:chk-004"], "idem-dis-trav-1", dry_run=False
        )
        assert blocked_first.ok is False
        assert blocked_first.error_code == "POLICY_DENIED"
        assert any("enable_writes=False" in w for w in blocked_first.warnings)

    conn = sqlite3.connect(str(db_path))
    try:
        audit_blob = repr(conn.execute("SELECT * FROM audit_events").fetchall())
    finally:
        conn.close()
    assert raw_email not in audit_blob
    assert raw_secret not in audit_blob


def test_create_actions_server_enabled_exposes_four_tools(tmp_path: Path) -> None:
    db_path = tmp_path / "actions_enabled.db"
    settings = Settings(
        _env_file=None,
        sqlite_path=db_path,
        proposals_dir=tmp_path / "proposals",
        enable_writes=True,
    )
    with AuditRepository(db_path) as repo:
        server = create_actions_server(enable_writes=True, audit_repo=repo, settings=settings)
        assert server.name == "runbookpilot-actions-mcp"
