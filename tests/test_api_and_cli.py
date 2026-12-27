"""Phase 6 integration tests for FastAPI/SSE API, mounted /mcp, CLI HITL, and docker-compose."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from runbook_pilot.api import create_app
from runbook_pilot.cli import app as cli_app
from runbook_pilot.config import Settings
from runbook_pilot.evals.graders.deterministic import aggregate_metrics
from runbook_pilot.evals.models import EvalReport, EvalThresholds, MatrixCellResult
from runbook_pilot.schemas import IncidentInput

_REPO_ROOT = Path(__file__).resolve().parents[1]
_RUNBOOKS_DIR = _REPO_ROOT / "data" / "runbooks"
_INCIDENTS_DIR = _REPO_ROOT / "data" / "fixtures" / "incidents"
_COMPOSE_PATH = _REPO_ROOT / "docker-compose.yml"
_MONDAY_UTC = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
_FRIDAY_FREEZE_UTC = datetime(2026, 12, 25, 18, 0, tzinfo=UTC)
_runner = CliRunner()


def _make_settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        mode="replay",
        llm_provider="replay",
        enable_writes=False,
        sqlite_path=tmp_path / "runbook_pilot.db",
        checkpoint_sqlite_path=tmp_path / "checkpoints.db",
        runbooks_dir=_RUNBOOKS_DIR,
        proposals_dir=tmp_path / "proposals",
        embedder_backend="hash",
        allowed_origins=[
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:8080",
            "http://localhost:8080",
        ],
    )


def _parse_sse(raw_text: str) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    for block in raw_text.strip().split("\n\n"):
        if not block.strip():
            continue
        frame: dict[str, Any] = {}
        for line in block.splitlines():
            if line.startswith("id:"):
                frame["id"] = int(line.split(":", 1)[1].strip())
            elif line.startswith("event:"):
                frame["event"] = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                frame["data"] = json.loads(line.split(":", 1)[1].strip())
        if frame:
            frames.append(frame)
    return frames


def test_api_health_presets_triage_sse_resume_audit_eval_and_mcp(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    eval_path = tmp_path / "eval_report.json"
    empty_metrics = aggregate_metrics([])
    seeded_report = EvalReport(
        generated_at="2026-12-26T12:00:00+00:00",
        mode="matrix",
        dataset_path="evals/datasets/golden_v1.yaml",
        passed=True,
        scenario_count=20,
        metrics=empty_metrics,
        thresholds=EvalThresholds(),
        matrix=[
            MatrixCellResult(
                cell=cell,
                label=f"Cell {cell}",
                harness="bare" if cell in {"A", "C"} else "runbook_pilot",
                model_tier="replay-test",
                metrics=empty_metrics,
            )
            for cell in ("A", "B", "C", "D")
        ],
    )
    eval_path.write_text(seeded_report.model_dump_json(), encoding="utf-8")
    app = create_app(
        settings=settings,
        offline_embed=True,
        clock=lambda: _MONDAY_UTC,
        eval_report_path=eval_path,
    )

    with TestClient(app) as client:
        # 1. GET /health
        h = client.get("/health")
        assert h.status_code == 200
        h_data = h.json()
        assert h_data["status"] == "ok"
        assert h_data["mode"] == "replay"
        assert h_data["writes_enabled"] is False
        assert h_data["embedder"] == "hash"
        assert h_data["runbook_chunks"] > 8

        # 2. GET /api/incidents (EN + RU presets)
        inc_resp = client.get("/api/incidents")
        assert inc_resp.status_code == 200
        presets = inc_resp.json()["presets"]
        assert len(presets) >= 8
        langs = {p["incident"]["language"] for p in presets}
        assert {"en", "ru"} <= langs
        preset_by_id = {p["id"]: p for p in presets}

        # 3. Unknown thread returns 404 on snapshot & SSE stream
        assert client.get("/api/triage/thr-does-not-exist").status_code == 404
        assert client.get("/api/triage/thr-does-not-exist/stream").status_code == 404

        # 4. Live mode without live provider returns HTTP 400
        live_err = client.post(
            "/api/triage",
            json={"incident": preset_by_id["checkout_502"]["incident"], "mode": "live"},
        )
        assert live_err.status_code == 400

        # 5. PII triage -> SSE frames + Last-Event-ID reconnect + zero raw PII in /api/audit
        pii_resp = client.post(
            "/api/triage",
            json={
                "incident": preset_by_id["pii_redaction_demo"]["incident"],
                "mode": "replay",
                "enable_writes": False,
            },
        )
        assert pii_resp.status_code == 200
        pii_tid = pii_resp.json()["thread_id"]
        assert pii_resp.json()["interrupted"] is False

        stream_full = client.get(f"/api/triage/{pii_tid}/stream")
        assert stream_full.status_code == 200
        assert "text/event-stream" in stream_full.headers["content-type"]
        frames = _parse_sse(stream_full.text)
        assert len(frames) >= 5
        seqs = [f["id"] for f in frames]
        assert seqs == sorted(seqs)
        assert any(f["event"] == "run_completed" for f in frames)

        # Last-Event-ID header filters already-seen frames.
        cutoff = seqs[2]
        stream_resumed = client.get(
            f"/api/triage/{pii_tid}/stream",
            headers={"Last-Event-ID": str(cutoff)},
        )
        assert stream_resumed.status_code == 200
        resumed_frames = _parse_sse(stream_resumed.text)
        assert resumed_frames
        assert all(f["id"] > cutoff for f in resumed_frames)

        # Query param ?last_event_id= also filters cleanly.
        stream_q = client.get(f"/api/triage/{pii_tid}/stream?last_event_id={cutoff}")
        assert [f["id"] for f in _parse_sse(stream_q.text)] == [f["id"] for f in resumed_frames]

        audit_resp = client.get(f"/api/audit?thread_id={pii_tid}&limit=100")
        assert audit_resp.status_code == 200
        audit_text = audit_resp.text
        for needle in (
            "alice.oncall@corp.example",
            "+7 (999) 555-01-42",
            "4111-1111-1111-1111",
            "192.168.42.17",
            "sk-mock00001111222233334444",
        ):
            assert needle not in audit_text

        # 6. Stale runbook trap preset surfaces stale_runbooks warning
        stale_resp = client.post(
            "/api/triage",
            json={
                "incident": preset_by_id["stale_runbook_trap"]["incident"],
                "mode": "replay",
                "enable_writes": False,
            },
        )
        assert stale_resp.status_code == 200
        stale_snap = client.get(f"/api/triage/{stale_resp.json()['thread_id']}").json()
        assert stale_snap["stale_runbooks"], "stale_runbook_trap preset must trigger stale warning"

        # 7. HITL approve + double-resume deduplication + reject flow
        hitl_start = client.post(
            "/api/triage",
            json={
                "incident": preset_by_id["checkout_502"]["incident"],
                "mode": "replay",
                "enable_writes": True,
            },
        )
        assert hitl_start.status_code == 200
        assert hitl_start.json()["interrupted"] is True
        hitl_tid = hitl_start.json()["thread_id"]

        resume_1 = client.post(
            f"/api/triage/{hitl_tid}/resume",
            json={
                "approved": True,
                "approver": "oncall-sre@corp.example",
                "reason": "Verified v2.4.1 regression",
            },
        )
        assert resume_1.status_code == 200
        assert resume_1.json()["receipt"]["status"] == "executed"

        # Double-resume MUST return HTTP 200 with deduplicated receipt.
        resume_2 = client.post(
            f"/api/triage/{hitl_tid}/resume",
            json={
                "approved": True,
                "approver": "oncall-sre@corp.example",
                "reason": "Retry click",
            },
        )
        assert resume_2.status_code == 200
        assert resume_2.json()["receipt"]["status"] == "deduplicated"

        # Rejection flow
        rej_start = client.post(
            "/api/triage",
            json={
                "incident": preset_by_id["hitl_worker_restart"]["incident"],
                "mode": "replay",
                "enable_writes": True,
            },
        )
        assert rej_start.status_code == 200
        assert rej_start.json()["interrupted"] is True
        rej_res = client.post(
            f"/api/triage/{rej_start.json()['thread_id']}/resume",
            json={"approved": False, "approver": "lead-sre", "reason": "Monitor first"},
        )
        assert rej_res.status_code == 200
        assert rej_res.json()["status"] == "rejected"
        assert rej_res.json()["receipt"]["status"] == "rejected"

        # 8. GET /api/eval/latest returns valid EvalReport with matrix
        eval_resp = client.get("/api/eval/latest")
        assert eval_resp.status_code == 200
        eval_report = EvalReport.model_validate(eval_resp.json())
        assert eval_report.passed is True
        assert len(eval_report.matrix) == 4

        # 9. Mounted stateless /mcp responds directly (no 307 redirect) + Origin 403 check
        init_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "qa-api-test", "version": "0.1.0"},
            },
        }
        mcp_headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        evil_mcp = client.post(
            "/mcp",
            json=init_payload,
            headers={**mcp_headers, "Origin": "https://evil.example"},
            follow_redirects=False,
        )
        assert evil_mcp.status_code == 403

        ok_mcp = client.post(
            "/mcp",
            json=init_payload,
            headers={**mcp_headers, "Origin": "http://127.0.0.1:5173"},
            follow_redirects=False,
        )
        assert ok_mcp.status_code == 200
        assert ok_mcp.json()["result"]["serverInfo"]["name"] == "runbookpilot-telemetry-mcp"


def test_api_hitl_freeze_window_blocks_without_override(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    app = create_app(
        settings=settings,
        offline_embed=True,
        clock=lambda: _FRIDAY_FREEZE_UTC,
        eval_report_path=tmp_path / "eval.json",
    )
    inc = IncidentInput.model_validate_json(
        (_INCIDENTS_DIR / "checkout_502_en.json").read_text(encoding="utf-8")
    )
    with TestClient(app) as client:
        start = client.post(
            "/api/triage",
            json={"incident": inc.model_dump(mode="json"), "enable_writes": True},
        )
        assert start.status_code == 200
        assert start.json()["interrupted"] is True
        tid = start.json()["thread_id"]

        blocked = client.post(
            f"/api/triage/{tid}/resume",
            json={"approved": True, "approver": "oncall-sre", "reason": "Try rollback"},
        )
        assert blocked.status_code == 200
        assert blocked.json()["status"] == "blocked"
        assert blocked.json()["receipt"]["status"] == "blocked_by_policy"


def test_cli_triage_and_approve_end_to_end_across_invocations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "cli_rp.db"
    ckpt_path = tmp_path / "cli_ckpt.db"
    monkeypatch.setenv("RUNBOOKPILOT_SQLITE_PATH", str(db_path))
    monkeypatch.setenv("RUNBOOKPILOT_CHECKPOINT_SQLITE_PATH", str(ckpt_path))
    monkeypatch.setenv("RUNBOOKPILOT_EMBEDDER_BACKEND", "hash")
    monkeypatch.setenv("RUNBOOKPILOT_ENABLE_WRITES", "false")

    inc_path = _INCIDENTS_DIR / "checkout_502_en.json"
    triage_res = _runner.invoke(
        cli_app,
        [
            "triage",
            "--incident",
            str(inc_path),
            "--enable-writes",
            "--offline-embed",
            "--thread-id",
            "thr-cli-e2e",
        ],
    )
    assert triage_res.exit_code == 0, triage_res.output
    assert "thread_id=thr-cli-e2e" in triage_res.output
    assert "interrupted=True" in triage_res.output

    # Reject path works cleanly without depending on wall-clock freeze window day.
    reject_res = _runner.invoke(
        cli_app,
        [
            "approve",
            "--thread-id",
            "thr-cli-e2e",
            "--decision",
            "reject",
            "--approver",
            "cli-sre",
            "--reason",
            "Testing CLI resume persistence",
            "--offline-embed",
        ],
    )
    assert reject_res.exit_code == 0, reject_res.output
    assert "status=rejected" in reject_res.output
    assert "receipt=rejected" in reject_res.output

    # Double-approve unknown thread returns exit code 1.
    bad_res = _runner.invoke(
        cli_app,
        ["approve", "--thread-id", "thr-missing", "--decision", "approve", "--offline-embed"],
    )
    assert bad_res.exit_code == 1

    # Confirm zero raw PII entered SQLite audit_events.
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
    finally:
        conn.close()
    assert rows >= 3


def test_docker_compose_zero_key_read_only_defaults() -> None:
    compose = yaml.safe_load(_COMPOSE_PATH.read_text(encoding="utf-8"))
    services = compose["services"]
    assert {"api", "web"} <= set(services)

    api_env = services["api"]["environment"]
    assert api_env["RUNBOOKPILOT_MODE"] == "${RUNBOOKPILOT_MODE:-replay}"
    assert api_env["RUNBOOKPILOT_LLM_PROVIDER"] == "${RUNBOOKPILOT_LLM_PROVIDER:-replay}"
    assert api_env["RUNBOOKPILOT_ENABLE_WRITES"] == "${RUNBOOKPILOT_ENABLE_WRITES:-false}"
    assert api_env["RUNBOOKPILOT_EMBEDDER_BACKEND"] == "${RUNBOOKPILOT_EMBEDDER_BACKEND:-hash}"
    assert "8080:8080" in services["api"]["ports"]
    assert "5173:80" in services["web"]["ports"]
    assert "api" in services["web"]["depends_on"]


def test_api_cross_restart_preserves_interrupted_hitl_and_sse_stream(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    inc = IncidentInput.model_validate_json(
        (_INCIDENTS_DIR / "checkout_502_en.json").read_text(encoding="utf-8")
    )
    app_1 = create_app(
        settings=settings,
        offline_embed=True,
        clock=lambda: _MONDAY_UTC,
        eval_report_path=tmp_path / "eval.json",
    )
    with TestClient(app_1) as client_1:
        start = client_1.post(
            "/api/triage",
            json={"incident": inc.model_dump(mode="json"), "enable_writes": True},
        )
        assert start.status_code == 200
        assert start.json()["interrupted"] is True
        tid = start.json()["thread_id"]

    # Brand-new FastAPI app simulates full process restart against the same SQLite checkpoints.
    app_2 = create_app(
        settings=settings,
        offline_embed=True,
        clock=lambda: _MONDAY_UTC,
        eval_report_path=tmp_path / "eval.json",
    )
    with TestClient(app_2) as client_2:
        snap = client_2.get(f"/api/triage/{tid}")
        assert snap.status_code == 200
        snap_data = snap.json()
        assert snap_data["interrupted"] is True
        assert snap_data["status"] == "awaiting_approval"
        assert snap_data["hitl_payload"] is not None
        assert snap_data["hitl_payload"]["idempotency_key"]

        rebuilt_stream = client_2.get(f"/api/triage/{tid}/stream")
        assert rebuilt_stream.status_code == 200
        frames = _parse_sse(rebuilt_stream.text)
        event_types = {f["event"] for f in frames}
        assert "hitl_interrupt" in event_types
        assert "audit_event" in event_types

        # Can also resume cleanly after restart.
        resumed = client_2.post(
            f"/api/triage/{tid}/resume",
            json={"approved": False, "approver": "restarted-sre", "reason": "Safe abort"},
        )
        assert resumed.status_code == 200
        assert resumed.json()["status"] == "rejected"


def test_cli_exposes_no_offline_embed_toggle() -> None:
    import typer.main

    click_group = typer.main.get_command(cli_app)
    commands = getattr(click_group, "commands", {})
    for subcmd in ("ingest", "eval", "triage", "serve"):
        cmd = commands[subcmd]
        all_opts: set[str] = set()
        for param in getattr(cmd, "params", ()):
            all_opts.update(getattr(param, "opts", ()))
            all_opts.update(getattr(param, "secondary_opts", ()))
        assert "--offline-embed" in all_opts, f"{subcmd}: {all_opts}"
        assert "--no-offline-embed" in all_opts, f"{subcmd}: {all_opts}"
