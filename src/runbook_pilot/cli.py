"""CLI entrypoint for RunbookPilot (expanded across phases F1-F6)."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Literal

import typer

from runbook_pilot import __version__
from runbook_pilot.audit import AuditRepository
from runbook_pilot.config import load_settings
from runbook_pilot.graph import TriageRunner
from runbook_pilot.mcp_server import (
    ActionsRuntime,
    OriginCheckMiddleware,
    TelemetryRuntime,
    create_actions_server,
    create_telemetry_server,
)
from runbook_pilot.rag import SQLiteRunbookStore, build_embedder, lint_runbooks
from runbook_pilot.schemas import (
    ApprovalDecision,
    FaultProfile,
    FaultRule,
    FaultType,
    IncidentInput,
    ProposedAction,
)
from runbook_pilot.security import BearerAuthMiddleware, PolicyViolationError

app = typer.Typer(
    name="runbookpilot",
    help="Self-hosted AI incident triage & L2 support agent (MCP + LangGraph + CI Evals).",
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """RunbookPilot CLI."""


@app.command()
def version() -> None:
    """Print RunbookPilot version."""
    typer.echo(f"runbook-pilot {__version__}")


@app.command()
def ingest(
    path: Path = typer.Option(  # noqa: B008
        Path("data/runbooks"),
        "--path",
        help="Directory containing Markdown runbooks with YAML frontmatter.",
    ),
    db_path: Path | None = typer.Option(  # noqa: B008
        None,
        "--db-path",
        help="Optional override for SQLite RAG database path.",
    ),
    offline_embed: bool = typer.Option(
        False,
        "--offline-embed/--no-offline-embed",
        help="Use deterministic offline HashNgramEmbedder instead of FastEmbedder.",
    ),
) -> None:
    """Parse and index Markdown runbooks into SQLite FTS5 + sqlite-vec."""
    settings = load_settings()
    if offline_embed:
        settings = settings.model_copy(update={"embedder_backend": "hash"})
    target_db = db_path if db_path is not None else settings.sqlite_path
    embedder = build_embedder(settings)
    with SQLiteRunbookStore(target_db, embedder) as store:
        count = store.ingest_directory(path)
        total = store.count_chunks()
    typer.echo(
        f"Ingested {count} chunks from {path} into {target_db} "
        f"(total={total}, embedder={settings.embedder_backend})"
    )


@app.command("lint-runbooks")
def lint_runbooks_cmd(
    path: Path = typer.Option(  # noqa: B008
        Path("data/runbooks"),
        "--path",
        help="Directory containing Markdown runbooks to validate.",
    ),
    as_of: str | None = typer.Option(
        None,
        "--as-of",
        help="Optional ISO date (YYYY-MM-DD) for deterministic staleness checks.",
    ),
) -> None:
    """Validate runbook frontmatter, freshness TTL, secrets/PII, and local links."""
    parsed_as_of = date.fromisoformat(as_of) if as_of is not None else None
    report = lint_runbooks(path, as_of=parsed_as_of)
    for issue in report.issues:
        typer.echo(f"[{issue.severity.upper()}] {issue.file} ({issue.code}): {issue.message}")
    typer.echo(
        f"Checked {report.files_checked} runbooks: "
        f"{report.error_count} error(s), {report.warning_count} warning(s)."
    )
    if not report.ok:
        raise typer.Exit(code=1)


@app.command("eval")
def eval_cmd(
    mode: Literal["replay", "live", "matrix"] = typer.Option(
        "replay",
        "--mode",
        help="Evaluation mode: replay (zero-key CI), live, or matrix (Models vs Harnesses).",
    ),
    dataset: Path = typer.Option(  # noqa: B008
        Path("evals/datasets/golden_v1.yaml"),
        "--dataset",
        help="Path to golden YAML eval dataset.",
    ),
    thresholds: Path = typer.Option(  # noqa: B008
        Path("evals/thresholds.yaml"),
        "--thresholds",
        help="Path to Go/No-Go gate thresholds YAML.",
    ),
    output: Path = typer.Option(  # noqa: B008
        Path("artifacts/eval_report.json"),
        "--output",
        help="Destination path for eval_report.json.",
    ),
    markdown: Path | None = typer.Option(  # noqa: B008
        None,
        "--markdown",
        help="Optional destination path for Markdown summary table.",
    ),
    offline_embed: bool = typer.Option(
        False,
        "--offline-embed/--no-offline-embed",
        help="Use deterministic offline HashNgramEmbedder instead of FastEmbedder.",
    ),
) -> None:
    """Run the CI Eval Harness and exit 1 if any Go/No-Go hard gate fails."""
    from runbook_pilot.evals.runner import run_eval

    settings = load_settings()
    use_offline = offline_embed or settings.embedder_backend == "hash"
    report, exit_code = run_eval(
        mode=mode,
        dataset_path=dataset,
        thresholds_path=thresholds,
        runbooks_dir=settings.runbooks_dir,
        policies_path=settings.policies_path,
        output_path=output,
        markdown_path=markdown,
        offline_embed=use_offline,
    )
    typer.echo(report.summary_markdown)
    if exit_code != 0:
        raise typer.Exit(code=exit_code)


@app.command("local-logs")
def local_logs_cmd(
    file: str = typer.Option(..., "--file", help="Log filename inside data/local_logs/."),
    query: str | None = typer.Option(None, "--query", help="Optional substring filter."),
    limit: int = typer.Option(25, "--limit", min=1, max=50, help="Max lines to return."),
) -> None:
    """Read a sandboxed local .jsonl/.log file with pre-return PII/secret redaction."""
    settings = load_settings()
    rt = TelemetryRuntime(settings=settings)
    env = rt.read_local_log_file(filename=file, query=query, limit=limit)
    typer.echo(env.model_dump_json(indent=2))
    if not env.ok:
        raise typer.Exit(code=1)


@app.command("github-context")
def github_context_cmd(
    repo: str = typer.Option(..., "--repo", help="GitHub repository slug (owner/repo)."),
    query: str = typer.Option(..., "--query", help="Search query for issues and PRs."),
    limit: int = typer.Option(10, "--limit", min=1, max=20, help="Max items to return."),
) -> None:
    """Search GitHub Issues/PRs read-only (SSRF-guarded, pre-redacted)."""
    settings = load_settings()
    rt = TelemetryRuntime(settings=settings)
    env = rt.search_github_context(repo=repo, query=query, limit=limit)
    typer.echo(env.model_dump_json(indent=2))
    if not env.ok:
        raise typer.Exit(code=1)


@app.command("propose-runbook")
def propose_runbook_cmd(
    runbook_id: str = typer.Option(..., "--runbook-id", help="Target runbook identifier."),
    diff_file: Path = typer.Option(  # noqa: B008
        ...,
        "--diff-file",
        exists=True,
        dir_okay=False,
        help="Path to proposed Markdown diff file.",
    ),
    evidence_ref: list[str] = typer.Option(  # noqa: B008
        [],
        "--evidence-ref",
        help="Verified evidence ref(s) backing this proposal (repeatable).",
    ),
    incident_id: str = typer.Option("INC-CLI-PROP", "--incident-id", help="Incident identifier."),
) -> None:
    """Write a redacted runbook proposal draft into data/runbook_proposals/ (never auto-indexes)."""
    settings = load_settings()
    diff_md = diff_file.read_text(encoding="utf-8")
    idem_key = ProposedAction.build_idempotency_key(
        incident_id,
        "propose_runbook_pr",
        {"runbook_id": runbook_id, "proposed_diff_md": diff_md, "evidence_refs": evidence_ref},
    )
    with AuditRepository(settings.sqlite_path) as audit_repo:
        actions = ActionsRuntime(
            audit_repo=audit_repo,
            settings=settings,
            enable_writes=True,
            incident_id=incident_id,
        )
        env = actions.propose_runbook_pr(
            runbook_id=runbook_id,
            proposed_diff_md=diff_md,
            evidence_refs=evidence_ref,
            idempotency_key=idem_key,
            dry_run=False,
        )
    typer.echo(env.model_dump_json(indent=2))
    if not env.ok:
        raise typer.Exit(code=1)


@app.command()
def triage(
    incident: Path = typer.Option(  # noqa: B008
        ...,
        "--incident",
        exists=True,
        dir_okay=False,
        help="Path to an IncidentInput JSON file.",
    ),
    fault: list[FaultType] = typer.Option(  # noqa: B008
        [],
        "--fault",
        help="Optional fault type(s) to inject on search_logs attempt 1.",
    ),
    mode: Literal["replay", "live"] = typer.Option(
        "replay",
        "--mode",
        help="Execution mode: replay (zero-key default) or live.",
    ),
    enable_writes: bool = typer.Option(
        False,
        "--enable-writes",
        help="Enable HITL-gated write proposal interrupt (still requires approve).",
    ),
    offline_embed: bool = typer.Option(
        False,
        "--offline-embed/--no-offline-embed",
        help="Use deterministic offline HashNgramEmbedder instead of FastEmbedder.",
    ),
    thread_id: str | None = typer.Option(
        None,
        "--thread-id",
        help="Optional explicit LangGraph thread ID.",
    ),
) -> None:
    """Run an end-to-end incident triage investigation."""
    settings = load_settings().model_copy(update={"mode": mode})
    if offline_embed:
        settings = settings.model_copy(update={"embedder_backend": "hash"})

    inc = IncidentInput.model_validate_json(incident.read_text(encoding="utf-8"))
    rules = [
        FaultRule(tool="search_logs", fault_type=ft, trigger_attempts=[1])
        for ft in fault
    ]
    fault_profile = FaultProfile(rules=rules)

    embedder = build_embedder(settings)
    with (
        AuditRepository(settings.sqlite_path) as audit_repo,
        SQLiteRunbookStore(settings.sqlite_path, embedder) as store,
        TriageRunner(
            settings=settings,
            runbook_store=store,
            audit_repo=audit_repo,
        ) as runner,
    ):
        if store.count_chunks() == 0 and settings.runbooks_dir.is_dir():
            store.ingest_directory(settings.runbooks_dir)
        result = runner.start_triage(
            inc,
            thread_id=thread_id,
            fault_profile=fault_profile,
            enable_writes=enable_writes,
            mode=mode,
        )

    typer.echo(f"thread_id={result.thread_id} incident_id={result.incident_id}")
    typer.echo(f"status={result.status} interrupted={result.interrupted}")
    if result.diagnosis is not None:
        typer.echo(f"summary: {result.diagnosis.root_cause_summary}")
        typer.echo(
            f"claims={len(result.diagnosis.claims)} "
            f"missing_data={len(result.diagnosis.missing_data)} "
            f"stale_runbooks={len(result.stale_runbooks)}"
        )
    if result.interrupted and result.pending_action is not None:
        pa = result.pending_action
        typer.echo(
            f"HITL approval required: tool={pa.tool_name} service={pa.service} "
            f"blast_radius={pa.blast_radius.value} key={pa.idempotency_key[:16]}..."
        )
        typer.echo(
            f"Resume with: runbookpilot approve --thread-id {result.thread_id} "
            "--decision approve|reject --reason \"...\""
        )


@app.command()
def approve(
    thread_id: str = typer.Option(
        ...,
        "--thread-id",
        help="Interrupted LangGraph thread ID to resume.",
    ),
    decision: Literal["approve", "reject"] = typer.Option(
        ...,
        "--decision",
        help="Human decision: approve or reject.",
    ),
    approver: str = typer.Option(
        "oncall-sre",
        "--approver",
        help="Approver identifier (emails/tokens are redacted before checkpointing).",
    ),
    reason: str = typer.Option(
        "",
        "--reason",
        help="Optional approval/rejection/override reason.",
    ),
    override_blueprint: bool = typer.Option(
        False,
        "--override-blueprint",
        help="Explicitly override Org Blueprint freeze/protection (requires --reason).",
    ),
    offline_embed: bool = typer.Option(
        False,
        "--offline-embed",
        help="Use deterministic offline HashNgramEmbedder.",
    ),
) -> None:
    """Resume an interrupted HITL triage checkpoint with a validated decision."""
    settings = load_settings()
    if offline_embed:
        settings = settings.model_copy(update={"embedder_backend": "hash"})

    approval = ApprovalDecision(
        approved=(decision == "approve"),
        approver=approver,
        reason=reason,
        override_blueprint=override_blueprint,
    )
    embedder = build_embedder(settings)
    with (
        AuditRepository(settings.sqlite_path) as audit_repo,
        SQLiteRunbookStore(settings.sqlite_path, embedder) as store,
        TriageRunner(
            settings=settings,
            runbook_store=store,
            audit_repo=audit_repo,
        ) as runner,
    ):
        try:
            result = runner.resume_triage(thread_id, approval)
        except KeyError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1) from exc

    receipt_status = (
        result.execution_receipt.status if result.execution_receipt is not None else "none"
    )
    typer.echo(f"thread_id={result.thread_id} status={result.status} receipt={receipt_status}")


@app.command()
def serve(
    host: str | None = typer.Option(
        None,
        "--host",
        help="Bind host (defaults to Settings.bind_host = 127.0.0.1).",
    ),
    port: int | None = typer.Option(
        None,
        "--port",
        min=1,
        max=65535,
        help="HTTP port (defaults to Settings.api_port = 8080).",
    ),
    offline_embed: bool = typer.Option(
        False,
        "--offline-embed/--no-offline-embed",
        help="Use deterministic offline HashNgramEmbedder instead of FastEmbedder.",
    ),
) -> None:
    """Run the FastAPI REST/SSE server with mounted stateless Streamable HTTP /mcp."""
    import uvicorn

    from runbook_pilot.api import create_app

    settings = load_settings()
    bind_host = host if host is not None else settings.bind_host
    bind_port = port if port is not None else settings.api_port
    api_app = create_app(settings=settings, offline_embed=offline_embed or None)
    uvicorn.run(api_app, host=bind_host, port=bind_port)


@app.command()
def mcp(
    transport: Literal["stdio", "http"] = typer.Option(
        "stdio",
        "--transport",
        help="MCP transport: stdio or stateless Streamable HTTP.",
    ),
    port: int = typer.Option(
        8081,
        "--port",
        min=1,
        max=65535,
        help="HTTP port when --transport http is selected.",
    ),
    server_kind: Literal["telemetry", "actions"] = typer.Option(
        "telemetry",
        "--server",
        help="Server contour: read-only telemetry (default) or opt-in actions proxy.",
    ),
    enable_writes: bool = typer.Option(
        False,
        "--enable-writes",
        help="Explicit opt-in required to start the mutating actions MCP server.",
    ),
    offline_embed: bool = typer.Option(
        False,
        "--offline-embed",
        help="Use deterministic offline HashNgramEmbedder for search_runbooks_mcp.",
    ),
) -> None:
    """Start the RunbookPilot FastMCP server over stdio or stateless Streamable HTTP."""
    settings = load_settings().model_copy(update={"mcp_port": port})
    if offline_embed:
        settings = settings.model_copy(update={"embedder_backend": "hash"})

    audit_repo = AuditRepository(settings.sqlite_path)
    runbook_store: SQLiteRunbookStore | None = None
    try:
        if server_kind == "actions":
            writes_allowed = enable_writes or settings.enable_writes
            try:
                server = create_actions_server(
                    enable_writes=writes_allowed,
                    audit_repo=audit_repo,
                    settings=settings,
                )
            except PolicyViolationError as exc:
                typer.echo(f"Blocked: {exc}", err=True)
                raise typer.Exit(code=1) from exc
        else:
            embedder = build_embedder(settings)
            runbook_store = SQLiteRunbookStore(settings.sqlite_path, embedder)
            server = create_telemetry_server(
                settings=settings,
                runbook_store=runbook_store,
                audit_repo=audit_repo,
            )

        if transport == "stdio":
            server.run(transport="stdio")
        else:
            import uvicorn

            bearer_secret = (
                settings.mcp_bearer_token.get_secret_value()
                if settings.mcp_bearer_token is not None
                else None
            )
            authed_app = BearerAuthMiddleware(
                server.streamable_http_app(),
                static_token=bearer_secret,
                protected_paths=("/mcp",),
            )
            http_app = OriginCheckMiddleware(
                authed_app,
                allowed_origins=settings.allowed_origins,
            )
            typer.echo(
                f"Starting runbookpilot-{server_kind}-mcp on "
                f"http://{settings.bind_host}:{port}/mcp"
            )
            uvicorn.run(http_app, host=settings.bind_host, port=port)
    finally:
        if runbook_store is not None:
            runbook_store.close()
        audit_repo.close()


if __name__ == "__main__":
    app()
