"""CLI entrypoint for RunbookPilot (expanded across phases F1-F6)."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Literal

import typer

from runbook_pilot import __version__
from runbook_pilot.audit import AuditRepository
from runbook_pilot.config import load_settings
from runbook_pilot.mcp_server import (
    OriginCheckMiddleware,
    create_actions_server,
    create_telemetry_server,
)
from runbook_pilot.rag import SQLiteRunbookStore, build_embedder, lint_runbooks
from runbook_pilot.security import PolicyViolationError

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
        "--offline-embed",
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
        "--offline-embed",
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

            http_app = OriginCheckMiddleware(
                server.streamable_http_app(),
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
