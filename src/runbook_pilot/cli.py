"""CLI entrypoint for RunbookPilot (expanded across phases F1-F6)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import typer

from runbook_pilot import __version__
from runbook_pilot.config import load_settings
from runbook_pilot.rag import SQLiteRunbookStore, build_embedder, lint_runbooks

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


if __name__ == "__main__":
    app()
