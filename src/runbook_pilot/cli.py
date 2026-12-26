"""CLI entrypoint for RunbookPilot (expanded across phases F1-F6)."""

from __future__ import annotations

import typer

from runbook_pilot import __version__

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


if __name__ == "__main__":
    app()
