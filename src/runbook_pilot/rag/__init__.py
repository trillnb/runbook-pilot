"""Hybrid RAG (SQLite FTS5 + sqlite-vec + SQL RRF), chunking, freshness, and linting."""

from runbook_pilot.rag.chunker import (
    ParsedRunbook,
    RunbookFrontmatter,
    chunk_markdown,
    chunk_markdown_text,
    compute_freshness,
    parse_frontmatter,
    parse_runbook_file,
    slugify_section,
)
from runbook_pilot.rag.embedder import (
    Embedder,
    FastEmbedder,
    HashNgramEmbedder,
    build_embedder,
)
from runbook_pilot.rag.linter import LintIssue, LintReport, lint_runbooks
from runbook_pilot.rag.pg_store import PostgresRunbookStore
from runbook_pilot.rag.store import (
    RunbookStore,
    SQLiteRunbookStore,
    format_stale_warning,
)

__all__ = [
    "Embedder",
    "FastEmbedder",
    "HashNgramEmbedder",
    "LintIssue",
    "LintReport",
    "ParsedRunbook",
    "PostgresRunbookStore",
    "RunbookFrontmatter",
    "RunbookStore",
    "SQLiteRunbookStore",
    "build_embedder",
    "chunk_markdown",
    "chunk_markdown_text",
    "compute_freshness",
    "format_stale_warning",
    "lint_runbooks",
    "parse_frontmatter",
    "parse_runbook_file",
    "slugify_section",
]
