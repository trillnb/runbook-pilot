"""SQLite hybrid RAG store combining FTS5 BM25, sqlite-vec cosine KNN, and SQL RRF."""

from __future__ import annotations

import re
import sqlite3
import threading
from collections.abc import Mapping, Sequence
from datetime import date
from pathlib import Path
from types import TracebackType
from typing import Any, Literal, Protocol, cast, runtime_checkable

import sqlite_vec  # type: ignore[import-untyped]

from runbook_pilot.rag.chunker import compute_freshness, parse_runbook_file
from runbook_pilot.rag.embedder import Embedder
from runbook_pilot.schemas import RunbookChunk

RRF_K = 60
STALE_DECAY_MULTIPLIER = 0.70

_FTS_TOKEN_RE = re.compile(r"\w+", re.UNICODE)
_FTS_STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "from", "via", "into", "that", "this",
        "are", "was", "were", "has", "have", "not", "but", "to", "of", "in",
        "on", "at", "by", "is", "an", "as", "be", "or",
        "\u0432", "\u043d\u0430", "\u043f\u043e", "\u0438", "\u0441",
        "\u0438\u0437", "\u043e\u0442", "\u0434\u043b\u044f", "\u043a",
        "\u043f\u0440\u0438", "\u0447\u0442\u043e", "\u043a\u0430\u043a",
    }
)
_SourceType = Literal["runbook", "approved_postmortem"]


@runtime_checkable
class RunbookStore(Protocol):
    """Abstract interface for RunbookPilot RAG stores (SQLite MVP, PostgreSQL v1.0)."""

    def ingest_directory(self, directory: Path, *, as_of: date | None = None) -> int:
        """Parse and ingest all Markdown runbooks inside ``directory``."""
        ...

    def ingest_chunks(
        self,
        chunks: Sequence[RunbookChunk],
        *,
        tags_by_runbook: Mapping[str, Sequence[str]] | None = None,
    ) -> int:
        """Idempotently ingest pre-parsed chunks grouped by ``runbook_id``."""
        ...

    def search(
        self,
        query: str,
        *,
        service: str | None = None,
        top_k: int = 5,
        as_of: date | None = None,
    ) -> list[RunbookChunk]:
        """Run hybrid retrieval (BM25 + vector + RRF + freshness decay)."""
        ...

    def count_chunks(self) -> int:
        """Return the total number of indexed runbook chunks."""
        ...


def format_stale_warning(chunk: RunbookChunk) -> str:
    """Return the standard stale-runbook warning badge when ``chunk.is_stale`` is True."""
    if not chunk.is_stale:
        return ""
    return f"[STALE RUNBOOK WARNING: last verified {chunk.age_days} days ago]"


def _escape_fts5_term(token: str) -> str:
    return '"' + token.replace('"', '""') + '"'


def _build_fts5_query(query: str) -> str:
    """Convert arbitrary user/error text into a syntax-safe FTS5 MATCH query."""
    tokens = _FTS_TOKEN_RE.findall(query)
    if not tokens:
        return ""
    filtered = [tok for tok in tokens if tok.lower() not in _FTS_STOPWORDS]
    active_tokens = filtered if filtered else tokens
    seen: dict[str, None] = {}
    for token in active_tokens:
        key = token.lower()
        seen.setdefault(key, None)
        if "_" in token:
            for part in token.split("_"):
                if part and part.lower() not in _FTS_STOPWORDS:
                    seen.setdefault(part.lower(), None)
    return " OR ".join(_escape_fts5_term(tok) for tok in seen)


def _chunk_embedding_text(chunk: RunbookChunk, tags_text: str) -> str:
    parts = [chunk.title, chunk.section, chunk.service]
    if tags_text:
        parts.append(tags_text)
    parts.append(chunk.content)
    return "\n".join(parts)


class SQLiteRunbookStore:
    """Single-file SQLite WAL store using FTS5 BM25 + ``sqlite-vec`` + SQL RRF (k=60)."""

    def __init__(self, db_path: Path | str, embedder: Embedder) -> None:
        self._is_memory = str(db_path) == ":memory:"
        self.db_path: Path | str = ":memory:" if self._is_memory else Path(db_path)
        self.embedder = embedder
        self._dim = embedder.dimensions
        if not self._is_memory:
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._initialize()

    def _initialize(self) -> None:
        with self._lock:
            self._conn.enable_load_extension(True)
            try:
                sqlite_vec.load(self._conn)
            finally:
                self._conn.enable_load_extension(False)

            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                f"""
                CREATE TABLE IF NOT EXISTS runbook_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS runbook_chunks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rb_ref TEXT NOT NULL UNIQUE,
                    runbook_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    section TEXT NOT NULL,
                    service TEXT NOT NULL,
                    content TEXT NOT NULL,
                    tags_text TEXT NOT NULL DEFAULT '',
                    owner TEXT NOT NULL,
                    last_verified_date TEXT NOT NULL,
                    ttl_days INTEGER NOT NULL,
                    source_type TEXT NOT NULL,
                    git_sha TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_runbook_chunks_runbook_id
                    ON runbook_chunks (runbook_id);

                CREATE INDEX IF NOT EXISTS idx_runbook_chunks_service
                    ON runbook_chunks (service);

                CREATE VIRTUAL TABLE IF NOT EXISTS runbook_fts USING fts5(
                    rb_ref UNINDEXED,
                    service UNINDEXED,
                    title,
                    section,
                    tags_text,
                    content,
                    tokenize = 'unicode61'
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS runbook_vec USING vec0(
                    chunk_id INTEGER PRIMARY KEY,
                    embedding float[{self._dim}] distance_metric=cosine
                );
                """
            )
            row = self._conn.execute(
                "SELECT value FROM runbook_meta WHERE key = 'embedder_dim'"
            ).fetchone()
            if row is None:
                self._conn.execute(
                    "INSERT INTO runbook_meta (key, value) VALUES ('embedder_dim', ?)",
                    (str(self._dim),),
                )
            elif int(row["value"]) != self._dim:
                raise ValueError(
                    f"Existing runbook store uses embedder_dim={row['value']}, "
                    f"but current embedder has dimensions={self._dim}"
                )
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> SQLiteRunbookStore:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def count_chunks(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM runbook_chunks").fetchone()
        return int(row[0]) if row is not None else 0

    def ingest_chunks(
        self,
        chunks: Sequence[RunbookChunk],
        *,
        tags_by_runbook: Mapping[str, Sequence[str]] | None = None,
    ) -> int:
        """Idempotently replace all chunks belonging to each ``runbook_id`` in ``chunks``."""
        if not chunks:
            return 0

        tags_lookup = tags_by_runbook or {}
        tags_texts = [
            " ".join(
                str(t).strip()
                for t in tags_lookup.get(chunk.runbook_id, ())
                if str(t).strip()
            )
            for chunk in chunks
        ]
        embed_inputs = [
            _chunk_embedding_text(chunk, tags_text)
            for chunk, tags_text in zip(chunks, tags_texts, strict=True)
        ]
        vectors = self.embedder.embed_documents(embed_inputs)
        if len(vectors) != len(chunks):
            raise RuntimeError("Embedder returned mismatched vector count")

        runbook_ids = sorted({chunk.runbook_id for chunk in chunks})
        with self._lock, self._conn:
            # Remove prior chunks (and matching FTS/vec rows) for each re-ingested runbook.
            for runbook_id in runbook_ids:
                existing_rows = self._conn.execute(
                    "SELECT id FROM runbook_chunks WHERE runbook_id = ?",
                    (runbook_id,),
                ).fetchall()
                for existing in existing_rows:
                    old_id = int(existing["id"])
                    self._conn.execute("DELETE FROM runbook_vec WHERE chunk_id = ?", (old_id,))
                    self._conn.execute("DELETE FROM runbook_fts WHERE rowid = ?", (old_id,))
                self._conn.execute(
                    "DELETE FROM runbook_chunks WHERE runbook_id = ?",
                    (runbook_id,),
                )

            for chunk, tags_text, vector in zip(chunks, tags_texts, vectors, strict=True):
                if len(vector) != self._dim:
                    raise ValueError(
                        f"Expected embedding dim {self._dim}, got {len(vector)}"
                    )
                cur = self._conn.execute(
                    """
                    INSERT INTO runbook_chunks (
                        rb_ref, runbook_id, title, section, service, content,
                        tags_text, owner, last_verified_date, ttl_days, source_type, git_sha
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        chunk.rb_ref,
                        chunk.runbook_id,
                        chunk.title,
                        chunk.section,
                        chunk.service,
                        chunk.content,
                        tags_text,
                        chunk.owner,
                        chunk.last_verified_date,
                        chunk.ttl_days,
                        chunk.source_type,
                        chunk.git_sha,
                    ),
                )
                chunk_id = int(cur.lastrowid) if cur.lastrowid is not None else 0
                if chunk_id <= 0:
                    raise RuntimeError(f"Failed to insert chunk {chunk.rb_ref!r}")
                self._conn.execute(
                    """
                    INSERT INTO runbook_fts (
                        rowid, rb_ref, service, title, section, tags_text, content
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        chunk_id,
                        chunk.rb_ref,
                        chunk.service,
                        chunk.title,
                        chunk.section,
                        tags_text,
                        chunk.content,
                    ),
                )
                self._conn.execute(
                    "INSERT INTO runbook_vec (chunk_id, embedding) VALUES (?, ?)",
                    (chunk_id, sqlite_vec.serialize_float32(vector)),
                )

        return len(chunks)

    def ingest_directory(self, directory: Path, *, as_of: date | None = None) -> int:
        """Parse and ingest every ``*.md`` runbook inside ``directory``."""
        if not directory.is_dir():
            raise FileNotFoundError(f"Runbooks directory not found: {directory}")
        all_chunks: list[RunbookChunk] = []
        tags_by_runbook: dict[str, list[str]] = {}
        seen_runbook_ids: dict[str, str] = {}
        for md_path in sorted(directory.glob("*.md")):
            parsed = parse_runbook_file(md_path, as_of=as_of)
            rb_id = parsed.frontmatter.runbook_id
            if rb_id in seen_runbook_ids:
                raise ValueError(
                    f"Duplicate runbook_id {rb_id!r} found in {md_path.name} "
                    f"(already defined in {seen_runbook_ids[rb_id]})"
                )
            seen_runbook_ids[rb_id] = md_path.name
            all_chunks.extend(parsed.chunks)
            tags_by_runbook[rb_id] = parsed.frontmatter.tags
        return self.ingest_chunks(all_chunks, tags_by_runbook=tags_by_runbook)

    @staticmethod
    def _row_to_chunk(
        row: sqlite3.Row,
        raw_score: float,
        *,
        as_of: date | None,
    ) -> RunbookChunk:
        last_verified = str(row["last_verified_date"])
        ttl_days = int(row["ttl_days"])
        age_days, is_stale = compute_freshness(last_verified, ttl_days, as_of=as_of)
        score = max(0.0, float(raw_score))
        if is_stale:
            score *= STALE_DECAY_MULTIPLIER
        return RunbookChunk(
            rb_ref=str(row["rb_ref"]),
            runbook_id=str(row["runbook_id"]),
            title=str(row["title"]),
            section=str(row["section"]),
            service=str(row["service"]),
            content=str(row["content"]),
            owner=str(row["owner"]),
            last_verified_date=last_verified,
            ttl_days=ttl_days,
            age_days=age_days,
            is_stale=is_stale,
            source_type=cast(_SourceType, str(row["source_type"])),
            rrf_score=round(score, 6),
            git_sha=str(row["git_sha"]) if row["git_sha"] is not None else None,
        )

    @staticmethod
    def _finalize_results(
        rows: Sequence[sqlite3.Row],
        *,
        top_k: int,
        as_of: date | None,
    ) -> list[RunbookChunk]:
        chunks = [
            SQLiteRunbookStore._row_to_chunk(row, float(row["rrf_score"]), as_of=as_of)
            for row in rows
        ]
        chunks.sort(key=lambda c: (-c.rrf_score, c.rb_ref))
        return chunks[:top_k]

    def search_bm25(
        self,
        query: str,
        *,
        service: str | None = None,
        top_k: int = 5,
        as_of: date | None = None,
    ) -> list[RunbookChunk]:
        """Pure FTS5 BM25 retrieval helper (with freshness decay)."""
        if top_k < 1:
            raise ValueError("top_k must be >= 1")
        fts_query = _build_fts5_query(query)
        if not fts_query:
            return []

        candidate_k = max(top_k * 5, 25)
        params: list[Any] = [fts_query]
        service_clause = ""
        if service is not None:
            service_clause = "AND f.service = ?"
            params.append(service)
        params.append(candidate_k)

        sql = f"""
            WITH fts_matches AS (
                SELECT
                    f.rowid AS chunk_id,
                    ROW_NUMBER() OVER (
                        ORDER BY bm25(runbook_fts, 0.0, 0.0, 3.0, 2.0, 4.0, 1.0) ASC
                    ) AS fts_rank
                FROM runbook_fts f
                WHERE runbook_fts MATCH ? {service_clause}
                ORDER BY bm25(runbook_fts, 0.0, 0.0, 3.0, 2.0, 4.0, 1.0) ASC
                LIMIT ?
            )
            SELECT c.rb_ref, c.runbook_id, c.title, c.section, c.service, c.content,
                   c.owner, c.last_verified_date, c.ttl_days, c.source_type, c.git_sha,
                   1.0 / ({RRF_K}.0 + m.fts_rank) AS rrf_score
            FROM fts_matches m
            INNER JOIN runbook_chunks c ON c.id = m.chunk_id
            ORDER BY rrf_score DESC
        """  # noqa: S608
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return self._finalize_results(rows, top_k=top_k, as_of=as_of)

    def search_vector(
        self,
        query: str,
        *,
        service: str | None = None,
        top_k: int = 5,
        as_of: date | None = None,
    ) -> list[RunbookChunk]:
        """Pure ``sqlite-vec`` cosine KNN retrieval helper (with freshness decay)."""
        if top_k < 1:
            raise ValueError("top_k must be >= 1")
        total = self.count_chunks()
        if total == 0:
            return []

        query_vec = self.embedder.embed_query(query)
        vec_blob = sqlite_vec.serialize_float32(query_vec)
        base_k = max(top_k * 8, 40) if service is not None else max(top_k * 5, 25)
        vec_k = min(total, base_k)
        params: list[Any] = [vec_blob, vec_k]
        service_clause = ""
        if service is not None:
            service_clause = "AND c.service = ?"
            params.append(service)

        sql = f"""
            WITH vec_matches AS (
                SELECT
                    v.chunk_id AS chunk_id,
                    ROW_NUMBER() OVER (ORDER BY v.distance ASC) AS vec_rank
                FROM runbook_vec v
                WHERE v.embedding MATCH ? AND k = ?
            )
            SELECT c.rb_ref, c.runbook_id, c.title, c.section, c.service, c.content,
                   c.owner, c.last_verified_date, c.ttl_days, c.source_type, c.git_sha,
                   1.0 / ({RRF_K}.0 + m.vec_rank) AS rrf_score
            FROM vec_matches m
            INNER JOIN runbook_chunks c ON c.id = m.chunk_id
            WHERE 1 = 1 {service_clause}
            ORDER BY rrf_score DESC
        """  # noqa: S608
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return self._finalize_results(rows, top_k=top_k, as_of=as_of)

    def search(
        self,
        query: str,
        *,
        service: str | None = None,
        top_k: int = 5,
        as_of: date | None = None,
    ) -> list[RunbookChunk]:
        """Hybrid SQL RRF retrieval merging ``runbook_vec`` and ``runbook_fts`` CTEs."""
        if top_k < 1:
            raise ValueError("top_k must be >= 1")
        total = self.count_chunks()
        if total == 0:
            return []

        fts_query = _build_fts5_query(query)
        if not fts_query:
            return self.search_vector(query, service=service, top_k=top_k, as_of=as_of)

        query_vec = self.embedder.embed_query(query)
        vec_blob = sqlite_vec.serialize_float32(query_vec)
        base_k = max(top_k * 8, 40) if service is not None else max(top_k * 6, 30)
        vec_k = min(total, base_k)
        fts_k = max(top_k * 6, 30)

        service_vec_clause = ""
        service_fts_clause = ""
        params: list[Any] = [vec_blob, vec_k]
        if service is not None:
            service_vec_clause = "WHERE c.service = ?"
            params.append(service)
        params.append(fts_query)
        if service is not None:
            service_fts_clause = "AND f.service = ?"
            params.append(service)
        params.append(fts_k)

        sql = f"""
            WITH vec_raw AS (
                SELECT v.chunk_id AS chunk_id, v.distance AS distance
                FROM runbook_vec v
                WHERE v.embedding MATCH ? AND k = ?
            ),
            vec_matches AS (
                SELECT
                    vr.chunk_id AS chunk_id,
                    ROW_NUMBER() OVER (ORDER BY vr.distance ASC) AS vec_rank
                FROM vec_raw vr
                INNER JOIN runbook_chunks c ON c.id = vr.chunk_id
                {service_vec_clause}
            ),
            fts_matches AS (
                SELECT
                    f.rowid AS chunk_id,
                    ROW_NUMBER() OVER (
                        ORDER BY bm25(runbook_fts, 0.0, 0.0, 3.0, 2.0, 4.0, 1.0) ASC
                    ) AS fts_rank
                FROM runbook_fts f
                WHERE runbook_fts MATCH ? {service_fts_clause}
                ORDER BY bm25(runbook_fts, 0.0, 0.0, 3.0, 2.0, 4.0, 1.0) ASC
                LIMIT ?
            ),
            rrf_union AS (
                SELECT chunk_id, 1.0 / ({RRF_K}.0 + vec_rank) AS score FROM vec_matches
                UNION ALL
                SELECT chunk_id, 1.0 / ({RRF_K}.0 + fts_rank) AS score FROM fts_matches
            ),
            fused AS (
                SELECT chunk_id, SUM(score) AS rrf_score
                FROM rrf_union
                GROUP BY chunk_id
            )
            SELECT c.rb_ref, c.runbook_id, c.title, c.section, c.service, c.content,
                   c.owner, c.last_verified_date, c.ttl_days, c.source_type, c.git_sha,
                   fused.rrf_score AS rrf_score
            FROM fused
            INNER JOIN runbook_chunks c ON c.id = fused.chunk_id
            ORDER BY fused.rrf_score DESC
        """  # noqa: S608
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return self._finalize_results(rows, top_k=top_k, as_of=as_of)
