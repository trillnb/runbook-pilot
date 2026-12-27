"""v1.0 PostgreSQL + pgvector + tsvector RunbookStore adapter (lazy optional psycopg)."""

from __future__ import annotations

import importlib
from collections.abc import Mapping, Sequence
from datetime import date
from pathlib import Path
from typing import Any, Literal, cast

from runbook_pilot.rag.chunker import compute_freshness, parse_runbook_file
from runbook_pilot.rag.embedder import Embedder
from runbook_pilot.rag.store import RRF_K, STALE_DECAY_MULTIPLIER
from runbook_pilot.schemas import RunbookChunk

_SourceType = Literal["runbook", "approved_postmortem"]
_PSYCOPG_MODULE = "psycopg"

SCHEMA_SQL = """
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS runbook_chunks (
    id BIGSERIAL PRIMARY KEY,
    rb_ref TEXT NOT NULL UNIQUE,
    runbook_id TEXT NOT NULL,
    title TEXT NOT NULL,
    section TEXT NOT NULL,
    service TEXT NOT NULL,
    content TEXT NOT NULL,
    tags_text TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL,
    last_verified_date DATE NOT NULL,
    ttl_days INTEGER NOT NULL,
    source_type TEXT NOT NULL,
    git_sha TEXT,
    embedding vector({dim}) NOT NULL,
    tsv tsvector GENERATED ALWAYS AS (
        setweight(to_tsvector('simple', coalesce(title, '')), 'A') ||
        setweight(to_tsvector('simple', coalesce(tags_text, '')), 'A') ||
        setweight(to_tsvector('simple', coalesce(section, '')), 'B') ||
        setweight(to_tsvector('simple', coalesce(content, '')), 'C')
    ) STORED
);

CREATE INDEX IF NOT EXISTS idx_pg_runbook_chunks_runbook_id
    ON runbook_chunks (runbook_id);

CREATE INDEX IF NOT EXISTS idx_pg_runbook_chunks_service
    ON runbook_chunks (service);

CREATE INDEX IF NOT EXISTS idx_pg_runbook_chunks_tsv
    ON runbook_chunks USING GIN (tsv);

CREATE INDEX IF NOT EXISTS idx_pg_runbook_chunks_embedding
    ON runbook_chunks USING hnsw (embedding vector_cosine_ops);
"""

RRF_SEARCH_SQL = """
WITH vec_matches AS (
    SELECT
        id,
        ROW_NUMBER() OVER (ORDER BY embedding <=> %s::vector ASC) AS vec_rank
    FROM runbook_chunks
    WHERE (%s::text IS NULL OR service = %s::text)
    ORDER BY embedding <=> %s::vector ASC
    LIMIT %s
),
fts_matches AS (
    SELECT
        id,
        ROW_NUMBER() OVER (
            ORDER BY ts_rank_cd(tsv, plainto_tsquery('simple', %s)) DESC
        ) AS fts_rank
    FROM runbook_chunks
    WHERE tsv @@ plainto_tsquery('simple', %s)
      AND (%s::text IS NULL OR service = %s::text)
    LIMIT %s
),
fused AS (
    SELECT
        COALESCE(v.id, f.id) AS id,
        COALESCE(1.0 / (%s::float + v.vec_rank), 0.0)
        + COALESCE(1.0 / (%s::float + f.fts_rank), 0.0) AS rrf_score
    FROM vec_matches v
    FULL OUTER JOIN fts_matches f ON v.id = f.id
)
SELECT
    c.rb_ref, c.runbook_id, c.title, c.section, c.service, c.content,
    c.owner, c.last_verified_date::text, c.ttl_days, c.source_type, c.git_sha,
    fused.rrf_score
FROM fused
INNER JOIN runbook_chunks c ON c.id = fused.id
ORDER BY fused.rrf_score DESC
LIMIT %s;
"""


def _vector_literal(vec: Sequence[float]) -> str:
    return "[" + ",".join(f"{float(v):.6f}" for v in vec) + "]"


class PostgresRunbookStore:
    """PostgreSQL + ``pgvector`` + ``tsvector`` implementation of ``RunbookStore``.

    Uses lazy optional ``psycopg`` import so zero-key SQLite CI never requires Postgres.
    """

    def __init__(self, dsn: str, embedder: Embedder) -> None:
        if not dsn.strip():
            raise ValueError("PostgreSQL DSN must not be empty")
        self._dsn = dsn
        self.embedder = embedder
        self._dim = embedder.dimensions
        self._conn: Any | None = None

    def schema_sql(self) -> str:
        """Return rendered DDL SQL for this embedder's vector dimensionality."""
        return SCHEMA_SQL.format(dim=self._dim)

    def _connect(self) -> Any:
        if self._conn is not None:
            return self._conn
        try:
            psycopg_mod = importlib.import_module(_PSYCOPG_MODULE)
        except ImportError as exc:
            raise RuntimeError(
                "psycopg is not installed; install Postgres driver for the v1.0 pgvector profile"
            ) from exc
        conn = psycopg_mod.connect(self._dsn)
        with conn.cursor() as cur:
            cur.execute(self.schema_sql())
        conn.commit()
        self._conn = conn
        return conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def count_chunks(self) -> int:
        conn = self._connect()
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM runbook_chunks;")
            row = cur.fetchone()
        return int(row[0]) if row is not None else 0

    def ingest_chunks(
        self,
        chunks: Sequence[RunbookChunk],
        *,
        tags_by_runbook: Mapping[str, Sequence[str]] | None = None,
    ) -> int:
        if not chunks:
            return 0
        tags_lookup = tags_by_runbook or {}
        tags_texts = [
            " ".join(str(t).strip() for t in tags_lookup.get(c.runbook_id, ()) if str(t).strip())
            for c in chunks
        ]
        vectors = self.embedder.embed_documents(
            [
                f"{c.title}\n{c.section}\n{c.service}\n{t}\n{c.content}"
                for c, t in zip(chunks, tags_texts, strict=True)
            ]
        )
        runbook_ids = sorted({c.runbook_id for c in chunks})
        conn = self._connect()
        with conn.cursor() as cur:
            for rb_id in runbook_ids:
                cur.execute("DELETE FROM runbook_chunks WHERE runbook_id = %s;", (rb_id,))
            for chunk, tags_text, vec in zip(chunks, tags_texts, vectors, strict=True):
                cur.execute(
                    """
                    INSERT INTO runbook_chunks (
                        rb_ref, runbook_id, title, section, service, content,
                        tags_text, owner, last_verified_date, ttl_days, source_type,
                        git_sha, embedding
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s,
                        %s, %s, %s::date, %s, %s,
                        %s, %s::vector
                    );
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
                        _vector_literal(vec),
                    ),
                )
        conn.commit()
        return len(chunks)

    def ingest_directory(self, directory: Path, *, as_of: date | None = None) -> int:
        if not directory.is_dir():
            raise FileNotFoundError(f"Runbooks directory not found: {directory}")
        all_chunks: list[RunbookChunk] = []
        tags_by_runbook: dict[str, list[str]] = {}
        seen_ids: dict[str, str] = {}
        for md_path in sorted(directory.glob("*.md")):
            parsed = parse_runbook_file(md_path, as_of=as_of)
            rb_id = parsed.frontmatter.runbook_id
            if rb_id in seen_ids:
                raise ValueError(
                    f"Duplicate runbook_id {rb_id!r} in {md_path.name} "
                    f"(already in {seen_ids[rb_id]})"
                )
            seen_ids[rb_id] = md_path.name
            all_chunks.extend(parsed.chunks)
            tags_by_runbook[rb_id] = parsed.frontmatter.tags
        return self.ingest_chunks(all_chunks, tags_by_runbook=tags_by_runbook)

    def search(
        self,
        query: str,
        *,
        service: str | None = None,
        top_k: int = 5,
        as_of: date | None = None,
    ) -> list[RunbookChunk]:
        if top_k < 1:
            raise ValueError("top_k must be >= 1")
        candidate_k = max(top_k * 6, 30)
        q_vec = _vector_literal(self.embedder.embed_query(query))
        conn = self._connect()
        with conn.cursor() as cur:
            cur.execute(
                RRF_SEARCH_SQL,
                (
                    q_vec,
                    service,
                    service,
                    q_vec,
                    candidate_k,
                    query,
                    query,
                    service,
                    service,
                    candidate_k,
                    float(RRF_K),
                    float(RRF_K),
                    candidate_k,
                ),
            )
            rows = cur.fetchall()

        results: list[RunbookChunk] = []
        for row in rows:
            last_verified = str(row[7])
            ttl_days = int(row[8])
            age_days, is_stale = compute_freshness(last_verified, ttl_days, as_of=as_of)
            score = max(0.0, float(row[11]))
            if is_stale:
                score *= STALE_DECAY_MULTIPLIER
            results.append(
                RunbookChunk(
                    rb_ref=str(row[0]),
                    runbook_id=str(row[1]),
                    title=str(row[2]),
                    section=str(row[3]),
                    service=str(row[4]),
                    content=str(row[5]),
                    owner=str(row[6]),
                    last_verified_date=last_verified,
                    ttl_days=ttl_days,
                    age_days=age_days,
                    is_stale=is_stale,
                    source_type=cast(_SourceType, str(row[9])),
                    rrf_score=round(score, 6),
                    git_sha=str(row[10]) if row[10] is not None else None,
                )
            )
        results.sort(key=lambda c: (-c.rrf_score, c.rb_ref))
        return results[:top_k]
