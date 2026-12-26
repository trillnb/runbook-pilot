"""Phase 2 tests for SQLite FTS5 + sqlite-vec + SQL RRF hybrid RAG store."""

from __future__ import annotations

import math
import sqlite3
from collections.abc import Sequence
from datetime import date
from pathlib import Path

import pytest

from runbook_pilot.rag.embedder import FastEmbedder, HashNgramEmbedder
from runbook_pilot.rag.store import (
    RRF_K,
    STALE_DECAY_MULTIPLIER,
    SQLiteRunbookStore,
    format_stale_warning,
)
from runbook_pilot.schemas import RunbookChunk

_REPO_ROOT = Path(__file__).resolve().parents[1]
_RUNBOOKS_DIR = _REPO_ROOT / "data" / "runbooks"
_AS_OF = date(2026, 12, 26)


class _ControlledSemanticEmbedder:
    """Deterministic toy embedder modelling semantic vectors vs orthogonal error codes."""

    def __init__(self, dimensions: int = 16) -> None:
        self._dimensions = dimensions

    @property
    def dimensions(self) -> int:
        return self._dimensions

    def _embed_doc(self, text: str) -> list[float]:
        lowered = text.lower()
        v = [0.0] * self._dimensions
        if "duplicate" in lowered:
            v[0] = 1.0
        elif "connections exhausted" in lowered:
            # Slightly aligned with query axis v[3] so pure-vector falsely prefers noise over
            # the rare exact error code (while BM25 gives noise zero score).
            v[1] = 0.6
            v[3] = 0.8
        elif "rare-token-doc" in lowered:
            v[2] = 0.8
            v[3] = 0.6
        else:
            v[15] = 1.0
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / norm for x in v]

    def _embed_q(self, text: str) -> list[float]:
        lowered = text.lower()
        v = [0.0] * self._dimensions
        if "charged twice" in lowered or "double-charged" in lowered:
            v[0] = 1.0
        elif "err_rare_774" in lowered:
            v[3] = 1.0
        else:
            v[15] = 1.0
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / norm for x in v]

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        return [self._embed_doc(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._embed_q(text)


def test_sqlite_runbook_store_wal_and_idempotent_reingest_no_orphans(tmp_path: Path) -> None:
    db_path = tmp_path / "rag.db"
    embedder = HashNgramEmbedder(dimensions=384)
    with SQLiteRunbookStore(db_path, embedder) as store:
        first_count = store.ingest_directory(_RUNBOOKS_DIR, as_of=_AS_OF)
        assert first_count > 8
        assert store.count_chunks() == first_count

        # Re-ingest same directory: counts stay identical across chunks, FTS, and vec.
        second_count = store.ingest_directory(_RUNBOOKS_DIR, as_of=_AS_OF)
        assert second_count == first_count
        assert store.count_chunks() == first_count

        # Shrink an existing runbook from 2 chunks to 1 chunk -> zero orphan FTS/vec rows.
        two_chunks = [
            RunbookChunk(
                rb_ref="RB-shrink#sec-1",
                runbook_id="RB-shrink",
                title="Shrink",
                section="Sec 1",
                service="svc-a",
                content="first chunk content",
                owner="sre",
                last_verified_date="2026-12-20",
            ),
            RunbookChunk(
                rb_ref="RB-shrink#sec-2",
                runbook_id="RB-shrink",
                title="Shrink",
                section="Sec 2",
                service="svc-a",
                content="second chunk content",
                owner="sre",
                last_verified_date="2026-12-20",
            ),
        ]
        store.ingest_chunks(two_chunks)
        store.ingest_chunks(two_chunks[:1])

        chunks_n = store._conn.execute("SELECT COUNT(*) FROM runbook_chunks").fetchone()[0]
        fts_n = store._conn.execute("SELECT COUNT(*) FROM runbook_fts").fetchone()[0]
        vec_n = store._conn.execute("SELECT COUNT(*) FROM runbook_vec").fetchone()[0]
        assert chunks_n == fts_n == vec_n == first_count + 1

    conn = sqlite3.connect(str(db_path))
    try:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    finally:
        conn.close()
    assert str(mode).lower() == "wal"

    # Reopening with mismatched embedding dimensionality must raise ValueError.
    with pytest.raises(ValueError, match="embedder_dim"):
        SQLiteRunbookStore(db_path, HashNgramEmbedder(dimensions=64))


def test_hybrid_rrf_beats_pure_bm25_and_pure_vector_on_mixed_queries() -> None:
    embedder = _ControlledSemanticEmbedder(dimensions=16)
    docs = [
        RunbookChunk(
            rb_ref="RB-exact#handler",
            runbook_id="RB-exact",
            title="rare-token-doc",
            section="Error Reference",
            service="checkout-api",
            content="When encountering ERR_RARE_774 inspect upstream circuit breaker.",
            owner="checkout-l2",
            last_verified_date="2026-12-20",
        ),
        RunbookChunk(
            rb_ref="RB-semantic#mitigation",
            runbook_id="RB-semantic",
            title="Order Idempotency",
            section="Mitigation",
            service="checkout-api",
            content="Enable idempotency keys to stop duplicate order creation during retries.",
            owner="checkout-l2",
            last_verified_date="2026-12-20",
        ),
        RunbookChunk(
            rb_ref="RB-noise#other",
            runbook_id="RB-noise",
            title="DB Pool",
            section="Overview",
            service="orders-db",
            content="Connections exhausted while waiting for db lock release.",
            owner="dba-team",
            last_verified_date="2026-12-20",
        ),
    ]
    with SQLiteRunbookStore(":memory:", embedder) as store:
        store.ingest_chunks(docs)

        mixed_cases = [
            ("ERR_RARE_774", "RB-exact#handler"),
            ("customers charged twice on submit", "RB-semantic#mitigation"),
        ]

        bm25_hits = sum(
            1
            for q, expected in mixed_cases
            if (res := store.search_bm25(q, top_k=1)) and res[0].rb_ref == expected
        )
        vec_hits = sum(
            1
            for q, expected in mixed_cases
            if (res := store.search_vector(q, top_k=1)) and res[0].rb_ref == expected
        )
        hybrid_hits = sum(
            1
            for q, expected in mixed_cases
            if (res := store.search(q, top_k=1)) and res[0].rb_ref == expected
        )

        # Pure BM25 misses the synonym query; pure vector misses the exact rare code; RRF wins both.
        assert bm25_hits == 1
        assert vec_hits == 1
        assert hybrid_hits == 2
        assert hybrid_hits > bm25_hits
        assert hybrid_hits > vec_hits


def test_exact_error_codes_and_en_ru_queries_on_starter_runbooks() -> None:
    embedder = HashNgramEmbedder(dimensions=384)
    with SQLiteRunbookStore(":memory:", embedder) as store:
        store.ingest_directory(_RUNBOOKS_DIR, as_of=_AS_OF)

        cases = [
            ("ERR_CHECKOUT_502", "checkout-api", "RB-checkout-502"),
            ("SQLSTATE_53300", None, "RB-db-pool-53300"),
            ("ERR_PAY_WEBHOOK_504", "payments-ru", "RB-ru-pay-webhook-504"),
            ("таймаут платёжного вебхука эквайринг", "payments-ru", "RB-ru-pay-webhook-504"),
            ("redis eviction maxmemory OOM", None, "RB-redis-oom-eviction"),
            ("TLS certificate expired mTLS", None, "RB-tls-mtls-expiry"),
        ]
        for query, service, expected_rb_id in cases:
            results = store.search(query, service=service, top_k=3, as_of=_AS_OF)
            assert results, f"No results for {query!r}"
            assert results[0].runbook_id == expected_rb_id, (
                f"Expected {expected_rb_id} at #1 for {query!r}, got {results[0].runbook_id}"
            )
            if service is not None:
                assert all(chunk.service == service for chunk in results)


def test_freshness_decay_demotes_stale_runbook_with_exact_multiplier() -> None:
    embedder = HashNgramEmbedder(dimensions=384)
    with SQLiteRunbookStore(":memory:", embedder) as store:
        store.ingest_directory(_RUNBOOKS_DIR, as_of=_AS_OF)

        # Compare fresh vs stale scoring on the exact same chunk by shifting as_of.
        fresh_view = store.search("ERR_CHECKOUT_502", service="checkout-api", top_k=20,
                                  as_of=date(2026, 7, 1))
        stale_view = store.search("ERR_CHECKOUT_502", service="checkout-api", top_k=20,
                                  as_of=_AS_OF)

        # Fresh checkout-api runbook ranks above stale RB-legacy-checkout-v1 on 2026-12-26.
        assert stale_view[0].runbook_id != "RB-legacy-checkout-v1"
        assert format_stale_warning(stale_view[0]) == ""

        legacy_fresh = next(c for c in fresh_view if c.runbook_id == "RB-legacy-checkout-v1")
        legacy_stale = next(c for c in stale_view if c.runbook_id == "RB-legacy-checkout-v1")
        assert legacy_fresh.is_stale is False
        assert legacy_stale.is_stale is True
        assert legacy_stale.age_days == (_AS_OF - date(2026, 6, 1)).days
        assert legacy_stale.rrf_score == pytest.approx(
            legacy_fresh.rrf_score * STALE_DECAY_MULTIPLIER, abs=1e-5
        )
        assert format_stale_warning(legacy_stale) == (
            f"[STALE RUNBOOK WARNING: last verified {legacy_stale.age_days} days ago]"
        )

        # Verify RRF_K sanity constant used in scoring.
        assert RRF_K == 60
        assert 0.0 < legacy_fresh.rrf_score <= 2.0 / (RRF_K + 1)


@pytest.mark.parametrize(
    "weird_query",
    [
        '"UNCLOSED QUOTE',
        "OR NOT NEAR(foo, bar)",
        'ERR_CHECKOUT_502*:"\'()',
        "!!! ??? ---",
        "",
        "'; DROP TABLE runbook_chunks; --",
    ],
)
def test_fts5_punctuation_and_injection_queries_are_safe(weird_query: str) -> None:
    embedder = HashNgramEmbedder(dimensions=384)
    with SQLiteRunbookStore(":memory:", embedder) as store:
        store.ingest_directory(_RUNBOOKS_DIR, as_of=_AS_OF)
        results = store.search(weird_query, top_k=3, as_of=_AS_OF)
        assert isinstance(results, list)
        # Table remains completely intact.
        assert store.count_chunks() > 0


def test_fastembedder_metadata_is_supported_offline() -> None:
    embedder = FastEmbedder()
    assert embedder.dimensions == 384


def test_ingest_directory_rejects_duplicate_runbook_id(tmp_path: Path) -> None:
    template = (
        "---\n"
        'runbook_id: "RB-dup"\n'
        'title: "Duplicate {idx}"\n'
        'service: "checkout-api"\n'
        'owner: "sre"\n'
        'last_verified_date: "2026-12-20"\n'
        "ttl_days: 90\n"
        "---\n\n"
        "## Overview\nDuplicate ID test {idx}.\n"
    )
    (tmp_path / "a.md").write_text(template.format(idx=1), encoding="utf-8")
    (tmp_path / "b.md").write_text(template.format(idx=2), encoding="utf-8")

    with (
        SQLiteRunbookStore(":memory:", HashNgramEmbedder(dimensions=384)) as store,
        pytest.raises(ValueError, match="RB-dup"),
    ):
        store.ingest_directory(tmp_path, as_of=_AS_OF)
