"""Embedding protocol, deterministic offline EN+RU hash embedder, and FastEmbed wrapper."""

from __future__ import annotations

import hashlib
import importlib
import math
import os
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from runbook_pilot.config import Settings

_TOKEN_RE = re.compile(r"[a-z\u0430-\u044f\u04510-9]+(?:[_-][a-z\u0430-\u044f\u04510-9]+)*", re.I)
_SUBTOKEN_RE = re.compile(r"[a-z\u0430-\u044f\u04510-9]+", re.I)


@runtime_checkable
class Embedder(Protocol):
    """Protocol implemented by all RunbookPilot embedding backends."""

    @property
    def dimensions(self) -> int:
        """Vector dimensionality."""
        ...

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        """Embed a batch of document texts."""
        ...

    def embed_query(self, text: str) -> list[float]:
        """Embed a single search query."""
        ...


def _l2_normalize(vector: list[float]) -> list[float]:
    norm = math.sqrt(sum(v * v for v in vector))
    if norm == 0.0:
        return vector
    return [v / norm for v in vector]


def _feature_bucket_and_sign(feature: str, dimensions: int) -> tuple[int, float]:
    digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
    raw = int.from_bytes(digest, "little")
    bucket = raw % dimensions
    sign = 1.0 if ((raw >> 32) & 1) == 0 else -1.0
    return bucket, sign


class HashNgramEmbedder:
    """Deterministic zero-key EN+RU character/token n-gram embedder for offline tests & CI."""

    def __init__(self, dimensions: int = 384) -> None:
        if dimensions < 16:
            raise ValueError("dimensions must be >= 16")
        self._dimensions = dimensions

    @property
    def dimensions(self) -> int:
        return self._dimensions

    def _embed_one(self, text: str) -> list[float]:
        vec = [0.0] * self._dimensions
        lowered = text.strip().lower()
        if not lowered:
            return vec

        for token in _TOKEN_RE.findall(lowered):
            bucket, sign = _feature_bucket_and_sign(f"tok:{token}", self._dimensions)
            vec[bucket] += sign * 2.0
            for sub in _SUBTOKEN_RE.findall(token):
                if sub != token:
                    sb, ss = _feature_bucket_and_sign(f"sub:{sub}", self._dimensions)
                    vec[sb] += ss * 1.2
                padded = f"<{sub}>"
                for n in (3, 4):
                    if len(padded) >= n:
                        for i in range(len(padded) - n + 1):
                            gram = padded[i : i + n]
                            gb, gs = _feature_bucket_and_sign(
                                f"c{n}:{gram}",
                                self._dimensions,
                            )
                            vec[gb] += gs * 0.7

        return _l2_normalize(vec)

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        return [self._embed_one(text) for text in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._embed_one(text)


class FastEmbedder:
    """Lazy wrapper around ``fastembed.TextEmbedding`` respecting local cache configuration."""

    def __init__(
        self,
        model_name: str = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2",
        *,
        cache_dir: Path | str | None = None,
    ) -> None:
        self.model_name = model_name
        env_cache = os.environ.get("FASTEMBED_CACHE_PATH")
        self.cache_dir: Path | None = (
            Path(env_cache) if env_cache else Path(cache_dir) if cache_dir is not None else None
        )
        self._model: Any | None = None
        self._dimensions: int | None = self._lookup_model_dimensions(model_name)

    @staticmethod
    def _lookup_model_dimensions(model_name: str) -> int | None:
        text_embedding_cls = importlib.import_module("fastembed").TextEmbedding

        for info in text_embedding_cls.list_supported_models():
            if info.get("model") == model_name:
                dim = info.get("dim")
                if isinstance(dim, int):
                    return dim
        return None

    def _get_model(self) -> Any:
        if self._model is None:
            text_embedding_cls = importlib.import_module("fastembed").TextEmbedding

            kwargs: dict[str, Any] = {"model_name": self.model_name}
            if self.cache_dir is not None:
                self.cache_dir.mkdir(parents=True, exist_ok=True)
                kwargs["cache_dir"] = str(self.cache_dir)
            self._model = text_embedding_cls(**kwargs)
        return self._model

    @property
    def dimensions(self) -> int:
        if self._dimensions is None:
            probe = self.embed_query("dimension probe")
            self._dimensions = len(probe)
        return self._dimensions

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        if not texts:
            return []
        model = self._get_model()
        vectors = model.embed(list(texts))
        result = [_l2_normalize([float(x) for x in vec]) for vec in vectors]
        if result and self._dimensions is None:
            self._dimensions = len(result[0])
        return result

    def embed_query(self, text: str) -> list[float]:
        model = self._get_model()
        if hasattr(model, "query_embed"):
            raw = next(iter(model.query_embed(text)))
        else:
            raw = next(iter(model.embed([text])))
        vec = _l2_normalize([float(x) for x in raw])
        if self._dimensions is None:
            self._dimensions = len(vec)
        return vec


def build_embedder(settings: Settings) -> Embedder:
    """Construct the configured embedding backend from ``Settings``."""
    if settings.embedder_backend == "hash":
        return HashNgramEmbedder(dimensions=384)
    return FastEmbedder(
        model_name=settings.embedder_model,
        cache_dir=settings.fastembed_cache_dir,
    )
