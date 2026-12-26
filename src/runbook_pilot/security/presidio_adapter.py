"""Soft optional Microsoft Presidio NER adapter.

Imports cleanly even when the optional ``[pii-ner]`` extra is not installed.
"""

from __future__ import annotations

import importlib
import importlib.util
import logging
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

_PRESIDIO_MODULE = "presidio_analyzer"


@dataclass(frozen=True, slots=True)
class PresidioEntity:
    """Normalized entity span returned by Presidio Analyzer."""

    entity_type: str
    start: int
    end: int
    score: float


class PresidioAdapter:
    """Lazy, fail-safe wrapper around ``presidio_analyzer.AnalyzerEngine``."""

    def __init__(self, *, score_threshold: float = 0.5) -> None:
        self._score_threshold = score_threshold
        self._engine: Any | None = None
        self._load_failed = False

    def is_available(self) -> bool:
        """Return True if ``presidio_analyzer`` is importable and has not failed to load."""
        if self._load_failed:
            return False
        if self._engine is not None:
            return True
        return importlib.util.find_spec(_PRESIDIO_MODULE) is not None

    def _get_engine(self) -> Any | None:
        if self._engine is not None:
            return self._engine
        if self._load_failed:
            return None
        try:
            module = importlib.import_module(_PRESIDIO_MODULE)
            engine_cls = getattr(module, "AnalyzerEngine", None)
            if engine_cls is None:
                logger.warning("presidio_analyzer.AnalyzerEngine not found; disabling NER hook")
                self._load_failed = True
                return None
            self._engine = engine_cls()
        except Exception as exc:
            logger.warning("Failed to initialize Presidio AnalyzerEngine: %s", exc)
            self._load_failed = True
            return None
        return self._engine

    def analyze(self, text: str, language: str = "en") -> list[PresidioEntity]:
        """Detect unstructured PII spans if Presidio is installed and initialized.

        Returns an empty list cleanly when ``[pii-ner]`` is missing, the engine
        cannot initialize, or the requested language model is unavailable.
        """
        if not text or not self.is_available():
            return []
        engine = self._get_engine()
        if engine is None:
            return []
        try:
            raw_results = engine.analyze(
                text=text,
                language=language,
                score_threshold=self._score_threshold,
            )
        except Exception as exc:
            logger.debug("Presidio analyze failed for language=%s: %s", language, exc)
            return []

        entities: list[PresidioEntity] = []
        for item in raw_results:
            entity_type = str(getattr(item, "entity_type", "")).strip().upper()
            start = int(getattr(item, "start", -1))
            end = int(getattr(item, "end", -1))
            score = float(getattr(item, "score", 0.0))
            if entity_type and 0 <= start < end <= len(text):
                entities.append(
                    PresidioEntity(
                        entity_type=entity_type,
                        start=start,
                        end=end,
                        score=score,
                    )
                )
        return entities
