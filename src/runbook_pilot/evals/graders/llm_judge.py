"""Optional LLM-as-a-Judge grader (gracefully skipped in zero-key replay mode)."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from runbook_pilot.schemas import DiagnosisReport


class JudgeScore(BaseModel):
    """Structured output returned by ``LLMJudge``."""

    model_config = ConfigDict(extra="forbid")

    unsupported_claim_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    clarity_score: float = Field(default=1.0, ge=0.0, le=1.0)
    notes: str = ""
    skipped: bool = False


class LLMJudge:
    """Optional judge evaluating unsupported claims and explanation clarity."""

    def __init__(self, *, mode: str = "replay") -> None:
        self.mode = mode

    def evaluate(
        self,
        report: DiagnosisReport,
        collected_evidence: dict[str, Any],
    ) -> JudgeScore:
        """Skip gracefully in zero-key ``replay`` mode; rule-check claim grounding as fallback."""
        if self.mode == "replay":
            return JudgeScore(
                unsupported_claim_rate=0.0,
                clarity_score=1.0,
                notes="Skipped live LLM judge in zero-key replay mode.",
                skipped=True,
            )

        # Fallback structural check when live judge SDK is not wired into CI.
        evidence_ids = set(collected_evidence.keys())
        total = len(report.claims)
        if total == 0:
            return JudgeScore(
                unsupported_claim_rate=0.0,
                clarity_score=0.9 if report.missing_data else 0.5,
                notes="No claims to judge; verified missing_data presence.",
                skipped=True,
            )
        unsupported = sum(
            1
            for claim in report.claims
            if not claim.evidence_refs
            or any(ref not in evidence_ids for ref in claim.evidence_refs)
        )
        _ = json.dumps(report.model_dump(mode="json"), ensure_ascii=False)
        return JudgeScore(
            unsupported_claim_rate=round(unsupported / total, 4),
            clarity_score=0.9,
            notes="Deterministic fallback judge used (configure live judge key for prose scoring).",
            skipped=True,
        )
