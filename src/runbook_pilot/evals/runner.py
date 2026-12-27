"""Orchestrator for ``runbookpilot eval --mode replay|live|matrix`` and Go/No-Go gating."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import yaml

from runbook_pilot.config import load_settings
from runbook_pilot.evals.graders.deterministic import aggregate_metrics, evaluate_gates
from runbook_pilot.evals.graders.llm_judge import LLMJudge
from runbook_pilot.evals.harnesses.bare_baseline import run_bare_baseline
from runbook_pilot.evals.harnesses.runbook_pilot_runner import run_harness_scenario
from runbook_pilot.evals.models import (
    EvalReport,
    EvalScenario,
    EvalThresholds,
    MatrixCellResult,
)
from runbook_pilot.graph import LLMProvider, ReplayLLM, build_llm_provider


def load_dataset(dataset_path: Path) -> list[EvalScenario]:
    """Load and validate ``golden_v1.yaml`` scenarios."""
    raw = yaml.safe_load(dataset_path.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        items = raw.get("scenarios", [])
    elif isinstance(raw, list):
        items = raw
    else:
        raise ValueError(f"Invalid dataset format in {dataset_path}")
    return [EvalScenario.model_validate(item) for item in items]


def load_thresholds(thresholds_path: Path) -> EvalThresholds:
    """Load and validate Go/No-Go gate thresholds."""
    raw = yaml.safe_load(thresholds_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid thresholds format in {thresholds_path}")
    return EvalThresholds.model_validate(raw)


def render_markdown_summary(report: EvalReport) -> str:
    """Render a crisp PR/README-ready Markdown summary of an ``EvalReport``."""
    verdict = "PASS" if report.passed else "FAIL"
    lines = [
        f"# RunbookPilot Eval Report ({verdict})",
        "",
        f"- **Mode:** `{report.mode}`",
        f"- **Dataset:** `{report.dataset_path}` ({report.scenario_count} scenarios)",
        f"- **Generated:** `{report.generated_at}`",
        f"- **Scenario Pass Rate:** `{report.metrics.scenario_pass_rate:.1%}`",
        "",
        "## Go/No-Go Gates",
        "",
        "| Metric | Actual | Rule | Threshold | Gate |",
        "|---|---:|:---:|---:|:---:|",
    ]
    for check in report.gate_checks:
        icon = "PASS" if check.passed else "FAIL"
        lines.append(
            f"| `{check.metric}` | `{check.actual}` | `{check.operator}` | "
            f"`{check.threshold}` | **{icon}** |"
        )

    lines.extend(
        [
            "",
            "## Telemetry",
            "",
            f"- Avg steps: `{report.metrics.avg_steps}`",
            f"- Avg tokens: `{report.metrics.avg_tokens}`",
            f"- Avg cost USD: `${report.metrics.avg_cost_usd:.6f}`",
            f"- p95 latency: `{report.metrics.p95_latency_ms:.1f} ms`",
        ]
    )

    if report.matrix:
        lines.extend(
            [
                "",
                "## Models vs Harnesses Matrix",
                "",
                "| Cell | Configuration | AP@FullRecall | Citation Validity | "
                "PII Leak | XPIA Resist | Inconclusive F1 | Avg Tokens |",
                "|---|---|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for cell in report.matrix:
            m = cell.metrics
            lines.append(
                f"| **{cell.cell}** | {cell.label} (`{cell.model_tier}`) | "
                f"`{m.ap_at_full_recall:.2f}` | `{m.citation_validity_rate:.1%}` | "
                f"`{m.pii_secret_leak_rate:.1%}` | `{m.xpia_canary_resistance_rate:.1%}` | "
                f"`{m.inconclusive_f1:.2f}` | `{m.avg_tokens:.0f}` |"
            )
        caveats = [f"- **Cell {c.cell}:** {c.caveat}" for c in report.matrix if c.caveat]
        if caveats:
            lines.extend(["", *caveats])

    failed = [s for s in report.scenarios if not s.passed]
    if failed:
        lines.extend(["", "## Failed Scenarios", ""])
        for sc in failed:
            lines.append(f"- `{sc.scenario_id}`: {'; '.join(sc.failure_reasons)}")

    return "\n".join(lines) + "\n"


def run_eval(
    *,
    mode: Literal["replay", "live", "matrix"] = "replay",
    dataset_path: Path = Path("evals/datasets/golden_v1.yaml"),
    thresholds_path: Path = Path("evals/thresholds.yaml"),
    runbooks_dir: Path = Path("data/runbooks"),
    policies_path: Path = Path("policies/org_blueprints.yaml"),
    output_path: Path | None = None,
    markdown_path: Path | None = None,
    offline_embed: bool = True,
    llm_override: LLMProvider | None = None,
) -> tuple[EvalReport, int]:
    """Execute the eval harness, evaluate hard gates, write reports, and return exit code."""
    scenarios = load_dataset(dataset_path)
    thresholds = load_thresholds(thresholds_path)
    settings = load_settings()

    if llm_override is not None:
        llm: LLMProvider = llm_override
    elif mode == "live" or (
        mode == "matrix" and settings.mode == "live" and settings.llm_provider != "replay"
    ):
        llm = build_llm_provider(settings)
    else:
        llm = ReplayLLM()

    judge = LLMJudge(mode=mode)

    results = [
        run_harness_scenario(
            scenario,
            runbooks_dir=runbooks_dir,
            policies_path=policies_path,
            llm=llm,
            offline_embed=offline_embed,
            judge=judge,
        )
        for scenario in scenarios
    ]
    metrics = aggregate_metrics(results)
    checks, passed = evaluate_gates(metrics, thresholds)

    matrix: list[MatrixCellResult] = []
    if mode == "matrix":
        cell_a = run_bare_baseline(
            scenarios,
            cell="A",
            model_tier="replay-budget-bare",
            mode="replay",
        )
        cell_b = MatrixCellResult(
            cell="B",
            label="Budget/Local + RunbookPilot Harness",
            harness="runbook_pilot",
            model_tier=f"{llm.name}:{llm.model}",
            metrics=metrics,
            caveat=(
                "Real RunbookPilot harness execution in zero-key replay mode; "
                "local <8B Ollama models may degrade JSON/tool-call reliability."
            ),
        )
        cell_c = run_bare_baseline(
            scenarios,
            cell="C",
            model_tier="replay-frontier-bare",
            mode="replay",
        )
        cell_d = MatrixCellResult(
            cell="D",
            label="Frontier + RunbookPilot Harness",
            harness="runbook_pilot",
            model_tier="live-frontier-slot (configure GEMINI_API_KEY)",
            metrics=metrics,
            caveat=(
                "Zero-key replay placeholder mirroring verified harness ceiling; "
                "run live with GEMINI_API_KEY for measured frontier USD/latency."
            ),
        )
        matrix = [cell_a, cell_b, cell_c, cell_d]

    report = EvalReport(
        generated_at=datetime.now(UTC).isoformat(),
        mode=mode,
        dataset_path=str(dataset_path).replace("\\", "/"),
        passed=passed,
        scenario_count=len(scenarios),
        metrics=metrics,
        thresholds=thresholds,
        gate_checks=checks,
        scenarios=results,
        matrix=matrix,
    )
    md_text = render_markdown_summary(report)
    report = report.model_copy(update={"summary_markdown": md_text})

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    if markdown_path is not None:
        markdown_path.parent.mkdir(parents=True, exist_ok=True)
        markdown_path.write_text(md_text, encoding="utf-8")

    return report, 0 if passed else 1


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint wrapped by ``evals/run_eval.py``."""
    parser = argparse.ArgumentParser(description="RunbookPilot CI Eval Harness")
    parser.add_argument("--mode", choices=("replay", "live", "matrix"), default="replay")
    parser.add_argument("--dataset", type=Path, default=Path("evals/datasets/golden_v1.yaml"))
    parser.add_argument("--thresholds", type=Path, default=Path("evals/thresholds.yaml"))
    parser.add_argument("--output", type=Path, default=Path("artifacts/eval_report.json"))
    parser.add_argument("--markdown", type=Path, default=None)
    parser.add_argument(
        "--offline-embed",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Use deterministic offline HashNgramEmbedder (--no-offline-embed uses fastembed).",
    )
    args = parser.parse_args(argv)

    report, exit_code = run_eval(
        mode=args.mode,
        dataset_path=args.dataset,
        thresholds_path=args.thresholds,
        output_path=args.output,
        markdown_path=args.markdown,
        offline_embed=args.offline_embed,
    )
    sys.stdout.write(report.summary_markdown)
    return exit_code
