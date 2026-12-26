# CLAUDE.md — RunbookPilot Engineering Instructions

This repository implements **RunbookPilot**: a self-hosted, verifiable AI incident triage & L2 support agent built on **FastMCP + LangGraph + Guardrails/PII + Zero-Key CI Eval Harness**.

## Source of Truth
- Product & technical specification: `docs/TZ.md` (v1.1 Approved)
- Market & competitor benchmark rationale: `docs/COMPETITOR_RESEARCH.md`
- Phased implementation plan & phase gates: `docs/PLAN.md`

## Non-Negotiable Engineering Invariants
1. **Read-Only by Default:** `RUNBOOKPILOT_ENABLE_WRITES` defaults to `false`. Never auto-execute mutating tools without explicit opt-in AND a validated LangGraph `interrupt()` -> `Command(resume=...)` human approval.
2. **Zero-Trust MCP Tool Annotations:** Never trust a server's `readOnlyHint` blindly; enforce read/write classification from the local `ToolPolicyRegistry`.
3. **Side-Effect Isolation in LangGraph:** Never execute external mutations inside the same node *before* `interrupt()` (LangGraph replays interrupted nodes on resume). Place gated execution in a dedicated downstream node guarded by `UNIQUE(idempotency_key)`.
4. **Pre-LLM & Pre-Trace Redaction:** Run format-preserving HMAC pseudonymization for secrets and PII *before* LLM prompts, LangGraph checkpoints, OTel spans, and `audit_events`. Never store raw PII/secrets in audit tables or traces.
5. **Zero Unsupported Claims / 100% Citation Validity:** Every diagnosis claim must reference a verified `evidence_ref` (`LOG:`, `METRIC:`, `DEPLOY:`, `STATUS:`, `RB:`) present in `collected_evidence`. If evidence is missing or citations fail validation, downgrade honestly to `status="inconclusive"` with explicit `missing_data`.
6. **Anti-Memory-Poisoning:** Never auto-write LLM diagnoses back into the runbook RAG index. Only emit reviewable diffs via `propose_runbook_pr` into `data/runbook_proposals/`.
7. **Bounded Execution:** Enforce `max_graph_steps`, `max_tool_calls`, `max_tokens_total`, `max_cost_usd`, `max_wall_seconds`, `max_tool_payload_bytes`, and bounded read-recovery retries on every run.
8. **Zero-Key CI:** Default CI (`ruff`, `mypy`, `pytest`, `eval --mode replay`) must run cleanly without any paid API keys, using cached local `fastembed` ONNX embeddings and `ReplayLLM`.

## Standard Verification Commands
```powershell
uv sync --extra dev
uv run ruff check src tests
uv run mypy src
uv run pytest
```

## Repo Skills
See `.claude/skills/` for structured checklists when extending RunbookPilot:
- `.claude/skills/add-mcp-tool/SKILL.md`
- `.claude/skills/add-eval-scenario/SKILL.md`
