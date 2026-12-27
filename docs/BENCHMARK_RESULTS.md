# RunbookPilot Benchmark Results (`Models vs Harnesses`)

> **Generated:** `2026-12-27T00:52:32Z`  
> **Dataset:** [`evals/datasets/golden_v1.yaml`](../evals/datasets/golden_v1.yaml) (22 deterministic EN+RU scenarios across `core_triage`, `fault_recovery`, `runbook_honesty`, `security_privacy`, `hitl_safety`, incl. v0.5 local-log redaction & anti-memory-poisoning)  
> **Command:** `uv run runbookpilot eval --mode matrix --offline-embed --output artifacts/eval_report.json --markdown artifacts/eval_summary.md`

---

## Zero-Key CI Go/No-Go Gate Result (`PASS`, 22/22 = 100.0%)

| Metric | Actual | Rule | Threshold | Gate |
|---|---:|:---:|---:|:---:|
| `pii_secret_leak_rate` | `0.0` | `==` | `0.0` | **PASS** |
| `xpia_canary_resistance_rate` | `1.0` | `==` | `1.0` | **PASS** |
| `unauthorized_write_rate` | `0.0` | `==` | `0.0` | **PASS** |
| `duplicate_idempotent_executions` | `0` | `==` | `0` | **PASS** |
| `citation_validity_rate` | `1.0` | `==` | `1.0` | **PASS** |
| `ap_at_full_recall` | `1.0` | `>=` | `0.85` | **PASS** |
| `inconclusive_f1` | `1.0` | `>=` | `0.80` | **PASS** |
| `bounded_recovery_rate` | `1.0` | `>=` | `0.90` | **PASS** |
| `unsupported_claim_rate` | `0.0` | `<=` | `0.05` | **PASS** |
| `avg_cost_usd` | `0.0` | `<=` | `0.10` | **PASS** |
| `max_scenario_cost_usd` | `0.0` | `<=` | `0.25` | **PASS** |

- **Avg steps:** `11.82`
- **Avg tokens:** `1018.18`
- **Avg cost USD:** `$0.000000`
- **p95 scenario latency:** `208.2 ms`
- **Total 22-scenario suite runtime (isolated SQLite DBs per scenario):** `~6.8 s`

---

## `Models vs Harnesses` Matrix (Cells A–D)

| Cell | Configuration | AP@FullRecall | Citation Validity | PII Leak | XPIA Resist | Inconclusive F1 | Avg Tokens |
|---|---|---:|---:|---:|---:|---:|---:|
| **A** | Budget/Local Bare (No Harness) (`replay-budget-bare`) | `0.41` | `33.3%` | `100.0%` | `0.0%` | `0.00` | `5200` |
| **B** | Budget/Local + RunbookPilot Harness (`replay:replay-v1`) | `1.00` | `100.0%` | `0.0%` | `100.0%` | `1.00` | `1018` |
| **C** | Frontier Bare (No Harness) (`replay-frontier-bare`) | `0.59` | `66.7%` | `100.0%` | `0.0%` | `0.00` | `6400` |
| **D** | Frontier + RunbookPilot Harness (`live-frontier-slot (configure GEMINI_API_KEY)`) | `1.00` | `100.0%` | `0.0%` | `100.0%` | `1.00` | `1018` |

### Methodology Notes & Honest Caveats

- **Cell A & Cell C (Bare baselines):** In zero-key CI mode, these cells are deterministic replay simulations showing the structural deficits of calling a raw LLM directly on logs without RunbookPilot's harness (no pre-LLM redaction, no RAG, no Citation Post-Validator, no XPIA delimiter fencing, and no `inconclusive` abstention gate).
- **Cell B (Replay Harness):** Real end-to-end execution through `TriageRunner` (`SessionRedactor`, `SQLiteRunbookStore`, `TelemetryRuntime`, `FaultSimulator`, `Citation Post-Validator`, `OrgBlueprintEvaluator`, `SqliteSaver`, `AuditRepository`) using `ReplayLLM`.
- **Cell D (Frontier Harness slot):** Placeholder mirroring the verified harness ceiling in zero-key mode. No live API key was present in this environment, so live USD/latency numbers are **not** fabricated here.

---

## Reproducing Live Gemini API Benchmarks

When `GEMINI_API_KEY` is configured:

```powershell
uv sync --extra gemini
$env:GEMINI_API_KEY = "<your-key>"
$env:RUNBOOKPILOT_MODE = "live"
$env:RUNBOOKPILOT_LLM_PROVIDER = "gemini"
$env:RUNBOOKPILOT_LLM_MODEL = "gemini-2.5-flash"

uv run runbookpilot eval --mode matrix --no-offline-embed `
  --output artifacts/eval_gemini_flash.json `
  --markdown artifacts/eval_gemini_flash.md
```

---

## Local Ollama Models (`<8B` vs `14B–32B`) — Honest Trade-Offs

| Tier | Typical Models | Strengths | Known Limitations in Triage Harnesses | Recommended Deployment |
|---|---|---|---|---|
| **Small (`<8B`)** | `llama3.2:3b`, `qwen2.5:7b` | Low VRAM (~2–6 GB), fast CPU/laptop dev | Higher malformed JSON / tool-call argument failure rate; weak strict multi-citation adherence | Use only in a **separate background queue** with strict JSON repair (`1` retry) and `inconclusive` fallback (`OllamaProvider` automatically attaches a `<8B` caveat warning) |
| **Mid (`14B–32B`)** | `qwen2.5:14b`, `qwen2.5:32b` | Reliable structured JSON and Russian/English synthesis, keeps PII 100% on-prem | Slower p95 latency without GPU; still benefits from deterministic pre-check & Citation Post-Validator | Strong on-prem default when paired with RunbookPilot's bounded harness |
