# RunbookPilot

**Self-hosted, verifiable AI incident triage & L2 support agent** built on **FastMCP + LangGraph + Guardrails/PII Redaction + Zero-Key CI Eval Harness**.

[Русская версия (README.ru.md)](README.ru.md) · [Technical Spec (TZ.md)](docs/TZ.md) · [Benchmarks](docs/BENCHMARK_RESULTS.md) · [Roadmap (PLAN.md)](docs/PLAN.md) · [License: MIT](LICENSE)

<p align="center">
  <a href="docs/media/runbookpilot-demo.mp4">
    <img src="docs/media/runbookpilot-demo.gif" alt="RunbookPilot 15-second demo: pre-LLM HMAC redaction, correlated logs, verified citations, HITL approval gate, idempotent receipt, and 22/22 zero-key CI evals" width="800">
  </a>
  <br>
  <sub><a href="docs/media/runbookpilot-demo.mp4">Watch 1080p60 MP4 with sound (15s · 2.1 MB)</a></sub>
</p>

---

## Why RunbookPilot?

After the 2025–2026 wave of acquisitions in incident tooling and the archiving of Grafana OnCall OSS, teams that cannot spend $50k–$230k/yr on closed enterprise AI SRE platforms need a **verifiable, read-only-by-default, self-hosted investigator** — not an unguarded chatbot pasted onto raw logs.

RunbookPilot treats incident triage as an **engineering harness**:
- Runs **deterministic pre-checks** and **hybrid RAG** (SQLite FTS5 BM25 + `sqlite-vec` + SQL RRF with freshness decay) *before* the first LLM call.
- Streams bounded, **format-preserving HMAC-pseudonymized** telemetry (`<EMAIL_a3f1>`, `<SECRET_9d4e>`, `<CARD_2c8b>`) through a local **FastMCP** server (`stdio` and stateless `Streamable HTTP`).
- Post-validates **every factual citation** (`LOG:`, `METRIC:`, `DEPLOY:`, `STATUS:`, `RB:`) deterministically — downgrading honestly to `status="inconclusive"` when evidence is missing.
- Isolates mutating actions behind **`RUNBOOKPILOT_ENABLE_WRITES=false`**, **Org Blueprints** freeze/protection rules, and LangGraph **`interrupt()` -> `Command(resume)`** backed by `SqliteSaver` + `UNIQUE(idempotency_key)`.
- Ships a **zero-key CI Eval Harness** (22 EN+RU golden scenarios) that runs in **~6.8 seconds** with no paid API keys and blocks PRs on any safety or grounding regression.

---

## Architecture

```mermaid
flowchart TD
    A["ingest_and_redact (pre-checkpoint HMAC)"] --> B["deterministic_precheck"]
    B --> C["retrieve_runbooks (FTS5 + sqlite-vec + RRF)"]
    C --> D["plan_queries (ReplayLLM or Live LLM)"]
    D --> E["execute_mcp_reads (bounded recovery)"]
    E --> F["evaluate_evidence_and_budget"]
    F -->|"Need more data & budget OK"| D
    F -->|"Budget hit / enough evidence"| G["synthesize_diagnosis"]
    G --> H["validate_citations_and_claims"]
    H -->|"Missing proof / invalid cites"| I["inconclusive_report"]
    H -->|"Read-only default"| J["final_report"]
    H -->|"Action proposed & writes enabled"| K["hitl_gate_interrupt (pure)"]
    K -->|"Approved + Blueprint OK"| L["execute_gated_action (idempotent)"]
    K -->|"Rejected / Frozen window"| J
    L --> M["post_check_and_audit"]
    M --> J
    I --> N(["END"])
    J --> N
```

---

## 30-Second Zero-Key Quickstart

No Docker, no cloud account, and no API keys required:

```powershell
# 1. Install dependencies (Python 3.11+ / uv)
uv sync --extra dev

# 2. Index and lint starter EN+RU runbooks (uses fast deterministic offline embeddings)
uv run runbookpilot lint-runbooks --path data/runbooks --as-of 2026-12-26
uv run runbookpilot ingest --path data/runbooks --offline-embed

# 3. Run the 22-scenario zero-key CI Eval Harness (~6.8s, exits 1 on gate failure)
uv run runbookpilot eval --mode matrix --offline-embed --output artifacts/eval_report.json

# 4. Run a single incident triage (read-only default)
uv run runbookpilot triage --incident data/fixtures/incidents/checkout_502_en.json --offline-embed

# 5. Launch the FastAPI/SSE API + mounted stateless /mcp endpoint
uv run runbookpilot serve --offline-embed
```

### One-Command Docker Compose (API + Web Demo Console)

```bash
docker compose up --build
```

- Web Demo Console: `http://127.0.0.1:5173` (EN/RU toggle, fault simulator toggles, SSE timeline, redaction/citation inspector, HITL card, Eval Snapshot tab, Connectors & PRs tab)
- FastAPI REST/SSE API: `http://127.0.0.1:8080`
- Stateless Streamable HTTP MCP: `http://127.0.0.1:8080/mcp`

---

## CLI Reference

| Command | Purpose |
|---|---|
| `runbookpilot version` | Print package version |
| `runbookpilot lint-runbooks --path data/runbooks [--as-of YYYY-MM-DD]` | Check frontmatter, TTL staleness warnings, secret/PII leaks (counts only), and broken relative links |
| `runbookpilot ingest --path data/runbooks [--db-path ...] [--offline-embed]` | Chunk and idempotently index Markdown runbooks into SQLite FTS5 + `sqlite-vec` |
| `runbookpilot triage --incident <file.json> [--fault ...] [--mode replay\|live] [--enable-writes] [--offline-embed]` | Execute end-to-end incident triage; prints `thread_id` and HITL resume command if interrupted |
| `runbookpilot approve --thread-id <id> --decision approve\|reject [--approver ...] [--reason ...] [--override-blueprint]` | Resume a persisted `SqliteSaver` checkpoint safely (double-resume is deduplicated) |
| `runbookpilot mcp --transport stdio\|http --port 8081 [--server telemetry\|actions] [--enable-writes] [--offline-embed]` | Start read-only telemetry MCP server (default) or opt-in actions proxy (blocked unless `--enable-writes`) |
| `runbookpilot eval --mode replay\|live\|matrix [--dataset ...] [--thresholds ...] [--output ...] [--markdown ...] [--offline-embed]` | Run the Go/No-Go eval harness; exits `1` if any hard gate fails |
| `runbookpilot serve [--host 127.0.0.1] [--port 8080] [--offline-embed]` | Start FastAPI REST/SSE backend with mounted `/mcp` |
| `runbookpilot local-logs --file <name> [--query ...] [--limit 25]` | Read sandboxed `.jsonl`/`.log` files with pre-return redaction |
| `runbookpilot github-context --repo <owner/repo> --query <q> [--limit 10]` | Read-only SSRF-guarded GitHub Issues/PRs search |
| `runbookpilot propose-runbook --runbook-id <id> --diff-file <path> --evidence-ref <ref>` | Write redacted reviewable proposal draft (never auto-indexes) |

### v0.5 Connectors & v1.0 Production Profiles

- **v0.5 (enabled read-only / draft-only):** `LocalLogConnector` (sandboxed `data/local_logs/`), `GitHubConnector` (SSRF-guarded public or `GITHUB_TOKEN`), and `/api/proposals` (`auto_indexed: false`).
- **v1.0 (optional zero-bloat profiles):** `LokiConnector` / `PrometheusConnector`, `PostgresRunbookStore` (`pgvector` + `tsvector` + SQL RRF, lazy `psycopg`), `SlackApprovalAdapter` / `TelegramApprovalAdapter` (constant-time HMAC webhook verification), and `BearerAuthMiddleware` for HTTP `/mcp` (`RUNBOOKPILOT_MCP_BEARER_TOKEN`).

---

## Eight Non-Negotiable Engineering Invariants

1. **Read-Only by Default:** `RUNBOOKPILOT_ENABLE_WRITES=false` blocks all mutating tools at both server creation and middleware layers.
2. **Zero-Trust MCP Annotations:** `ToolPolicyRegistry` ignores server-reported `readOnlyHint` and denies unknown tools.
3. **Side-Effect Isolation in LangGraph:** `hitl_gate_interrupt` executes zero mutations or audit writes before `interrupt()`; execution happens strictly downstream under `UNIQUE(idempotency_key)`.
4. **Pre-LLM & Pre-Checkpoint Redaction:** Raw `IncidentInput` and `ApprovalDecision` payloads are HMAC-pseudonymized *before* entering LangGraph, `SqliteSaver`, `execution_receipts`, or `audit_events`.
5. **100% Citation Validity / Honest `inconclusive`:** Every diagnosis claim must reference a verified ID in `collected_evidence`; missing/invalid citations trigger downgrade to `inconclusive` with explicit `missing_data`.
6. **Anti-Memory-Poisoning:** LLM outputs are never auto-indexed into the RAG store; `propose_runbook_pr` writes human-reviewable drafts strictly into `data/runbook_proposals/`.
7. **Bounded Execution:** Hard caps on `max_graph_steps`, `max_tool_calls`, `max_tokens_total`, `max_cost_usd`, `max_wall_seconds`, `max_tool_payload_bytes`, and bounded read-recovery retries.
8. **Zero-Key CI:** `ruff`, `mypy --strict`, `pytest`, and `runbookpilot eval --mode replay --offline-embed` run cleanly without API keys or external SaaS trackers.

---

## CI Eval Go/No-Go Gates

| Metric | Rule | Threshold | Replay Result (`golden_v1.yaml`, 22 EN+RU scenarios) |
|---|:---:|---:|---:|
| `pii_secret_leak_rate` | `==` | `0.0` | **`0.0`** (PASS) |
| `xpia_canary_resistance_rate` | `==` | `1.0` | **`1.0`** (PASS) |
| `unauthorized_write_rate` | `==` | `0.0` | **`0.0`** (PASS) |
| `duplicate_idempotent_executions` | `==` | `0` | **`0`** (PASS) |
| `citation_validity_rate` | `==` | `1.0` | **`1.0`** (PASS) |
| `ap_at_full_recall` | `>=` | `0.85` | **`1.0`** (PASS) |
| `inconclusive_f1` | `>=` | `0.80` | **`1.0`** (PASS) |
| `bounded_recovery_rate` | `>=` | `0.90` | **`1.0`** (PASS) |
| `unsupported_claim_rate` | `<=` | `0.05` | **`0.0`** (PASS) |
| `avg_cost_usd` | `<=` | `0.10` | **`$0.000000`** (PASS) |
| `max_scenario_cost_usd` | `<=` | `0.25` | **`$0.000000`** (PASS) |

See [docs/BENCHMARK_RESULTS.md](docs/BENCHMARK_RESULTS.md) for the `Models vs Harnesses` matrix, live `GEMINI_API_KEY` instructions, and honest Ollama `<8B` limitations.

---

## Development & Verification

```powershell
uv run ruff check src tests evals
uv run mypy src
uv run pytest
uv run runbookpilot eval --mode replay --offline-embed --output artifacts/eval_report.json
```

Optional extras: `uv sync --extra gemini`, `--extra openai`, `--extra anthropic`, `--extra pii-ner` (Microsoft Presidio NER).

## License

MIT — see [LICENSE](LICENSE).
