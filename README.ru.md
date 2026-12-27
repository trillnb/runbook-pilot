# RunbookPilot (Русская документация)

**Self-hosted, проверяемый AI-агент для разбора инцидентов и техподдержки L2** на стеке **FastMCP + LangGraph + Guardrails/PII + Zero-Key CI Eval Harness**.

[English version (README.md)](README.md) · [ТЗ (TZ.md)](docs/TZ.md) · [Бенчмарки](docs/BENCHMARK_RESULTS.md) · [План фаз (PLAN.md)](docs/PLAN.md) · [Лицензия: MIT](LICENSE)

<p align="center">
  <a href="docs/media/runbookpilot-demo.mp4">
    <img src="docs/media/runbookpilot-demo.gif" alt="Демо RunbookPilot (15 сек): pre-LLM HMAC-редакция, корреляция логов, верифицированные цитаты, HITL-подтверждение, идемпотентный чек и 22/22 zero-key CI evals" width="800">
  </a>
  <br>
  <sub><a href="docs/media/runbookpilot-demo.mp4">Смотреть 1080p60 MP4 со звуком (15 сек · 2.1 MB)</a></sub>
</p>

---

## Зачем нужен RunbookPilot?

После волны M&A в инструментах инцидент-менеджмента и архивации Grafana OnCall OSS командам без бюджета $50k–$230k/год на закрытые enterprise AI SRE-платформы нужен **проверяемый, безопасный по умолчанию, self-hosted следователь** — а не чат-бот без ограничений поверх сырых логов.

Ключевые принципы:
- **Детерминированные проверки до LLM** и **гибридный RAG** (SQLite FTS5 BM25 + `sqlite-vec` + SQL RRF со снижением ранга устаревших runbook'ов).
- **Format-preserving HMAC-псевдонимизация** (`<EMAIL_a3f1>`, `<SECRET_9d4e>`, `<CARD_2c8b>`, `<PHONE_xxxx>`, `<RU_INN_xxxx>`, `<RU_SNILS_xxxx>`, `<RU_PASSPORT_xxxx>`) до LLM, чекпоинтов `SqliteSaver`, `execution_receipts` и `audit_events`.
- **FastMCP серверы:** отдельный read-only сервер телеметрии (`stdio` и stateless `Streamable HTTP`) + opt-in write-прокси, заблокированный при `RUNBOOKPILOT_ENABLE_WRITES=false`.
- **Детерминированный валидатор цитат:** каждое утверждение обязано ссылаться на реальный ID из `collected_evidence` (`LOG:`, `METRIC:`, `DEPLOY:`, `STATUS:`, `RB:`). При нехватке данных — честный статус **`inconclusive`**.
- **HITL через `interrupt()` + `Command(resume)`:** проверка `Org Blueprints` (freeze windows и защищённые сервисы), расчёт `blast_radius`, единичное выполнение под `UNIQUE(idempotency_key)`.
- **Zero-Key CI Eval Harness:** 22 детерминированных EN+RU сценариев за **~6.8 секунд** без платных API-ключей.

---

## Быстрый старт без API-ключей (≤ 30 секунд)

```powershell
# 1. Установка зависимостей (Python 3.11+ / uv)
uv sync --extra dev

# 2. Линт и индексация EN+RU runbook'ов (локальный offline embedder)
uv run runbookpilot lint-runbooks --path data/runbooks --as-of 2026-12-26
uv run runbookpilot ingest --path data/runbooks --offline-embed

# 3. Прогон 22 сценариев CI Eval Harness (~6.8 сек, код 1 при падении гейта)
uv run runbookpilot eval --mode matrix --offline-embed --output artifacts/eval_report.json

# 4. Разбор одного инцидента (read-only по умолчанию)
uv run runbookpilot triage --incident data/fixtures/incidents/payment_webhook_ru.json --offline-embed

# 5. Запуск FastAPI/SSE API + stateless /mcp
uv run runbookpilot serve --offline-embed
```

### Запуск через Docker Compose (API + Web Demo)

```bash
docker compose up --build
```

- Web Demo консоль (EN/RU): `http://127.0.0.1:5173`
- FastAPI REST/SSE API: `http://127.0.0.1:8080`
- Stateless Streamable HTTP MCP: `http://127.0.0.1:8080/mcp`

---

## Основные команды CLI

- `runbookpilot triage --incident <file.json> [--fault ...] [--mode replay|live] [--enable-writes] [--offline-embed]`
- `runbookpilot approve --thread-id <id> --decision approve|reject [--approver ...] [--reason ...] [--override-blueprint]`
- `runbookpilot lint-runbooks --path data/runbooks [--as-of YYYY-MM-DD]`
- `runbookpilot ingest --path data/runbooks [--db-path ...] [--offline-embed]`
- `runbookpilot mcp --transport stdio|http --port 8081 [--server telemetry|actions] [--enable-writes] [--offline-embed]`
- `runbookpilot eval --mode replay|live|matrix [--dataset ...] [--thresholds ...] [--output ...] [--markdown ...] [--offline-embed]`
- `runbookpilot serve [--host 127.0.0.1] [--port 8080] [--offline-embed]`
- `runbookpilot local-logs --file <name> [--query ...] [--limit 25]` — чтение локальных `.jsonl`/`.log` из песочницы с редакцией PII/секретов
- `runbookpilot github-context --repo <owner/repo> --query <q> [--limit 10]` — read-only поиск GitHub Issues/PRs (SSRFGuard)
- `runbookpilot propose-runbook --runbook-id <id> --diff-file <path> --evidence-ref <ref>` — создание черновика правки runbook'а (никогда не авто-индексируется)

### Коннекторы v0.5 и prod-профили v1.0

- **v0.5:** `LocalLogConnector`, `GitHubConnector`, API `/api/connectors/*` и `/api/proposals` (`auto_indexed: false`).
- **v1.0 (опциональные профили без лишних зависимостей в CI):** `LokiConnector` / `PrometheusConnector`, `PostgresRunbookStore` (`pgvector` + `tsvector` + SQL RRF), `SlackApprovalAdapter` / `TelegramApprovalAdapter` (проверка HMAC-подписей) и `BearerAuthMiddleware` для HTTP `/mcp`.

---

## Hard-гейты качества (CI Go/No-Go)

| Метрика | Правило | Порог | Результат `replay` (`golden_v1.yaml`, 22 сценария) |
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

Подробная таблица **`Models vs Harnesses`**, инструкции запуска с `GEMINI_API_KEY` и честные ограничения локальных моделей Ollama `<8B` — в [docs/BENCHMARK_RESULTS.md](docs/BENCHMARK_RESULTS.md).

## Проверка качества

```powershell
uv run ruff check src tests evals
uv run mypy src
uv run pytest
uv run runbookpilot eval --mode replay --offline-embed --output artifacts/eval_report.json
```

Опциональные extras: `--extra gemini`, `--extra openai`, `--extra anthropic`, `--extra pii-ner` (Microsoft Presidio NER).

## Лицензия

MIT — см. [LICENSE](LICENSE).
