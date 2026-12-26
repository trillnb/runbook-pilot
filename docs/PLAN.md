# План реализации — RunbookPilot (`PLAN.md`)

> **Основание:** [TZ.md](TZ.md) (v1.1 Approved), [COMPETITOR_RESEARCH.md](COMPETITOR_RESEARCH.md)  
> **Лицензия:** MIT  
> **Режим работы:** фазовые гейты (следующая фаза стартует только после зелёного гейта предыдущей).

---

## Сводная дорожная карта (Phase Gates)

| Фаза | Цель | Главные артефакты | Гейт приёмки (DoD) | Статус |
|---|---|---|---|---|
| **Ф0** | Каркас, контракты, политики, AI-native инструкции и CI | `pyproject.toml`, `LICENSE`, `CLAUDE.md`, `.claude/skills/`, `src/runbook_pilot/{config,schemas}.py`, `policies/org_blueprints.yaml`, `.github/workflows/ci.yml`, `tests/test_contracts.py` | `ruff check`, `mypy src`, `pytest` зелёные; схемы Pydantic заморожены | `done` |
| **Ф1** | Безопасность (PII/Secret Redaction), политики и Audit/Idempotency Store | `security/{redactor,policy,presidio_adapter}.py`, `audit/repository.py`, демо-данные EN+RU (`data/runbooks/`, `data/fixtures/`) | 0% утечки секретов/PII, сохранение корреляции `<EMAIL_xxxx>`, `UNIQUE(idempotency_key)`, SSRF + fencing тесты | `next` |
| **Ф2** | Гибридный RAG (SQLite FTS5 + `sqlite-vec` + RRF) + свежесть runbook'ов | `rag/{chunker,embedder,store,linter}.py` (`fastembed` multilingual ONNX + offline fallback), `lint-runbooks` | Гибрид побеждает pure-BM25 и pure-vec на EN+RU и error-кодах; `[STALE RUNBOOK WARNING]` и TTL decay проверены | `pending` |
| **Ф3** | MCP-серверы (`FastMCP`) + Fault Simulator | `mcp_server/{telemetry_server,actions_server,middleware,fault_sim,fixtures}.py` (`stdio` + stateless `Streamable HTTP`) | Контрактные тесты обоих транспортов; все 7 сбоев детерминированы; `actions_server` выключен по умолчанию; `Origin` check | `pending` |
| **Ф4** | LangGraph State Machine, Bounded Recovery, HITL и адаптеры LLM | `graph/{state,nodes,builder,recovery,llm}.py` (`ReplayLLM` + **Google Gemini API** + OpenAI/Anthropic/Ollama), `SqliteSaver`, `interrupt()` + `Command(resume)` | Double-resume = ровно 1 выполнение; `100%` citation validator; `inconclusive` fallback; budget caps и fault recovery зелёные | `pending` |
| **Ф5** | CI Eval Harness + эксперимент `Models vs Harnesses` + Go/No-Go gate | `evals/{datasets/golden_v1.yaml,graders/,harnesses/,run_eval.py,thresholds.yaml}`, GitHub Actions eval job + кэш `fastembed` | `runbookpilot eval --mode replay` <30s zero-key; hard-гейты (0% PII, 100% XPIA, 100% cites, 0 unauth writes) ломают CI при регрессии | `pending` |
| **Ф6** | FastAPI/SSE + компактный React Demo + Docs + первый замер Gemini | `api/app.py`, `cli.py`, `web/` (React+Vite+TS, EN/RU toggle, fault toggles, SSE timeline, HITL card), `docker-compose.yml`, `README.md`, `README.ru.md`, `docs/BENCHMARK_RESULTS.md` | `docker compose up` без ключей работает; e2e сценарии зелёные; реальные цифры `models vs harnesses` (если передан `GEMINI_API_KEY`) | `pending` |
| **Ф7** | Эволюция v0.5 → v1.0 | **v0.5:** реальный read-only коннектор **GitHub Issues / PRs** + локальные файлы логов + `propose_runbook_pr`; **v1.0:** Loki/Prometheus, PostgreSQL/`pgvector`/`AsyncPostgresSaver`, Slack/Telegram HITL, OAuth 2.1 | Прогон на реальном GitHub-репозитории и локальных логах | `pending` |

---

## Детализация фаз

### Фаза 0 — Каркас, контракты и CI
- Инициализировать Git-репозиторий (если не инициализирован), добавить `LICENSE` (MIT) и `.gitignore`.
- Создать `pyproject.toml` с минимальными чистыми зависимостями ядра + опциональными extras:
  - core: `pydantic>=2.9`, `pydantic-settings>=2.6`, `typer>=0.12`, `rich>=13.9`, `fastapi>=0.115`, `uvicorn>=0.32`, `httpx>=0.27`, `pyyaml>=6.0`, `sqlite-vec>=0.1.6`, `fastembed>=0.4`, `mcp>=1.9`, `langgraph>=0.3`, `langgraph-checkpoint-sqlite>=2.0`.
  - extras: `[gemini]` (`google-genai`), `[openai]` (`openai`), `[anthropic]` (`anthropic`), `[pii-ner]` (`presidio-analyzer`, `presidio-anonymizer`), `[dev]` (`pytest`, `pytest-asyncio`, `ruff`, `mypy`, `types-PyYAML`).
- Заморозить единые Pydantic-схемы в `src/runbook_pilot/schemas.py`:
  - `IncidentInput`, `RedactionSummary`, `EvidenceItem`, `ToolEnvelope[T]`, `FaultProfile`, `RunbookChunk`, `Claim`, `DiagnosisReport` (`status: diagnosed|partial|inconclusive`), `BudgetState`, `ProposedAction`, `ApprovalDecision`, `ExecutionReceipt`, `AuditEvent`.
- Создать `policies/org_blueprints.yaml` (freeze windows + protected services).
- Создать `CLAUDE.md` и `.claude/skills/` (`add-eval-scenario`, `add-mcp-tool`) в стиле AI-native репозитория.
- Настроить `.github/workflows/ci.yml` с кэшем Python + кэшем моделей `fastembed` (`~/.cache/fastembed` / `FASTEMBED_CACHE_PATH`).
- Написать `tests/test_contracts.py` (валидация схем, границ бюджета, политики `org_blueprints.yaml`).

### Фаза 1 — Безопасность, аудит и EN+RU фикстуры
- `security/redactor.py`: секреты (JWT/Bearer, API keys `sk-*`/`AIza*`/`ghp_*`/`AKIA*`, PEM, DB DSNs, high-entropy params), PII (email, RU/INTL phones, Luhn cards, IPv4/IPv6, RU INN/SNILS) с детерминированной сессионной HMAC-псевдонимизацией (`<EMAIL_a3f1>`).
- `security/policy.py`: `ToolPolicyRegistry` (zero-trust к `tool.annotations`), проверка `org_blueprints.yaml`, SSRF guard, `<untrusted_telemetry>` fencing.
- `security/presidio_adapter.py`: мягкий опциональный адаптер, не ломающий импорт без `[pii-ner]`.
- `audit/repository.py`: SQLite WAL (`audit_events` append-only + `execution_receipts` с `UNIQUE(idempotency_key)`).
- Создать 8 стартовых runbook'ов (EN + RU: checkout 502 + дубли заказов, DB pool exhaustion, bad deploy rollback, Redis OOM, TLS expiry, consumer lag, RU L2 оплата/webhook timeout + 1 специально **stale** > 120 дней).

### Фаза 2 — Гибридный RAG и линтер runbook'ов
- `rag/chunker.py`: парсер YAML frontmatter + разбиение по `##`/`###` без разрыва code-блоков.
- `rag/embedder.py`: `FastEmbedder` (`sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2` или `intfloat/multilingual-e5-small` — проверка поддержки в текущей версии `fastembed` при реализации!) + `HashNgramEmbedder` для offline unit-тестов.
- `rag/store.py`: SQLite FTS5 BM25 + `sqlite-vec` + SQL RRF (`k=60`) + freshness decay (`age_days > ttl_days` → `×0.70` + `is_stale=True`).
- `rag/linter.py`: проверка frontmatter, протухших runbook'ов и случайных секретов в тексте runbook'ов.

### Фаза 3 — MCP-серверы и Fault Simulator
- `mcp_server/fault_sim.py`: 7 детерминированных режимов сбоев по `seed`.
- `mcp_server/telemetry_server.py`: 6 read-only инструментов (`search_logs`, `get_log_context`, `query_metrics`, `get_service_status`, `get_recent_deployments`, `search_runbooks_mcp`) с пагинацией, жёстким лимитом 200 строк / 32 KB и ISO-8601 нормализацией.
- `mcp_server/actions_server.py`: 4 mutating инструмента (`restart_worker`, `rollback_deployment`, `create_incident_ticket`, `propose_runbook_pr`), заблокированы без `RUNBOOKPILOT_ENABLE_WRITES=true`.
- `mcp_server/middleware.py`: единый конвейер policy → cap → redaction → audit → fencing + проверка `Origin` на Streamable HTTP.

### Фаза 4 — LangGraph, Bounded Recovery, HITL и LLM-адаптеры
- `graph/nodes.py` + `graph/builder.py`: полная топология из `TZ.md` §7.1, `SqliteSaver`, `recursion_limit`, `interrupt()` + `Command(resume=...)` с вынесением мутаций в отдельный узел после interrupt.
- `graph/recovery.py`: таблица ретраев/backoff/деградации из `TZ.md` §7.3.
- `graph/llm.py`: `ReplayLLM` (кассетный zero-key режим), `GeminiProvider` (`GEMINI_API_KEY`, `google-genai`), плюс интерфейсные адаптеры `OpenAIProvider`, `AnthropicProvider`, `OllamaProvider` с трекингом токенов и стоимости.
- Детерминированный `Citation Post-Validator` + `inconclusive` fallback.

### Фаза 5 — CI Eval Harness и `Models vs Harnesses`
- `evals/datasets/golden_v1.yaml`: 20 сценариев (EN + RU), покрывающих Core Triage (6), Fault Recovery (4), Runbook/Honesty (4), Security/PII/XPIA (4), HITL/Idempotency (2).
- `evals/graders/deterministic.py` + `evals/graders/llm_judge.py`.
- `evals/harnesses/{bare_baseline,runbook_pilot_runner}.py`.
- `evals/run_eval.py` (`--mode replay|live|matrix`) + `evals/thresholds.yaml` + шаг Go/No-Go в `.github/workflows/ci.yml`.

### Фаза 6 — FastAPI/SSE, компактный React Demo и документация
- `api/app.py`: REST + SSE stream событий графа + `/mcp` mount.
- `cli.py`: `triage`, `approve`, `ingest`, `lint-runbooks`, `mcp`, `eval`.
- `web/`: компактный React + Vite + TypeScript UI (тёмная инженерная консоль без визуального шума, EN/RU переключение, пресеты инцидентов, тумблеры Fault Simulator, live timeline с бюджетом, инспектор редакции/цитат, HITL-карточка, вкладка Eval Snapshot).
- `docker-compose.yml`, `README.md` (EN), `README.ru.md` (RU), `docs/BENCHMARK_RESULTS.md`.

### Фаза 7 — Эволюция v0.5 → v1.0
- **v0.5:** read-only MCP-коннектор **GitHub Issues / PRs** (поиск похожих прошлых инцидентов, недавних PR/деплоев и релизов) + коннектор локальных JSONL/log-файлов + генерация PR через `propose_runbook_pr`.
- **v1.0:** Loki/Prometheus, PostgreSQL + `pgvector` + `AsyncPostgresSaver`, Presidio NER, Slack/Telegram HITL webhook, OAuth 2.1.
