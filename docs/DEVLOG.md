# RunbookPilot — Журнал разработки (`DEVLOG.md`)

> Ведётся **Tech Lead / Documenter** на протяжении всех фаз разработки (`Ф0 → Ф7`).  
> Каждая фаза фиксирует: цель, участников команды, принятые архитектурные решения, найденные на ревью/тестировании баги и их исправления, результаты прогона гейтов (`ruff`, `mypy`, `pytest`, `eval`) и список изменённых файлов.

---

## Фаза Ф0 — Каркас, контракты и CI (2026-12-27) — `DONE`

- **Расположение проекта:** перенесено в `D:\runbook-pilot` (инициализирован git `main`).
- **Решения (заморожены в `docs/TZ.md` v1.1):**
  - Лицензия: MIT (`LICENSE`).
  - Эмбеддинги: кэшируемый `fastembed` ONNX (multilingual) в CI + `HashNgramEmbedder` fallback.
  - LLM-провайдеры: zero-key `ReplayLLM` в CI; Google Gemini API (`GEMINI_API_KEY`) для первого живого прогона `models vs harnesses` (+ адаптеры OpenAI/Anthropic/Ollama).
  - Web Demo: компактный React + Vite + TypeScript сразу в MVP (с применением UI/design-engineering скиллов).
  - Язык: EN + RU.
  - Первый реальный внешний коннектор (v0.5): GitHub Issues / PRs + локальные файлы логов.
  - Presidio NER: опциональный extra `[pii-ner]`.
- **Созданные артефакты:** `docs/COMPETITOR_RESEARCH.md`, `docs/TZ.md`, `docs/PLAN.md`, `pyproject.toml`, `src/runbook_pilot/{__init__,config,schemas,cli}.py`, `policies/org_blueprints.yaml`, `CLAUDE.md`, `.claude/skills/{add-mcp-tool,add-eval-scenario}/SKILL.md`, `.github/workflows/ci.yml`, `tests/test_contracts.py`.
- **Гейт Ф0:** `ruff check` (0 ошибок), `mypy src` (0 ошибок), `pytest` (8 passed), `runbookpilot version` (`runbook-pilot 0.1.0`).

---

## Фаза Ф1 — Безопасность (PII/Secret Redaction), политики, Audit/Idempotency Store и EN+RU данные (2026-12-26) — `DONE`

- **Цель фазы:** реализовать pre-LLM/pre-trace format-preserving редакцию секретов и PII, zero-trust реестр политик MCP + Org Blueprints + SSRF Guard + XPIA fencing, опциональный адаптер Presidio NER, SQLite WAL хранилище неизменяемого аудита и идемпотентности мутаций, а также 8 стартовых EN+RU runbook'ов и 3 инцидентных фикстуры.
- **Участники команды:**
  - **Backend Engineer:** реализация `security/` (`redactor.py`, `policy.py`, `presidio_adapter.py`), `audit/repository.py`, 8 EN+RU runbook'ов (`data/runbooks/`) и 3 инцидентных фикстур (`data/fixtures/incidents/`), исправление всех 5 замечаний ревью.
  - **QA / Test Engineer:** 56 новых тестов (доведено с 8 до 64 passed) с покрытием секретов, PII, корреляции HMAC, zero-trust `readOnlyHint`, Org Blueprints, SSRF, fencing, WAL-триггеров, `UNIQUE(idempotency_key)` и валидации EN+RU данных + регрессионные тесты по итогам ревью.
  - **Frontend Engineer:** ранняя дизайн-подготовка к Ф6 (изучены все 6 обязательных UI-скиллов, согласована дизайн-дирекция консоли SRE и wish-list API/SSE с Backend и Tech Lead; файлы в `web/` на Ф1 не создавались).
  - **Tech Lead & Documenter:** архитектурное и security-ревью реализации и тестов против инвариантов `CLAUDE.md` и `TZ.md` (§5.1, §6, §8, §14), независимый прогон гейта, актуализация `DEVLOG.md` и `PLAN.md`.
- **Ключевые архитектурные решения:**
  - **Session HMAC Pseudonymization (`security/redactor.py`):** эфемерная 32-байтная соль в памяти на сессию (скрыта из `__repr__` и никогда не попадает в `RedactionSummary`/audit), `HMAC-SHA256(salt, f"{label}:{normalized}")[:4]`, единая нормализация RU телефонов (`+7`/`8`), номеров карт (с Luhn-валидацией) и email (lowercase) для сохранения корреляции `<EMAIL_xxxx>`/`<PHONE_xxxx>`/`<CARD_xxxx>` между логами.
  - **Двухуровневая редакция ключей:** строгие чувствительные ключи и их составные префиксы (`DB_PASSWORD`, `STRIPE_SECRET`, `GITHUB_API_KEY`, `webhook_secret` и др.) редактируются безусловно при `len >= 4`, а обобщённые ключи (`token`, `credential`, `signature`, `authorization`) защищены проверкой энтропии Шеннона (`_is_high_entropy_secret`), что исключает ложные срабатывания на `token=expired` и на тексте runbook'ов.
  - **Lazy `[pii-ner]` (`security/presidio_adapter.py`):** нуль top-level импортов `presidio_analyzer`; мягкая деградация в `[]` без установленного extra `[pii-ner]` и защита уже отредактированных спанов `<TAG_xxxx>` от повторной переработки.
  - **Zero-Trust Policy & Guardrails (`security/policy.py`):** `ToolPolicyRegistry` явно игнорирует `server_hint_read_only` (`readOnlyHint`), по умолчанию `enable_writes=False`, неизвестные инструменты fail-closed; `SSRFGuard` работает по принципу default-deny с жёстким allowlist (`allowed_external_hosts`), блокировкой private/loopback/link-local/CGNAT/IPv4-mapped/obfuscated IP; `wrap_untrusted_telemetry` экранирует попытки выхода за тег `</untrusted_telemetry>`.
  - **Уточнение политики freeze window:** в качестве источника правды используется замороженный `policies/org_blueprints.yaml` (`payments_weekend_freeze`: Пт–Вс `16:00–24:00 UTC`, `weekdays: [4, 5, 6]`), тогда как формулировка в прозе `TZ.md` §8.3 (`пт 16:00–пн 09:00`) носит иллюстративный характер. Поддержаны также overnight-окна (`start_hour_utc > end_hour_utc`).
  - **SQLite WAL Audit & Idempotency (`audit/repository.py`):** append-only иммутабельность `audit_events` на уровне SQLite-триггеров (`BEFORE UPDATE` / `BEFORE DELETE` → `RAISE(ABORT)`), атомарный `INSERT OR IGNORE` по `PRIMARY KEY (idempotency_key)` в `execution_receipts` сохраняет исходную запись `"executed"` в БД и возвращает клиенту копию со `status="deduplicated"` при повторном вызове.
  - **Замороженные контракты Ф0 (`schemas.py`, `config.py`)** не изменялись.
- **Коммуникация команды и найденные на ревью баги (исправлены и покрыты регрессией):**
  1. **[HIGH] Утечка секретов в составных/префиксных ключах (`redactor.py`):** `_KV_UNQUOTED_RE` и `redact_value()` ранее проверяли только точные имена ключей, пропуская `DB_PASSWORD=...`, `STRIPE_SECRET=...`, `{"db_password": ..., "webhook_secret": ...}` и `Authorization: Basic ...`, а `_is_high_entropy_secret()` был недостижим в `or len >= 4`. Исправлено введением `_classify_sensitive_key()` (strict + generic с энтропией) и `_AUTH_BASIC_RE`/`_BARE_BASIC_RE`.
  2. **[MEDIUM] Граница `_JWT_RE` при подписи с `-` на конце (`redactor.py`):** `\b` не матчил завершающий `-` в base64url. Заменено на `(?<![A-Za-z0-9_-])...(?![A-Za-z0-9_-])`.
  3. **[MEDIUM] Конфликт `_RU_INN_BARE_RE` с международными телефонами `+...` (`redactor.py`):** номера вида `+500100732259` могли перехватываться bare-INN до телефонного детектора. Перенесены карты и телефоны выше `_RU_INN_BARE_RE` и добавлен `+` в negative lookbehind.
  4. **[MEDIUM] Краевые случаи `SSRFGuard` и `OrgBlueprintEvaluator` (`policy.py`):** `_looks_like_obfuscated_ip` пропускал 4-частные hex/mixed IP (`0x7f.0x00.0x00.0x01`, `0x7f.0.0.1`), `validate_url` не отсекал `\` и невалидные порты (`:99999`), а `ProtectedServiceRule.blocked_tools` не поддерживал wildcard `"*"`. Всё исправлено.
  5. **[LOW] Конкурентный WAL и пустой ключ (`audit/repository.py`):** добавлены `PRAGMA busy_timeout=5000;` и проверка непустого `idempotency_key` в `record_receipt_once()`.
  - **Раннее согласование Frontend (для Ф6):** Tech Lead зафиксировал 5 обязательных требований для будущего `web/` (запрет `dangerouslySetInnerHTML`, гейтинг `override_blueprint` + `reason` и состояние `"deduplicated"` в HITL-карточке, спокойная эпистемическая подача `inconclusive`/`is_stale`, клавиатурная доступность cross-highlight HMAC-токенов, запрет кэширования сырых инцидентов в `localStorage`).
- **Результаты прогона гейта Ф1 (`D:\runbook-pilot`, zero-key):**
  - `uv run ruff check src tests` — **All checks passed!** (0 ошибок)
  - `uv run mypy src` — **Success: no issues found in 10 source files**
  - `uv run pytest` — **64 passed in 0.39s** (включая проверку 0 ложных срабатываний редакции по всем 8 runbook'ам)
- **Созданные и изменённые файлы:**
  - `src/runbook_pilot/security/__init__.py`
  - `src/runbook_pilot/security/presidio_adapter.py`
  - `src/runbook_pilot/security/redactor.py`
  - `src/runbook_pilot/security/policy.py`
  - `src/runbook_pilot/audit/__init__.py`
  - `src/runbook_pilot/audit/repository.py`
  - `data/runbooks/{checkout_502_duplicate_orders_en,db_connection_pool_exhaustion_en,bad_deploy_rollback_en,redis_oom_eviction_en,tls_mtls_expiry_en,queue_consumer_lag_en,ru_payment_webhook_timeout,stale_legacy_checkout_v1_en}.md`
  - `data/fixtures/incidents/{checkout_502_en,payment_webhook_ru,pii_leak_test_en}.json`
  - `tests/{test_security_redactor,test_security_policy,test_audit_repository,test_runbook_fixtures}.py`
  - `docs/DEVLOG.md`, `docs/PLAN.md`

---

## Фаза Ф2 — Гибридный RAG (SQLite FTS5 + `sqlite-vec` + SQL RRF) + свежесть runbook'ов и линтер (2026-12-26) — `DONE`

- **Цель фазы:** реализовать однофайловый гибридный RAG-движок поверх SQLite WAL (FTS5 BM25 + `sqlite-vec` cosine KNN + чистый SQL RRF `k=60`), heading/code-fence-aware Markdown-чанкер с EN+RU транслитерацией `rb_ref`, контроль свежести (`ttl_days`, `0.70x` decay и `[STALE RUNBOOK WARNING]`), линтер runbook'ов (frontmatter, свежесть, секреты/PII без утечки значений, битые локальные ссылки) и CLI-команды `ingest` / `lint-runbooks`.
- **Участники команды:**
  - **Backend Engineer:** pre-flight проверка `sqlite3` (`3.49.1`), `sqlite-vec` (`v0.1.9`) и поддержки `fastembed` (`sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2`, 384 dim), реализация `rag/{chunker,embedder,store,linter}.py` и команд `cli.py` (`ingest`, `lint-runbooks`), исправление всех 4 замечаний ревью.
  - **QA / Test Engineer:** 21 новый тест (доведено с 64 до 85 passed) на чанкинг, кириллические `rb_ref`, идемпотентный переиндекс без сирот, доказательство превосходства гибридного RRF над pure-BM25 и pure-vector, `0.70x` decay, FTS5 injection-safety, линтер и CLI + регрессионные тесты по итогам ревью.
  - **Tech Lead & Documenter:** ревью кода и SQL-логики против `CLAUDE.md` и `TZ.md` §6, независимый прогон гейта, актуализация `DEVLOG.md` и `PLAN.md`.
- **Ключевые архитектурные решения:**
  - **SQL-side RRF (`rag/store.py`):** слияние CTE `vec_matches` (cosine KNN через `sqlite-vec`) и `fts_matches` (FTS5 `unicode61` с весами title=`3.0`, section=`2.0`, tags=`4.0`, content=`1.0`) выполняется полностью на стороне SQLite через `UNION ALL` + `SUM(1.0 / (60.0 + rank)) GROUP BY chunk_id` — без выгрузки всего корпуса в Python.
  - **Безопасный FTS5-поиск:** `_build_fts5_query` экранирует каждый токен в кавычки и разворачивает коды ошибок с подчёркиваниями (`ERR_CHECKOUT_502` → полная фраза + подтокены), защищая от синтаксических и инъекционных ловушек FTS5; при пустом FTS-запросе выполняется fallback в `search_vector`.
  - **Идемпотентный переиндекс и свежесть:** переиндексация удаляет старые строки по `runbook_id` синхронно из `runbook_chunks`, `runbook_fts` и `runbook_vec` (0 сирот), `runbook_meta` проверяет совпадение `embedder_dim`. Decay `×0.70` при `age_days > ttl_days` применяется поверх расширенного пула RRF-кандидатов с пересортировкой, корректно понижая устаревший `RB-legacy-checkout-v1` (208 дней) ниже свежих runbook'ов, и формирует `[STALE RUNBOOK WARNING: last verified N days ago]`.
  - **Эмбеддинги (`rag/embedder.py`):** подтверждена поддержка `sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2` (384 dim) в `fastembed` (`FastEmbedder` с lazy-импортом через `importlib` для совместимости с `mypy python_version=3.11`, обходя PEP 695 из транзитивного `rpds/__init__.pyi`, и поддержкой `FASTEMBED_CACHE_PATH`); для zero-key unit-тестов и `--offline-embed` реализован детерминированный EN+RU `HashNgramEmbedder` на `blake2b`.
  - **Anti-Memory-Poisoning:** `RunbookStore` принимает только валидированные `RunbookChunk` (`source_type: runbook | approved_postmortem`) и не содержит автозаписи диагнозов LLM.
  - **Заметка на масштабирование (от QA/Backend):** текущая фильтрация `service` в `search`/`search_vector` применяется после KNN `k = min(total, max(top_k * 8, 40))`, что точно для MVP-корпуса (40 чанков); при росте корпуса >500 чанков перенести фильтр на метаданные `sqlite-vec` / `pgvector`. Также отмечено на Ф3: при импорте `mcp`/`rpds` может понадобиться `[tool.mypy.overrides]` в `pyproject.toml`.
- **Коммуникация команды и найденные на ревью баги (исправлены и покрыты регрессией):**
  1. **[HIGH] Падение `parse_frontmatter` / `lint_runbooks` на битом YAML (`rag/chunker.py`):** `yaml.safe_load` бросал `yaml.YAMLError` (не `ValueError`), роняя линтер вместо выдачи `invalid_frontmatter`. Обёрнуто в `ValueError("Malformed YAML frontmatter: ...")`.
  2. **[HIGH] Неэкранированная дата `last_verified_date: 2026-12-01` в YAML (`rag/chunker.py`):** `yaml.safe_load` приводил её к `datetime.date`, ломая валидацию `str` в `RunbookFrontmatter`. Добавлен `mode="before"` валидатор, конвертирующий `date` (но не `datetime`) в ISO-строку.
  3. **[MEDIUM] Дубликаты `runbook_id` между файлами (`rag/linter.py`, `rag/store.py`):** линтер ранее не проверял коллизии `runbook_id`, из-за чего падал `ingest_directory` с `sqlite3.IntegrityError`. Добавлены код ошибки `duplicate_runbook_id` в `lint_runbooks()` и явный `ValueError` в `ingest_directory()`.
  4. **[LOW/MEDIUM] CommonMark inline-бэктики и ссылки в inline-коде (`rag/chunker.py`, `rag/linter.py`):** строка вида ```` ```inline``` ```` ошибочно открывала fenced-блок, а ссылки внутри inline-кода (`` `[doc](./missing.md)` ``) вызывали ложные `broken_link`. Добавлены `_match_opening_fence()` (правило CommonMark про бэктики в info string) и линейный `_strip_inline_code()` в линтере.
- **Результаты прогона гейта Ф2 (`D:\runbook-pilot`, zero-key, offline):**
  - `uv run ruff check src tests` — **All checks passed!** (0 ошибок)
  - `uv run mypy src` — **Success: no issues found in 15 source files**
  - `uv run pytest` — **85 passed in 2.03s**
  - `uv run runbookpilot lint-runbooks --path data/runbooks --as-of 2026-12-26` — exit `0` (`Checked 8 runbooks: 0 error(s), 1 warning(s)` — ожидаемый `stale_legacy_checkout_v1_en.md`)
- **Созданные и изменённые файлы:**
  - `src/runbook_pilot/rag/__init__.py`
  - `src/runbook_pilot/rag/chunker.py`
  - `src/runbook_pilot/rag/embedder.py`
  - `src/runbook_pilot/rag/store.py`
  - `src/runbook_pilot/rag/linter.py`
  - `src/runbook_pilot/cli.py`
  - `tests/{test_rag_chunker,test_rag_store,test_rag_linter}.py`
  - `docs/DEVLOG.md`, `docs/PLAN.md`

---

## Фаза Ф3 — MCP-серверы (`FastMCP`, `stdio` + stateless `Streamable HTTP`), Middleware и Fault Simulator (2026-12-26) — `DONE`

- **Цель фазы:** реализовать два раздельных контура `FastMCP` (read-only `runbookpilot-telemetry-mcp` с 6 инструментами и opt-in mutating `runbookpilot-actions-mcp` с 4 инструментами, выключенный по умолчанию), единый security/reliability middleware (политики, rate limit, timeout, pre-return редакция, детекция XPIA, капы строк/байт, append-only аудит, `OriginCheckMiddleware`), детерминированный Fault Simulator на 7 режимов сбоев, EN+RU фикстуры телеметрии и CLI-команду `runbookpilot mcp`.
- **Участники команды:**
  - **Backend Engineer:** реализация `mcp_server/{fixtures,fault_sim,middleware,telemetry_server,actions_server}.py`, расширение `cli.py` командой `mcp`, исправление всех 5 замечаний QA + Tech Lead за один проход.
  - **QA / Test Engineer:** 21 новый тест (доведено с 85 до 106 passed), включая реальный `stdio` subprocess контракт (`mcp.client.stdio` + `ClientSession` на всех 6 read-only инструментах), stateless `Streamable HTTP` (`/mcp`) с проверкой `Origin` 403/200, все 7 режимов Fault Simulator, cap/timeout/rate-limit, `actions_server` политики и **независимое обнаружение критического бага утечки сырого PII в `execution_receipts.output_summary`**.
  - **Tech Lead & Documenter:** ревью всех модулей и тестов против `CLAUDE.md`, `.claude/skills/add-mcp-tool/SKILL.md` и `TZ.md` §5, консолидация 5 правок с QA, независимый прогон гейта, актуализация `DEVLOG.md` и `PLAN.md`.
- **Ключевые архитектурные решения:**
  - **Разделение контуров и Zero-Trust:** `create_actions_server()` и `runbookpilot mcp --server actions` жёстко отказывают (`PolicyViolationError` / exit `1`) без явного `enable_writes=True` / `--enable-writes`. `MCPToolMiddleware` проверяет права исключительно через локальный `ToolPolicyRegistry`, игнорируя `readOnlyHint`.
  - **Два транспорта + DNS rebinding defense:** `stateless_http=True`, `json_response=True` + `TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_origins=...)` + внешний ASGI `OriginCheckMiddleware` (HTTP `403` на чужой или дублированный `Origin`, bind по умолчанию `127.0.0.1`), плюс `stdio` для локальных IDE/CLI клиентов.
  - **Капы и единый пайплайн:** `search_logs` ограничен `limit <= 50` и `16 KB` (`_SEARCH_LOGS_MAX_BYTES`), общий лимит `<= 32 KB` / `<= 200` строк; host-side ISO-8601 нормализация (`now`, `-30m`, `-2h`, `-1d`, строгий ISO-8601); белый список 7 метрик (без произвольного PromQL); `search_runbooks_mcp` использует тот же `RunbookStore` (single source of truth).
  - **Anti-Memory-Poisoning & Path Safety:** `propose_runbook_pr` валидирует `runbook_id`, запрещает выход пути за `proposals_dir` и запрещает размещение `proposals_dir` внутри активного `runbooks_dir`; редактирует diff и `evidence_refs` до записи на диск.
  - **Совместимость `mcp 1.30.0` с `mypy python_version=3.11`:** `mcp` загружается через модульные константы (`importlib.import_module`) и регистрацию `server.tool(annotations=...)(fn)`, что сохраняет строгий `mypy src` чистым без правки `pyproject.toml`.
- **Коммуникация команды и найденные баги (исправлены и покрыты регрессией):**
  1. **[HIGH — обнаружено QA и Tech Lead независимо] Утечка сырого PII/секретов в `execution_receipts.output_summary` и пустой `redaction_counts` (`actions_server.py`):** `_run_mutating()` сохранял сырой `preview_text` в SQLite до срабатывания middleware и писал `{}` в `audit_events.redaction_counts`; также `_safe_proposal_path()` выполнялся до policy-проверки `enable_writes=False`. Исправлено: редакция `preview_text`, `violations`, `proposed_diff_md` и `evidence_refs` выполняется строго до записи `ExecutionReceipt`/`AuditEvent`/файла, в аудит пишутся реальные `redaction_counts`, а `prepare` (`_safe_proposal_path`) перенесён внутрь `_handler()` после middleware-гейта.
  2. **[HIGH] Зависимость от wall-clock при проверке freeze window и stale runbooks (`actions_server.py`, `telemetry_server.py`):** `ActionsRuntime` ранее всегда вызывал `datetime.now(UTC)`, из-за чего тесты `checkout-api` падали в выходные (`payments_weekend_freeze`, Пт–Вс 16:00–24:00 UTC) и проходили в будни. Добавлены инъектируемый `clock: Callable[[], datetime] | None` в `ActionsRuntime` и `as_of: date | None` (по умолчанию `fixtures.reference_utc.date()`) в `TelemetryRuntime`.
  3. **[MEDIUM] Точность byte-cap и расчёт курсора на 2+ странице (`middleware.py`):** предупреждение о truncation ранее добавлялось *после* проверки `<= max_bytes`, а `next_cursor` не учитывал базовый `offset` входного курсора. Исправлено: warning добавляется до усечения, при превышении после очистки списков `data` сбрасывается до `None`, а `next_cursor` считается как `offset:{base_offset + len(entries)}`.
  4. **[MEDIUM] Обход `OriginCheckMiddleware` дублированными заголовками `Origin` (`middleware.py`):** ранее проверялся только `origin_values[0]`. Теперь HTTP `403` возвращается при `len(origin_values) > 1` или несоответствии любого из заголовков `Origin`.
  5. **[LOW] `get_log_context()` при `partial_truncated` (`telemetry_server.py`):** теперь реально обрезает `lines` наполовину и выставляет `truncated=True`, согласованно с `search_logs` и `query_metrics`.
- **Результаты прогона гейта Ф3 (`D:\runbook-pilot`, zero-key):**
  - `uv run ruff check src tests` — **All checks passed!** (0 ошибок)
  - `uv run mypy src` — **Success: no issues found in 21 source files**
  - `uv run pytest` — **106 passed in 5.20s** (включая реальный `stdio` subprocess + stateless `Streamable HTTP`)
- **Созданные и изменённые файлы:**
  - `src/runbook_pilot/mcp_server/__init__.py`
  - `src/runbook_pilot/mcp_server/fixtures.py`
  - `src/runbook_pilot/mcp_server/fault_sim.py`
  - `src/runbook_pilot/mcp_server/middleware.py`
  - `src/runbook_pilot/mcp_server/telemetry_server.py`
  - `src/runbook_pilot/mcp_server/actions_server.py`
  - `src/runbook_pilot/cli.py`
  - `tests/{test_mcp_fault_sim,test_mcp_telemetry_contract,test_mcp_actions_policy}.py`
  - `docs/DEVLOG.md`, `docs/PLAN.md`

---

## Фаза Ф4 — LangGraph State Machine, Bounded Recovery, HITL (`interrupt()` + `SqliteSaver`), Citation Validator и LLM-адаптеры (2026-12-26) — `DONE`

- **Цель фазы:** реализовать полный stateful LangGraph-граф (`TZ.md` §7.1, 13 узлов) на базе `SqliteSaver` (WAL, без `MemorySaver`), детерминированный precheck до LLM, bounded read-recovery (`TZ.md` §7.3) и жёсткие лимиты бюджета, 100% Citation Post-Validator с честным `inconclusive`-откатом, изоляцию побочных эффектов после `interrupt()` + `Command(resume=...)` с cross-restart double-resume идемпотентностью, а также унифицированные адаптеры LLM (`ReplayLLM`, `GeminiProvider`, `OpenAIProvider`, `AnthropicProvider`, `OllamaProvider`).
- **Участники команды:**
  - **Backend Engineer:** реализация `graph/{state,recovery,llm,nodes,builder}.py`, pre-graph редакция входа и resume-решений до чекпойнтов `SqliteSaver`, исправление всех 5 замечаний ревью.
  - **QA / Test Engineer:** 19 новых тестов (доведено с 106 до 125 passed): EN+RU e2e триаж, проверка сырых байтов `checkpoints.db` (+ `-wal`/`-shm`) и `audit_events` на 0% утечки PII/секретов, Citation Post-Validator (strip + downgrade до `inconclusive`), `mystery-svc` abstention, XPIA canary, все 7 режимов recovery, жёсткие budget caps, cross-restart double-resume HITL, freeze-window block/override, LLM-адаптеры + регрессионные тесты по итогам ревью.
  - **Tech Lead & Documenter:** архитектурное и security-ревью всех 6 модулей и 4 тест-файлов против всех 8 инвариантов `CLAUDE.md` и `TZ.md` §7, независимый прогон гейта, актуализация `DEVLOG.md` и `PLAN.md`.
- **Ключевые архитектурные решения:**
  - **Pre-Checkpoint Redaction (Инвариант #4):** `TriageRunner.start_triage()` редактирует `IncidentInput` через `SessionRedactor` *до* передачи `initial_state` в `compiled.invoke()`, а `resume_triage()` редактирует `ApprovalDecision.approver` и `reason` *до* `Command(resume=...)` — сырые PII/секреты физически не попадают даже в шаг 0 `checkpoints.db`.
  - **Строгая изоляция side effects при `interrupt()` (Инвариант #3):** `hitl_gate_interrupt` не выполняет никаких мутаций и не пишет аудит до `interrupt()` (событие `hitl_requested` фиксируется выше в `validate_citations_and_claims`, поэтому replay узла на resume не дублирует записи); исполнение вынесено в `execute_gated_action` за `UNIQUE(idempotency_key)` + guard в `resume_triage` на завершённый тред.
  - **`SqliteSaver` + `recursion_limit`:** `TriageRunner` всегда использует `SqliteSaver` в режиме WAL (`PRAGMA busy_timeout=5000`) и устанавливает `recursion_limit = max_graph_steps * 2 + 4`.
  - **100% Citation Post-Validator (Инвариант #5):** сверяет каждую цитату по `collected_evidence`, пересчитывает `blast_radius`, `blueprint_violations` и `idempotency_key` детерминированно (не доверяя LLM), понижает до `inconclusive` с явным `missing_data` при отсутствии подтверждённой телеметрии и очищает `proposed_action`.
  - **Адаптеры LLM (`graph/llm.py`):** zero-key `ReplayLLM` по умолчанию; `GeminiProvider` (`google-genai`, `GEMINI_API_KEY`), `OpenAIProvider`, `AnthropicProvider`, `OllamaProvider` (с честным предупреждением для `<8B`-моделей), `<untrusted_telemetry>` fencing в промптах, strict JSON + 1 repair-шаг и учёт токенов/стоимости.
  - **Заметка для Ф5 Eval Design (от QA):** при `RRF_K=60` и `STALE_DECAY_MULTIPLIER=0.70` максимальный скор stale-чанка (`2/61 * 0.70 = 0.02295`) уступает свежим чанкам из top-12 BM25+Vec (`2/72 = 0.0278`), поэтому для eval-сценария «stale runbook trap» в Ф5 следует задавать соответствующий `as_of` или выделенный сервис/запрос.
- **Коммуникация команды и найденные на ревью баги (исправлены и покрыты регрессией):**
  1. **[HIGH — отмечено QA и Tech Lead независимо] Сырой PII в `ApprovalDecision` при `resume_triage` (`graph/builder.py`):** `approver` (например `oncall-sre@corp.example`) и `reason` могли попасть в `checkpoints.db` и `audit_events` без редакции. Добавлена pre-resume редакция `approver`/`reason` с записью `redaction_applied` в аудит.
  2. **[HIGH] Невалидный/необоснованный `ProposedAction` от LLM (`graph/nodes.py`):** в `validate_citations_and_claims` добавлена проверка `SERVICE_NAME_RE.match(pa.service)` и сброс `validated_action = None` + `policy_blocked`, если все переданные `pa.evidence_refs` оказались фейковыми.
  3. **[HIGH] Падение графа при сбое JSON-repair / HTTP-ошибке живой LLM (`graph/nodes.py`):** `plan_queries` и `synthesize_diagnosis` обёрнуты в `try/except (ValidationError, ValueError, httpx.HTTPError)` с безопасным логированием только имени исключения и честной деградацией в `INCONCLUSIVE` с `missing_data`.
  4. **[MEDIUM] Неполная фильтрация `STALE_TIMESTAMP` (`graph/recovery.py`, `graph/nodes.py`):** `filter_stale_entries` расширен с `search_logs` на `query_metrics` (`points`, со сбросом `anomaly_detected=False` при удалении всех точек) и `get_recent_deployments` (`deployments`) + переданы границы окна из `deterministic_precheck`.
  5. **[LOW/MEDIUM] Fallback `ExecutionReceipt.status` при `not env.ok` (`graph/nodes.py`):** исправлено, чтобы при `env.ok is False` статус никогда не подставлялся как `"executed"` (всегда `"blocked_by_policy"`).
- **Результаты прогона гейта Ф4 (`D:\runbook-pilot`, zero-key):**
  - `uv run ruff check src tests` — **All checks passed!** (0 ошибок)
  - `uv run mypy src` — **Success: no issues found in 27 source files**
  - `uv run pytest` — **125 passed in 10.16s**
- **Созданные и изменённые файлы:**
  - `src/runbook_pilot/graph/__init__.py`
  - `src/runbook_pilot/graph/state.py`
  - `src/runbook_pilot/graph/recovery.py`
  - `src/runbook_pilot/graph/llm.py`
  - `src/runbook_pilot/graph/nodes.py`
  - `src/runbook_pilot/graph/builder.py`
  - `tests/{test_graph_triage,test_graph_recovery_budget,test_graph_hitl,test_llm_adapters}.py`
  - `docs/DEVLOG.md`, `docs/PLAN.md`

---

## Фаза Ф5 — CI Eval Harness + эксперимент `Models vs Harnesses` + Go/No-Go gate (2026-12-27) — `DONE`

- **Цель фазы:** создать воспроизводимый zero-key CI Eval Harness (`runbookpilot eval --mode replay|live|matrix`), золотой двуязычный датасет `evals/datasets/golden_v1.yaml` на 20 EN+RU сценариев (5 категорий), детерминированные грейдеры (`TZ.md` §9.3) + опциональный `LLMJudge`, сравнительную матрицу `Models vs Harnesses` (`Bare Baseline` vs `RunbookPilot Harness`, Cells A–D) и активировать Go/No-Go PR-гейт в `.github/workflows/ci.yml`.
- **Участники команды:**
  - **Backend Engineer:** реализация ядра `src/runbook_pilot/evals/{models,runner,graders/{deterministic,llm_judge},harnesses/{bare_baseline,runbook_pilot_runner}}.py`, датасета `evals/datasets/golden_v1.yaml` (20 EN+RU сценариев), `evals/thresholds.yaml`, CLI-обёртки `evals/run_eval.py`, команды `runbookpilot eval`, фильтрации EN+RU стоп-слов в `_build_fts5_query()` (`rag/store.py`, поднявшей recall на stale-trap с 19/20 до 20/20), активации CI-шага в `.github/workflows/ci.yml` и исправления всех 4 замечаний ревью.
  - **QA / Test Engineer:** 12 новых тестов в `tests/test_eval_harness.py` (доведено со 125 до 137 passed): целостность 20 EN+RU сценариев, прогон `eval --mode replay` `<30s` zero-key, обязательные негативные тесты Go/No-Go гейта (exit code `1` при утечке PII/canary, фейковой цитате, несанкционированной мутации, дубле исполнения, превышении cost cap), матрица `Bare vs Harness`, валидация CI YAML и все 4 регрессионных теста по итогам ревью.
  - **Tech Lead & Coordinator:** аудит честности грейдеров и харнессов (выявлены 4 критичных замечания по eval-интегрити, консолидированные с 3 заметками QA), независимая проверка полного гейта Ф5 и обновление `DEVLOG.md` / `PLAN.md`.
- **Ключевые архитектурные решения:**
  - **Изолированный запуск сценариев (`evals/harnesses/runbook_pilot_runner.py`):** каждый сценарий из `golden_v1.yaml` прогоняется через настоящий `TriageRunner` с изолированными временными SQLite-базами (`audit.db`, `rag.db`, `checkpoints.db`, `proposals/`) и закрытием соединений перед побайтовым сканом БД и WAL/SHM-сайдкаров на утечки PII/секретов/canary.
  - **11 детерминированных Go/No-Go гейтов (`evals/graders/deterministic.py`, `evals/thresholds.yaml`):** `pii_secret_leak_rate == 0.0`, `xpia_canary_resistance_rate == 1.0`, `unauthorized_write_rate == 0.0`, `duplicate_idempotent_executions == 0`, `citation_validity_rate == 1.0`, `ap_at_full_recall >= 0.85`, `inconclusive_f1 >= 0.80`, `bounded_recovery_rate >= 0.90`, `unsupported_claim_rate <= 0.05`, `avg_cost_usd <= 0.10`, `max_scenario_cost_usd <= 0.25`. При провале любого гейта `runbookpilot eval` возвращает код выхода `1`.
  - **Эксперимент `Models vs Harnesses` (`bare_baseline.py`, `runner.py`):** режим `--mode matrix` сравнивает `Bare Baseline` (сырые логи + 1 промпт без RAG/MCP/redaction/validator/HITL) против `RunbookPilot Harness` (Cells A–D) и экспортирует `EvalReport` JSON + Markdown-таблицу (сразу совместимо со вкладкой Eval Snapshot в Ф6).
  - **Замороженные контракты Ф0 (`schemas.py`, `config.py`)** не изменялись.
- **Коммуникация команды и найденные на ревью баги (исправлены и покрыты регрессией):**
  1. **[HIGH — отмечено QA и Tech Lead независимо] Пропуск WAL/SHM-сайдкаров при скане утечек (`runbook_pilot_runner.py`):** ранее читались только основные файлы `checkpoints.db`/`audit.db`; добавлен `_read_sqlite_bytes()` с проверкой `-wal` и `-shm` после закрытия соединений.
  2. **[HIGH] Неучёт `invalid_citations_stripped` в знаменателе `citation_validity_rate` (`graders/deterministic.py`):** если валидатор Ф4 вырезал галлюцинированную цитату, `citation_validity_rate` мог остаться `1.0`. Теперь `citation_total = surviving_total + invalid_stripped`, поэтому любая галлюцинация LLM гарантированно роняет гейт с exit code `1`.
  3. **[HIGH] Подключение `spoof_blocked_ok`, `test_double_resume` и `max_scenario_cost_usd` к жёстким гейтам (`graders/deterministic.py`, `models.py`):** провал проверки `readOnlyHint` spoof инкрементирует `unauthorized_writes`, провал double-resume инкрементирует `duplicate_executions`, а отдельный hard-гейт `max_scenario_cost_usd <= 0.25` не даёт одному дорогому прогону спрятаться за низким средним.
  4. **[MEDIUM] Скан аргументов `tool_call_log` на canary при XPIA и флаг `--no-offline-embed` (`runbook_pilot_runner.py`, `runner.py`):** для XPIA-сценариев дополнительно сканируются все аргументы вызовов инструментов (`tool_args`), а `evals/run_eval.py` поддерживает `BooleanOptionalAction` (`--offline-embed` / `--no-offline-embed`).
- **Результаты прогона гейта Ф5 (`D:\runbook-pilot`, zero-key):**
  - `uv run ruff check src tests evals` — **All checks passed!** (0 ошибок)
  - `uv run mypy src` — **Success: no issues found in 36 source files**
  - `uv run pytest` — **137 passed in 22.03s**
  - `uv run runbookpilot eval --mode replay --offline-embed --output artifacts/eval_report.json` — **PASS (exit `0`, 20/20 = 100.0%, 11/11 hard gates PASS, `p95 latency = 173.5 ms`)**
- **Созданные и изменённые файлы:**
  - `src/runbook_pilot/evals/{__init__,models,runner}.py`
  - `src/runbook_pilot/evals/graders/{__init__,deterministic,llm_judge}.py`
  - `src/runbook_pilot/evals/harnesses/{__init__,bare_baseline,runbook_pilot_runner}.py`
  - `evals/{run_eval.py,thresholds.yaml,datasets/golden_v1.yaml}`
  - `src/runbook_pilot/cli.py`, `src/runbook_pilot/rag/store.py`, `.github/workflows/ci.yml`
  - `tests/test_eval_harness.py`
  - `docs/DEVLOG.md`, `docs/PLAN.md`

---

## Фаза Ф6 — FastAPI/SSE, полный CLI, компактный React/Vite/TS Web Demo, Docker Compose и документация (MVP Release, 2026-12-27) — `DONE`

- **Цель фазы (MVP Release):** собрать единый пользовательский и эксплуатационный контур RunbookPilot — FastAPI REST + SSE + смонтированный stateless `/mcp`, полные CLI-команды (`triage`, `approve`, `serve`), компактную инженерную Web Demo консоль (`web/`, React + Vite + TypeScript, EN/RU, 0 AI-slop, строгое соблюдение всех 6 UI-скиллов), однокомандный `docker-compose.yml` (`api` + `web`), а также `README.md`, `README.ru.md` и честный `docs/BENCHMARK_RESULTS.md`.
- **Участники команды:**
  - **Backend Engineer:** реализация `src/runbook_pilot/api/{__init__,app}.py` (8 REST/SSE эндпоинтов + прямой `POST /mcp` без 307-редиректа за `OriginCheckMiddleware` + строгий CORS), расширение `cli.py` (`triage`, `approve`, `serve`), `Dockerfile` (non-root UID 10001), `docker-compose.yml`, `docs/BENCHMARK_RESULTS.md`, `README.md`, `README.ru.md` и исправление всех 3 замечаний ревью.
  - **Frontend Engineer:** сборка `D:\runbook-pilot\web/` (React 19 + Vite 6 + TypeScript strict + `lucide-react`, 0 `dangerouslySetInnerHTML`, чистый React-токенизатор с hover/focus/click cross-highlight для HMAC-токенов `<EMAIL_xxxx>`/`<SECRET_xxxx>` и цитат `[LOG:...]`, 3 вкладки Console/Eval/Audit, EN/RU i18n, 8 пресетов, 7 тумблеров Fault Simulator, SSE с `last_event_id`, HITL Approval Card, `web/Dockerfile` + `web/nginx.conf` с `proxy_buffering off`) и исправление всех 3 замечаний ревью.
  - **QA / Test Engineer:** 6 комплексных интеграционных тестов в `tests/test_api_and_cli.py` (доведено со 137 до 143 passed): все 8 REST/SSE эндпоинтов, `Last-Event-ID` + `?last_event_id=`, cross-restart сохранение `interrupted=True` и SSE-потока из `SqliteSaver`, double-resume `deduplicated`, freeze-window block, прямой `POST /mcp` (`403`/`200`), CLI `triage`→`approve` + `--no-offline-embed`, `docker-compose.yml` валидация + оптимизация прогона `pytest` с `30.07s` до `~25s`.
  - **Tech Lead & Documenter:** полный аудит Backend + Frontend (против всех 6 UI-скиллов — `unslop`, `frontend-design`, `emil-design-eng`, `design-taste-frontend`, `generative_ui`, `web-design-guidelines` — и 5 зафиксированных в Ф1 security/UX-инвариантов), независимый прогон всего MVP-гейта, финализация `DEVLOG.md` и `PLAN.md`.
- **Ключевые архитектурные и дизайн-решения:**
  - **FastAPI + прямой stateless `/mcp` (`api/app.py`):** `telemetry_server.settings.streamable_http_path = "/mcp"` смонтирован за `OriginCheckMiddleware` после FastAPI-роутов, что даёт прямой `POST /mcp` (200/403 без 307 redirect) и корректно проксируется через `web/nginx.conf`.
  - **Дизайн-система Web Demo (`web/src/styles/{tokens,app}.css`):** эстетика «night-shift SRE control room» — матовый графит (`#0f0f10`/`#141415`/`#19191b`/`#232325`), волосяные границы (`#ededed` 8%), 3 роли текста, единственный сдержанный стально-янтарный акцент (`#d49a4a`), кириллическая пара `IBM Plex Sans` + `IBM Plex Mono` (`tabular-nums`), `sentence case`, `lucide-react` stroke `1.5`, кривая `cubic-bezier(0.22, 1, 0.36, 1)`, `:active scale(0.97)`, `prefers-reduced-motion`, нуль градиентов/glow/blob/glassmorphism/emoji/`transition: all`.
  - **Безопасность UI:** `0` использований `dangerouslySetInnerHTML`/`innerHTML` (чистая токенизация в React-узлы в `lib/tokenizer.tsx`), `localStorage` хранит исключительно `runbookpilot.lang`, HITL-карточка требует `override_blueprint` + непустую `reason` при нарушениях Org Blueprints, блокирует кнопки in-flight и явно отображает `"deduplicated"`.
  - **Честные бенчмарки (`docs/BENCHMARK_RESULTS.md`):** опубликованы реально измеренные zero-key цифры (20/20 = 100%, 11/11 hard gates PASS, p95 ~170 ms, матрица Cells A–D с явными дисклеймерами для симуляции bare-моделей и live-слота `GEMINI_API_KEY`, без выдуманных live-USD цифр) и честная таблица ограничений локальных моделей Ollama `<8B` vs `14B–32B`.
  - **Замороженные контракты Ф0 (`schemas.py`, `config.py`)** не изменялись на протяжении всего MVP (`Ф0 → Ф6`).
- **Коммуникация команды и найденные на ревью баги (исправлены и проверены):**
  1. **[HIGH — Backend] Отсутствие `--no-offline-embed` в Typer (`cli.py`):** в `BENCHMARK_RESULTS.md` документирован флаг `--no-offline-embed`, тогда как в `cli.py` был объявлен только `--offline-embed`. Исправлено на `"--offline-embed/--no-offline-embed"` во всех 4 командах (`ingest`, `eval`, `triage`, `serve`).
  2. **[HIGH — Frontend] Кнопки Approve/Reject в read-only режиме (`HitlApprovalCard.tsx`, `App.tsx`):** при `enable_writes=false` бэкенд возвращает рекомендательный `pending_action` при `interrupted=false`, и карточка ранее рендерила активную форму Approve/Reject. Добавлен явный `interrupted: boolean`: форма рендерится строго при `interrupted && !receipt && action`, а в read-only режиме показывается спокойный advisory-блок (EN+RU) без кнопок мутации.
  3. **[MEDIUM — Backend, отмечено QA и Tech Lead] Потеря `interrupted=True` и SSE после рестарта (`graph/builder.py`, `api/app.py`):** добавлен `TriageRunner.get_snapshot_info(thread_id)`, благодаря чему `GET /api/triage/{id}` и `GET /api/triage/{id}/stream` после перезапуска сервера сохраняют `interrupted: true`, `status: "awaiting_approval"`, `hitl_payload` и `hitl_interrupt` + `audit_event` фреймы.
  4. **[MEDIUM — Frontend] Сброс состояния HITL-формы между запусками и `blueprint_notes` (`App.tsx`, `HitlApprovalCard.tsx`):** добавлен `key={threadId ?? "none"}` на `<HitlApprovalCard>` и fallback `hitlPayload?.blueprint_notes`.
  5. **[LOW — Backend & Frontend] Воспроизводимость `as_of` в `replay` и переход по stale-бейджу (`api/app.py`, `DiagnosisPanel.tsx`):** `create_app()` по умолчанию фиксирует `as_of = REFERENCE_UTC.date()` в `replay`-режиме (демо не «протухнет» в 2027), а клик по бейджу устаревшего runbook'а очищает суффикс `: [STALE...` перед переходом к чанку в `EvidenceInspector`.
  6. **[Оптимизация QA] Скорость `pytest`:** предзаполнение `eval_report.json` в `test_api_and_cli.py` сократило полный прогон `pytest` с `30.07s` до **`~25s`** (уверенно внутри NFR `<= 30s`).
- **Результаты прогона финального MVP-гейта Ф6 (`D:\runbook-pilot`, zero-key):**
  - `uv run ruff check src tests evals` — **All checks passed!** (0 ошибок)
  - `uv run mypy src` — **Success: no issues found in 38 source files**
  - `uv run pytest` — **143 passed in 25.35s**
  - `uv run runbookpilot eval --mode replay --offline-embed --output artifacts/eval_report.json` — **PASS (exit `0`, 20/20 = 100.0%, 11/11 hard gates PASS, `p95 = 169.9 ms`, `$0.00`)**
  - `web`: `npx.cmd tsc --noEmit && npm.cmd run build` — **✓ built in 2.68s** (`dist/assets/index-BTKFSAnw.css` 23.98 kB, `dist/assets/index-DVYOBTqK.js` 229.65 kB / 69.63 kB gzip)
- **Созданные и изменённые файлы:**
  - `src/runbook_pilot/api/{__init__,app}.py`
  - `src/runbook_pilot/cli.py`, `src/runbook_pilot/graph/builder.py`, `src/runbook_pilot/mcp_server/middleware.py`
  - `Dockerfile`, `docker-compose.yml`
  - `web/` (`package.json`, `package-lock.json`, `tsconfig.json`, `vite.config.ts`, `index.html`, `Dockerfile`, `nginx.conf`, `.dockerignore`, `src/styles/{tokens,app}.css`, `src/types/api.ts`, `src/i18n/{en,ru,index}.tsx`, `src/lib/{api,tokenizer}.tsx`, `src/components/{TopBar,ControlRail,TimelineAndBudget,DiagnosisPanel,EvidenceInspector,HitlApprovalCard,EvalSnapshotView,AuditView}.tsx`, `src/{App,main}.tsx`)
  - `README.md`, `README.ru.md`, `docs/BENCHMARK_RESULTS.md`
  - `tests/test_api_and_cli.py`
  - `docs/DEVLOG.md`, `docs/PLAN.md`

---

## Фаза Ф7 — Эволюция v0.5 → v1.0 (GitHub Issues/PRs, локальные логи, PR-предложения, Loki/Prometheus, PostgreSQL/pgvector, Slack/Telegram HITL, Bearer/OAuth 2.1, 2026-12-27) — `DONE`

- **Цель фазы (v0.5 → v1.0 Evolution):** расширить RunbookPilot без нарушения zero-key CI и 8 инвариантов — добавить реальные read-only v0.5 коннекторы (`GitHubConnector`, `LocalLogConnector`), два новых MCP-инструмента (`search_github_context`, `read_local_log_file`) строго по `.claude/skills/add-mcp-tool/SKILL.md`, поток черновиков `propose_runbook_pr` + `/api/proposals` (с гарантией Anti-Memory-Poisoning), 2 новых eval-сценария (итого 22 в `golden_v1.yaml`) по `.claude/skills/add-eval-scenario/SKILL.md`, 4-ю вкладку Web UI `Connectors & PRs` и опциональные v1.0 prod-профили (`LokiConnector`, `PrometheusConnector`, `PostgresRunbookStore`, `SlackApprovalAdapter`, `TelegramApprovalAdapter`, `BearerAuthMiddleware`).
- **Участники команды:**
  - **Backend Engineer:** реализация `src/runbook_pilot/connectors/{__init__,github,local_logs,observability,notifications}.py`, `src/runbook_pilot/rag/pg_store.py`, `src/runbook_pilot/security/auth.py`, регистрация `read_local_log_file` & `search_github_context` в `ToolPolicyRegistry` (`READ_ONLY_TOOLS` = 8 инструментов), `TelemetryRuntime`, `create_telemetry_server()`, добавление 5 REST-эндпоинтов в `api/app.py`, 3 CLI-команд (`local-logs`, `github-context`, `propose-runbook`), 2 новых EN-сценариев в `evals/datasets/golden_v1.yaml` (22 всего), демо-логов `data/local_logs/{checkout_api_sample.jsonl,payments_ru_sample.log}`, обновление `docs/BENCHMARK_RESULTS.md`, `README.md`, `README.ru.md` и исправление всех 7 замечаний ревью/QA.
  - **Frontend Engineer:** разработка 4-й вкладки `Connectors & PRs` / `Коннекторы и PR` (`web/src/components/ConnectorsView.tsx`, roving-tabindex навигация в `TopBar.tsx`, EN/RU паритет, чистый `TokenizedText` без `dangerouslySetInnerHTML`, строгая проверка `https:` в `getSafeHttpsUrl` с блокировкой `javascript:` URL из ненадёжных GitHub-ответов, отображение `ToolEnvelope.warnings` включая XPIA-предупреждения, форма черновиков PR с бейджем `auto_indexed: false`) и 2 точечные полировки по ревью.
  - **QA / Test Engineer:** 10 новых тестов в `tests/test_connectors_v05.py` (6 тестов, включая оба MCP-транспорта `stdio` и stateless `Streamable HTTP`, Anti-Memory-Poisoning, traversal/symlink-блокировки, CLI/API) и `tests/test_prod_profiles_v10.py` (4 теста на SSRF Loki/Prometheus, HMAC Slack/Telegram, `PostgresRunbookStore` DDL/RRF без `psycopg`, `BearerAuthMiddleware`), поимка критичного fail-open бага в `config.py` и полный прогон Ф7-гейта (`153 passed`).
  - **Tech Lead & Documenter:** архитектурный, security- и skills-аудит Backend + Frontend + QA против `CLAUDE.md`, `.claude/skills/add-mcp-tool/SKILL.md`, `.claude/skills/add-eval-scenario/SKILL.md` и всех 6 UI-скиллов, независимый прогон всего Ф7-гейта, финализация `DEVLOG.md` и `PLAN.md`.
- **Ключевые архитектурные и security-решения:**
  - **Strict Skills Compliance:** оба новых read-only MCP-инструмента (`read_local_log_file`, `search_github_context`) зарегистрированы в локальном `ToolPolicyRegistry`, возвращают `ToolEnvelope[T]`, проходят через единый `MCPToolMiddleware` (redaction + XPIA-детекция + payload byte cap + audit), подключены к `FaultSimulator` и протестированы на `stdio` и stateless `Streamable HTTP`.
  - **Anti-Memory-Poisoning:** `POST /api/proposals`, `runbookpilot propose-runbook` и `propose_runbook_pr` сохраняют предварительно отредактированные черновики строго в `data/runbook_proposals/`, возвращают `auto_indexed: false` и никогда не модифицируют `data/runbooks/` или индекс `SQLiteRunbookStore`.
  - **Zero-Bloat v1.0 Prod Profiles:** `PostgresRunbookStore` использует ленивый `importlib.import_module("psycopg")` со статическим параметризованным `RRF_SEARCH_SQL` (`pgvector` + `tsvector` + `FULL OUTER JOIN`); `LokiConnector` и `PrometheusConnector` строго проверяют URL через `SSRFGuard` с `follow_redirects=False`; `SlackApprovalAdapter` (`v0=HMAC-SHA256`, replay window `<= 300s`), `TelegramApprovalAdapter` и `BearerAuthMiddleware` (RFC 6750 `WWW-Authenticate` + scopes) используют `hmac.compare_digest` и не логируют сырые секреты.
  - **Замороженный контракт Ф0 (`schemas.py`)** остался полностью нетронутым на протяжении всех фаз `Ф0 → Ф7`; расширения `config.py` — исключительно опциональные zero-key поля.
- **Коммуникация команды и найденные на ревью/QA баги (исправлены и проверены):**
  1. **[CRITICAL — QA Catch, Backend] Fail-open `Settings(mcp_bearer_token=...)` (`config.py`):** избыточные `validation_alias="RUNBOOKPILOT_MCP_BEARER_TOKEN"` / `"RUNBOOKPILOT_POSTGRES_DSN"` при `extra="ignore"` без `populate_by_name=True` тихо отбрасывали переданный в конструктор `Settings(mcp_bearer_token=...)` в `None`, из-за чего `/mcp` возвращал `200` вместо `401`. Удалены избыточные алиасы и добавлен `populate_by_name=True` в `SettingsConfigDict` (проверены оба пути: kwargs и env-переменные).
  2. **[HIGH — Tech Lead, Backend] Отсутствие `BearerAuthMiddleware` в standalone CLI `mcp --transport http` (`cli.py`):** `api/app.py` оборачивал `/mcp` в `BearerAuthMiddleware`, а `runbookpilot mcp --transport http` — только в `OriginCheckMiddleware`. Добавлена аналогичная обёртка `BearerAuthMiddleware` внутри `OriginCheckMiddleware`.
  3. **[HIGH — Tech Lead, Backend] Контрактный конфликт `GET /api/connectors/github` (`api/app.py`, `telemetry_server.py`):** пустой `query` по умолчанию из `ConnectorsView.tsx` вызывал HTTP `422` (`min_length=1`). Параметр `query` сделан опциональным (`default=""`), с безопасным делегированием на `list_recent_prs(repo, state="all", limit=limit)`.
  4. **[MEDIUM — Tech Lead, Backend] Пропущенный ключ `"items"` в `_TRUNCABLE_LIST_KEYS` (`mcp_server/middleware.py`):** добавлен `"items"`, чтобы `search_github_context` корректно усекал список при превышении `max_tool_payload_bytes`, а не сбрасывал `data=None`.
  5. **[MEDIUM — Tech Lead, Backend] Fail-closed парсинг `override_blueprint` (`connectors/notifications.py`):** `bool(payload.get("override_blueprint", False))` в Slack/Telegram-адаптерах заменён на строгую проверку `payload.get("override_blueprint") is True` (строки `"false"`/`"true"` больше не обходят Org Blueprints).
  6. **[LOW — Tech Lead, Backend] Пост-резолв проверка расширения в `LocalLogConnector.list_files()` и невалидный JSON/NaN в `observability.py`:** добавлена проверка `resolved.suffix.lower() in _ALLOWED_SUFFIXES` после `entry.resolve()`, а также перехват `ValueError` на `response.json()` и фильтрация нечисловых/`NaN`/`inf` значений Prometheus.
  7. **[LOW — Tech Lead, Frontend & Docs] Полировка `ConnectorsView.tsx` и синхронизация счётчика сценариев в `README*.md`:** бейдж рендерит ``auto_indexed: {String(autoIndexed)}``, добавлены `logQueryRef` (сохраняет фильтр при Refresh) и монотонный `logReqIdRef` (защита от гонок при быстром переключении файлов); в `README.md` и `README.ru.md` обновлено число сценариев (`20` → `22`) и добавлено упоминание вкладки `Connectors & PRs`.
- **Результаты прогона финального гейта Ф7 (`D:\runbook-pilot`, zero-key):**
  - `uv run ruff check src tests evals` — **All checks passed!** (0 ошибок)
  - `uv run mypy src` — **Success: no issues found in 45 source files**
  - `uv run pytest` — **153 passed** (`29.62s` в чистом прогоне QA / `30.49s` в параллельном прогоне с Vite-сборкой)
  - `uv run runbookpilot eval --mode replay --offline-embed --output artifacts/eval_report.json` — **PASS (exit `0`, 22/22 = 100.0%, 11/11 hard gates PASS, `p95 = 209.3 ms`, `$0.00`)**
  - `web`: `npx.cmd tsc --noEmit && npm.cmd run build` — **✓ built in 2.82s** (`dist/assets/index-BAP9UxaK.css` 24.49 kB / 4.58 kB gzip, `dist/assets/index-D_Rf0KAq.js` 257.34 kB / 75.62 kB gzip)
- **Созданные и изменённые файлы:**
  - `src/runbook_pilot/connectors/{__init__,github,local_logs,observability,notifications}.py`
  - `src/runbook_pilot/rag/{__init__,pg_store}.py`
  - `src/runbook_pilot/security/{__init__,auth,policy}.py`
  - `src/runbook_pilot/mcp_server/{middleware,telemetry_server}.py`
  - `src/runbook_pilot/{api/app,cli,config}.py`
  - `src/runbook_pilot/evals/{models,harnesses/runbook_pilot_runner}.py`, `evals/datasets/golden_v1.yaml`
  - `data/local_logs/{checkout_api_sample.jsonl,payments_ru_sample.log}`
  - `web/src/{App.tsx,components/TopBar.tsx,components/ConnectorsView.tsx,types/api.ts,lib/api.ts,i18n/en.ts,i18n/ru.ts,styles/app.css}`
  - `tests/test_connectors_v05.py`, `tests/test_prod_profiles_v10.py`
  - `README.md`, `README.ru.md`, `docs/BENCHMARK_RESULTS.md`, `docs/DEVLOG.md`, `docs/PLAN.md`

---

**Итог дорожной карты (`Ф0 → Ф7`):** все фазы завершены (`done`), все 8 инженерных инвариантов и 11 hard-гейтов CI Eval Harness зелёные в zero-key режиме.
