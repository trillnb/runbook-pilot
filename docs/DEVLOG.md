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

## Фаза Ф2 — Гибридный RAG (SQLite FTS5 + `sqlite-vec` + RRF) + свежесть runbook'ов — `NEXT`

*(Заполняется Tech Lead по ходу выполнения Ф2 и последующих фаз.)*
