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

## Фаза Ф1 — Безопасность (PII/Secret Redaction), политики, Audit/Idempotency Store и EN+RU данные — `NEXT`

*(Заполняется Tech Lead по ходу выполнения Ф1 и последующих фаз.)*
