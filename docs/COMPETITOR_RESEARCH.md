# Исследование рынка и конкурентов: AI Incident Triage / AI SRE / L2 Support & Runbook Automation

> **Проект:** RunbookPilot  
> **Дата среза данных:** декабрь 2026 г.  
> **Методология и строгость фактов:** все даты сделок M&A, цены, номера GitHub Issues, метрики бенчмарков и ссылки взяты исключительно из проверенных ответов веб-поиска (официальная документация, GitHub, пресс-релизы, Reddit, Hacker News, Gartner/G2, академические и независимые бенчмарки). Там, где данные расходятся между источниками, закрыты за quote-only контрактом или не подтверждены напрямую, это явно помечено статусами **`[не подтверждено]`**, **`[расхождение источников]`** или **`[ограничение проверки]`**.

---

## 0. Ключевой вывод на одну страницу

К декабрю 2026 года ниша **AI SRE / Incident Triage** прошла пик хайпа вокруг «полностью автономных AI-инженеров» и вошла в фазу жёсткого прагматизма и M&A-консолидации:

1. **Консолидация съедает независимые OSS и mid-market продукты:** Shoreline закрыта после поглощения NVIDIA; Keep и Deductive AI куплены Elastic; FireHydrant и Robusta (создатель HolmesGPT) куплены Freshworks; Grafana OnCall OSS архивирован (24 марта 2026), а Sift выводится из эксплуатации (EOL 30 июня 2027).
2. **Рынок разорван на два полюса:**
   - **Enterprise quote-only** ($50k–$230k+/год): Resolve AI ($1.5B), Traversal ($1B), BigPanda ($231,840/yr на AWS Marketplace), Komodor Enterprise, PagerDuty Ultimate.
   - **Вендор-привязанные AI-фичи** с credit/active-second биллингом: Datadog Bits AI, Dynatrace Intelligence, Grafana Assistant (урезанный в `ossMode: true`), AWS DevOps Agent, Azure SRE Agent.
3. **Консенсус практикующих инженеров:** *read-only диагностика — да; авто-ремедиация в проде — нет (человек жмёт кнопку).* Главные причины провалов пилотов — не «слабая LLM», а **memory poisoning**, протухшие runbook'и, галлюцинированные утверждения без ссылок на логи, утечки PII/секретов, взрывы стоимости (**bill shock**) и отсутствие воспроизводимых CI evals.
4. **Прямая возможность для RunbookPilot:** ни один компактный вендор-нейтральный OSS-проект сегодня не объединяет в одном проверяемом стеке **MCP Security Gateway (read-only default + HITL Write Proxy)** + **LangGraph оркестрацию с детерминированным pre-check и bounded recovery** + **гибридный runbook-RAG с контролем свежести и пост-валидацией цитат** + **format-preserving PII/secret redaction** + **локальный воспроизводимый CI Eval Harness (models vs harnesses)**.

---

## 1. Волна M&A и консолидации рынка (2024–2026)

| Дата | Покупатель | Цель | Сумма / статус | Стратегический смысл |
|---|---|---|---|---|
| **Июнь 2024** | **NVIDIA** | **Shoreline.io** | ~$100 млн (по сообщениям СМИ) | Технология поглощена внутрь NVIDIA; самостоятельный продукт закрыт (`shoreline.io` и `docs.shoreline.io` редиректят на `nvidia.com`, Terraform-провайдер архивирован) |
| **Май 2025** (7 мая анонс / 21 мая закрытие) | **Elastic** | **Keep** (`keephq/keep`) | Не раскрыта | Встраивание alert correlation и workflow-as-code в Elastic Observability; MIT-репо сохранён |
| **Январь 2026** | **Freshworks** | **FireHydrant** | **$88,7 млн cash** (вкл. ~$4,3 млн cash компании) | Поглощение в Freshservice (ITSM/ITOM) для конкуренции с ServiceNow |
| **Август 2026** (закрытие 24 авг. 2026) | **Elastic** | **Deductive AI** | До **$85 млн** | Усиление Elastic Observability агентными RCA-расследованиями |
| **Октябрь 2026** | **Freshworks** | **Robusta Dev Ltd.** (создатель HolmesGPT) | Не раскрыта | Интеграция AI incident intelligence в Freshservice + FireHydrant; сам **HolmesGPT** остаётся независимым **CNCF Sandbox** (с 8 окт. 2025) |

**Одновременно в 2026 году:**
- **AWS DevOps / Ops Agent** вышел в GA **31 марта 2026 г.**
- **Azure SRE Agent** вышел в GA **10 марта 2026 г.**
- **Grafana OnCall OSS** перешёл в maintenance в марте 2025 г. и **архивирован 24 марта 2026 г.** (Grafana Cloud Connections отключены); **Sift** выводится (остановка API — 1 апреля 2027 г., EOL — 30 июня 2027 г.).

Источники: [Elastic + Keep](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGS54jnICpEAI01o54bCzEqz4Xyf8jL3pX3P6jaYW82AdQcXRPiXOIPSQIJ01QVD2P9pgoiNZC9AAYbFIKa6ik2hof5i5wFsg-A_pj0Myfw9uUaw-lynz9AG_dS4qCRKJlxwlzcJlKPc2YaoelNeoVtsSAdCRAhjKM0-HGO) · [Elastic + Deductive AI](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEmgQGQGfjUb5xXbr3mwXvDcNMTNz8ngX8pIj-7cyKNaqK-MhcYXp6JUssae9uNiDDfZVY3sJ2S-sJg4k2RK_DDsM0Jv0IxLm4mSOT_NS1ZDZ13otKovbYkip8no_h-wScdEcfdqj9qYLJaEeT_tCyTnTOYswY0E2R9yPFPmCYgyWndcKeTYLkGB6_1B6wsADvOaSv6QqKkjl8O1Stw11hsacT06IhL5wIr0Q==) · [Freshworks + FireHydrant (пресс-релиз)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGtd6Hj09hOHSjMQ4AZpJFOPZWd4oSfeAU-7rSuBiEfasDcs4KTzX3rsybw0ka6sC1hkrxHaWHtwaVVZV3DEKZmt1H-MCPIOrchLHJnSAQuR32CMD9Rjtuys0sFV1Ksl6Aotf80WkqTMFW1nfyVzD_NJOAOZz8S6i1WCkXbtWMDO1U2ZC7ZxqDOB0=) · [Freshworks + FireHydrant (детали сделки)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQH63DL0LNB0okrH5Nm-k8r9jqDS4cyP_HMjUPQq0iJmiSy2yIv-lQbNk3LrKhVv-QUt-s082IwKjDRdfpvKCU4Ohxk41QD_XUpb4ZudjIUsuKjCCRvZ-QcD_Csqk0W3b4iJSvBoByUBCV29qek1HQ-cYEDz5ksdNW-f06TIBcc=) · [Freshworks + Robusta](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHDgPVNswH_LrFhZvQ_Gsoi1btGlxf5p6iaX9K-aBdAKQShjWFrMhhHjSMI5RuyOyNob81zkPxRJdj3XTIPeMnWhguRxP23klvo5x71lFLtgvSm8jnsYH-BRpjlf1MqjoSzFx_5oYCTVMsUGSjOoaPcdY5eX6vNmBVbzvm5zp6jIFnWTnHH2g==) · [NVIDIA + Shoreline](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEbaRZm6lJv0nfXmeUqvy_KwShE67sxmGdg2ERZDFrjHhWxl44J2JLbAIUrM6nEWxJowtlOIybTODBoXbToZvqMBw2m2G9TYoPo56DgiVGO3aKdDCa88u5Dx8iT3GQKxULWGi2Yxc6KMCIV_irehumU1GJRqr6mobq8bcfZsFyYPPFUpN5osLawXlXZ2FN9XK8WWZNXdtgiT0zHDFuZjGQN) · [Shoreline redirect / archived TF](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGZ-GirGXva7sjT963yxdRLAf9Bf_Y6Pk0heasHIEBEtoiEz2qclKgTgomSD8e_Za6d0fCCSvyBONNX2ZndND4kiVs-dTJn-P7m8u0G4CPnYqyhJZaoards5hoO4eMEy0jsUYXUnUCS2o3yXDjIkNGqvPLALug=).

---

## 2. Open-source конкуренты и смежные проекты

### 2.1. Сводная матрица OSS-ландшафта

| Проект | Репозиторий | Лицензия / статус | GitHub Stars (индекс 2025–2026)* | Основная роль | MCP | Local LLM / Ollama | Runbooks | Публичные Evals |
|---|---|---|---|---|---|---|---|---|
| **HolmesGPT** | `HolmesGPT/holmesgpt` | Apache 2.0, **CNCF Sandbox** (8 окт. 2025); Robusta куплена Freshworks | ~3.7k–4.2k+ `[расхождение срезов]` | AI SRE агент расследований (ReAct) | Да (клиент + opt-in K8s Remediation MCP) | Да (LiteLLM), **Ollama экспериментальна** | Да (YAML/MD + web fetch) | **Да (Braintrust + GH Actions + local script)** |
| **Keep** | `keephq/keep` | MIT; **куплен Elastic (май 2025)** | ~13k+ (1.5k+ forks) | AIOps, дедупликация алертов, YAML workflows | **Нет нативного in-tree** (запрос `#6618`) | N/A (AI correlation в EE) | YAML workflows | `[не подтверждено]` |
| **Onyx** (ex Danswer) | `onyx-dot-app/onyx` | Open-core (MIT CE / EE) | ~34k | Корпоративный Hybrid RAG search (НЕ live-RCA) | **Да (Server Streamable HTTP + OAuth + Client)** | Да (Ollama и др.) | RAG по wiki/Slack/GitHub | `[не подтверждено]` |
| **K8sGPT** | `k8sgpt-ai/k8sgpt` | Apache 2.0, CNCF Sandbox | ~4k+ / **8k+** `[расхождение]` | Статический сканер K8s-объектов | **Да (`k8sgpt serve --mcp`)** | Да (Ollama/LocalAI; `<8B` слабо) | Нет | Ограниченно (`aurora-lab`) |
| **SkyPilot** | `skypilot-org/skypilot` | Apache 2.0 | ~11k | **НЕ AI SRE!** Оркестрация GPU/AI-кластеров | Не относится к триажу | Запуск vLLM/training | Task YAML | Нет |
| **Coroot** | `coroot/coroot` | Apache 2.0 core + EE ($1/vCPU/mo Standard) | >8.1k | eBPF observability + ML/graph RCA + LLM | `[не подтверждено]` | `[не подтверждено]` (AI RCA в EE) | Нет (автоинспекции) | Нет публичного harness |
| **Robusta** | `robusta-dev/robusta` | MIT; **куплена Freshworks (окт. 2026)** | ~3.1k–3.2k | Rule-based K8s/Prom alert enrichment | Через HolmesGPT | Через HolmesGPT | Rule-based YAML | Через HolmesGPT |
| **Runme** | `runmedev/runme` | Apache 2.0, **CNCF Sandbox** (21 янв. 2025) | ~2.2k+ | Исполняемые Markdown-runbook'и (notebooks) | `[не подтверждено]` | N/A | **Ядро** (CI через `runme-action`) | CI-валидация команд |
| **Aurora** | `Arvo-AI/aurora` | Apache 2.0 | ~500 | Multi-cloud/K8s AI SRE на **LangGraph** | `[не подтверждено]` | `[не подтверждено]` | Частично | **Да (`aurora-lab`)** |
| **IncidentFox** | `incidentfox/incidentfox` (YC W26) | Apache 2.0 | ~652 | Dual-runtime AI On-Call в **gVisor** | `[не подтверждено]` | BYO-LLM / on-prem / air-gap | RAPTOR KB + KG | `[не подтверждено]` |
| **DrDroid** | `DrDroidLab/PlayBooks` (+ `hindsight`) | MIT | ~465+ (`PlayBooks`) | Notebook runbooks + Git-память по MCP | **Да** (`monitoring-mcp-servers`, `hindsight`) | `[не подтверждено]` | **Да (PlayBooks)** | `[не подтверждено]` |
| **OpsMate** | `opsmate-ai/opsmate` | MIT | ~122 | CLI SRE copilot (Local/Docker/K8s/VM) | В roadmap / Issues | `[не подтверждено]` | Частично | `[не подтверждено]` |
| **kagent** | `kagent-dev/kagent` | CNCF Sandbox | `[не подтверждено]` | K8s-native control plane для агентов и `kmcp` | **Да (`/mcp` Streamable HTTP)** | Да | Не фокус | Нет |
| **kubectl-ai** | `GoogleCloudPlatform/kubectl-ai` | Open Source | ~7.5k+ | CLI-ассистент `kubectl` | **Да (`--mcp-server` / `--external-tools`)** | Да | Нет | Нет |
| **RunbookAI** | `Runbook-Agent/RunbookAI` | Open Source | `[не подтверждено]` | Hypothesis-driven CLI-агент с HITL | `[не подтверждено]` | `[не подтверждено]` | **Да (MD runbooks)** | Демо-сценарии |

*\*Прямой опрос GitHub REST API не выполнялся; значения звёзд приведены по поисковым индексам 2025–2026 гг. (погрешность ±10–20%).*

### 2.2. Детальный разбор ключевых OSS-ориентиров

#### HolmesGPT (`https://github.com/HolmesGPT/holmesgpt`) — главный прямой OSS-эталон
- **Что перенять:**
  - Цикл **ReAct** + **read-only по умолчанию**; CLI, HTTP-сервер и Helm/Operator.
  - Разделение read-only инструментов и вынесенного **opt-in Kubernetes Remediation MCP** (`allowedCommands`, межподовой токен, `approval_required_tools`).
  - Ограничение памяти/ресурсов subprocess через **`ulimit -v`** (`TOOL_MEMORY_LIMIT_MB`) с подсказкой агенту сузить запрос вместо OOM.
  - Защита веб-фетча `Internet` от **SSRF / indirect prompt injection** (запрет `file://`, `ftp://`, loopback и `169.254.169.254`; allowlist `allowed_hosts` для фоновых вызовов).
  - **Лучший публичный OSS CI Eval Harness:** интеграция с **Braintrust** (`braintrustdata/eval-action` в GitHub Actions на PR + еженедельные прогоны), локальный скрипт `run_benchmarks_local.py` (поддерживает `--no-braintrust` без ключа) и YAML-фикстуры категорий `easy`/`medium`/`hard`/`regression`/`benchmark`.
- **Слабости и реальные Issues:**
  - Парсинг относительного времени (`"now"`, `-7d`) ломает отдельные бэкенды; кастомные OpenAI-совместимые endpoints (например, NVIDIA NIM) некорректно вызывают инструменты или дают преждевременный ответ без tool calls.
  - Мульти-инстанс toolsets иногда теряют инструкции из промпта; проблемы с context compaction и зацикливанием вызовов.
  - **Ollama официально помечена как экспериментальная** из-за нестабильного tool calling локальных моделей (в доках рекомендуют сперва проверять на Claude/OpenAI).
  - Полноценный NER PII-движок класса Presidio и контроль устаревания runbook'ов из коробки `[не подтверждено]`.
  - Пост-M&A риск перераспределения фокуса команды Robusta в Freshservice.
- Источники: [CNCF Sandbox](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQG5qfUG6_Wh7j_p9gr3eV6NjdFP0nLwKji1YInKI62Uk2ta8h7fEc8nDaHcJSoCP6BErSBsMrsJaSkf_wW45yRFrss1DdyrKOH0bqv-A0vYWv4qzMb3kr_w9MFO7C4=) · [HolmesGPT Evals docs](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFtgAu5IyQYpPWOb96GgcgJDKACDevSRmYgh6liya0RTxz4KnS4DmIquh0LcaTG_qsfXQoeLvYY3hlgCC10kNwxN7ggL5SW2OY6oSS1vxY52Kfolcvu0wyc9WFgCqo4-YXPUHMC0kAe0QQzKl1V3t14ITQEumA=) · [`run_benchmarks_local.py`](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFBcP0GpJV3B9M392FUPfNxm070maHrrfYEe18sBodjkeW4ucnisIzg9OOKjFD4dFczFTfLZENOv4lo3jYROAzs-8ta8_U--TdPSZEkhyXZVhps4mY3f36McjxSc0eShntE_NnFiP_Hh1RcVdJNonQFmRiDxKjQhFsCcObrDIslQ==) · [Ollama docs](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF19SzVy54j-sWVY1Me1aOq0pnWLY03SoXl8lojUlNRvRpN5aFoEMvrC-vxylUURr3XvGMfKSXqCwZ963bE2vuy8OG0lE7602yrTj30BemkeBmZR80Te6PTko_reh4N7d1pFBfiZCkAPjI=) · [SSRF / Internet toolset](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFeaZ5i9HOGqyDTSKAF6gcETXzAHmn2E2A9JrpcBidZFyfBy2_6yanzRXAUFseLHaEGZkIryLqaNE7h1YyuDhhr8nnDTas4svDm_QvI0CCQKLu3TPUIV27Z6KkMjvf0D1vRwVsdep6gmKI5ttYq5y9wEFLhtxT4SMBp) · [`ulimit -v` docs](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHPSfgmZwqiQWIaF1QD5tjtbds0zRyUerrHJBlfgHuznE9i4Yqh9dLuApLXP3knkB37LEWkDe8g5rQUSFkYuVvqtmdFjqHGl9bRAzBT6xyaJGgwtC3HyFWqcqsZ_xOGsA790rZsxvBA5Zb9rsH8Bo44OzndDic=).

#### Keep (`https://github.com/keephq/keep`)
- **Роль:** AIOps-агрегатор, дедупликация алертов (110+ провайдеров) и YAML workflows-as-code. Релизы идут (до `v0.55.0`), но после сделки с Elastic в комьюнити открыта дискуссия `#5452` о будущем проекта.
- **Проблемы:** нет нативного in-tree MCP-сервера (`#6618`); AI Correlation закрыта за enterprise; баги CEL-выражений (`#6694`), topology processor FK violations (`#5463`/`#6702`), удержание DB-сессий в `process_event` (`#7054`/`#7056`) и рассинхрон статусов `resolved`/`firing`.
- Источники: [Keep MCP #6618](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQETpQkX7UI6ieM7Tw85Mai9_hbvcMUUvSZRJHC4yc_iLi6zgrbknN6W4oOaDn8J6Ys6KcFXjPQLi9SyKQirF6FSENh9let7hKeJ24jKvx-_hXuDE_B-wmP1TH1vUmqEBr0=) · [Keep correlation/DB bugs](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQG4PkcVLgr1S6tmysn1eU0LB_M-FPO2XOmTTkhU5NGT_dRrCYCawRAIlJMF1SqEgv1QvEIHLJhLyE9T4aitW5kaKvKfLsVWvolCJulin4VKh9Fih80QUctKx0TL).

#### Onyx / ex Danswer (`https://github.com/onyx-dot-app/onyx`)
- **Роль:** корпоративный Hybrid RAG (BM25 + dense vectors) и двусторонний MCP (Server Streamable HTTP + OAuth + Client). **Не предназначен для live-триажа логов, метрик и безопасных мутаций.**
- **Поучительные грабли для RunbookPilot:**
  - *Silent RAG failures* (данные есть в Vespa, а чат возвращает ошибку поиска или пустое подтверждение).
  - *Context overflow* от больших RAG/MCP ответов.
  - **Галлюцинация индексов цитат:** LLM ставит `[5, 7]` при наличии только `[1–4]`!
  - *Stale cleanup bugs:* таймаут молча дропает удаление протухших документов и помечает индекс как `is_up_to_date = True`.
  - Тяжёлый self-hosted footprint (Postgres + Vespa + workers).
- Источники: [Onyx MCP docs](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHiAD3ybjbLiDygCCu0iV7uEr7frzuJcAVk3UHG2ls2pCigAX_rHklGduwOw_OnofnMVKpxbq8n5vIf6iFUG5Qo7weM9UpIorZmw5Qwl8Y2M1B5e_znfHcnfeVebzf89n6lugnGOQN-Os_YFxzc) · [Onyx metadata/pruning bugs](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFJo_GWA6rlLZITQvRTjuhy4S-Cop4TjkudVNv6Q2bZt7BjtcH6Y6Jxd8gZ7y8m9bBMQTl2qkVSlx0m9QuS2LTl9Q-wpU1c-Ko31_VFYm56cgnRW_s6sTBHvtnWq-Gkrrk=).

#### K8sGPT (`https://github.com/k8sgpt-ai/k8sgpt`)
- **Роль:** детерминированный сканер K8s-объектов + LLM-переводчик; флаг `--anonymize` и `k8sgpt serve --mcp`.
- **Ограничения:** узко под K8s, не видит прикладные баги и логи за пределами правил; **модели `<8B` в Ollama галлюцинируют нелепые фиксы** (например, правку `package.json` для `ImagePullBackOff`).

#### SkyPilot (`https://github.com/skypilot-org/skypilot`) — честная проверка
- **SkyPilot НЕ является инструментом AI SRE / Incident Triage / Runbook Automation.** Это ~11k★ Apache 2.0 фреймворк для **мультиоблачной оркестрации GPU и AI-вычислений** (обучение, fine-tuning, запуск vLLM/инференса на spot GPU). Путают из-за слов «Pilot + AI + infra» и пересечения аудитории платформенных команд.

#### Другие заметные OSS-игроки 2025–2026
- **Aurora + `aurora-lab`** (`Arvo-AI/aurora`): AI SRE на **LangGraph** + открытый fault-injection полигон K8s (self-reported результат 34/38, 4 частично).
- **IncidentFox** (`incidentfox/incidentfox`, YC W26): dual-runtime (OpenAI SDK + Claude SDK) внутри **gVisor**-песочницы, RAPTOR-иерархия для длинных runbook'ов, поддержка air-gapped.
- **Coroot** (`coroot/coroot`): eBPF observability; **сильная идея — детерминированный ML/graph traversal *до* LLM** (резко экономит токены и снижает галлюцинации), но сам AI RCA закрыт в Enterprise ($1/vCPU/mo Standard). См. [Coroot](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGoaDKclSHIYmljDadxYQ6rrsAv652Fm5n4H1rrwIEzoCE86AInwiOOuH799xDGz965R98EuIJBeaoNSrCUYMIVjkZl-LAKALBs072qN_m1AFCf7c5sWFj17A==).
- **Runme** (`runmedev/runme`, CNCF Sandbox): исполняемые stateful Markdown runbook'и + CI-прогон (`runme-action`) против doc bitrot. См. [Runme CNCF](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGOUdwcZsoLfDxUGlvrJ6-n_SLHNdINfnaULdgPUrTQiw5UEyq64iahdCx2WlIhUCNSv54jNkdbNnYlZ7U1mh1kn-8ychC2402nFTMBC0rq_lWt3P0e45YSQi5K40AsLIFA4BA=).
- **DrDroid / Doctor Droid** (`PlayBooks` + `monitoring-mcp-servers` + **`hindsight`**): self-hosted **Git-backed операционная память**, отдающая *проверенные человеком* runbook'и и уроки инцидентов по MCP (прямой ответ на memory poisoning!). См. [DrDroid hindsight](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF7f0JnLZMJS4G2glV_XDjGyU0waIEMrVoo6cC2BKtUTd6uPQJHWD4UymHLavSu3O_BAV11fzzkSe6gKuGd75NS2nacYo9yQafgV8pNWof3whU85qOIXunw8VNOEY3OIR-eF8z_ww==).

---

## 3. Коммерческие конкуренты (стартапы, инкумбенты и гиперскейлеры)

| Продукт | Позиционирование / ICP | Цены (публичные данные 2025–2026) | Интеграции / деплой | Плюсы | Минусы / ограничения |
|---|---|---|---|---|---|
| **incident.io** | Chat-native IM + On-Call + AI SRE (*Nexus*); scaleups / mid-market | Basic $0; Team $15–19/u; Pro $25/u + On-Call (+$10/+$20) → **~$45/u/mo**; AI SRE add-on | Slack, Teams, GitHub, telemetry; SaaS | Прозрачность цен, Slack UX, AI Scribe, draft PRs | Seat creep (viewer становится платным); привязка к Slack/Teams |
| **Rootly** | Chat-native IM + On-Call + AI SRE | **IR $20/u/mo + On-Call $20/u/mo**; **AI SRE — quote-only**; нет free tier | Slack/Teams, GitHub, **GA MCP server** | **Честный fallback `Inconclusive`**, human Confirm, цитаты и confidence tiers | Нет self-serve цены для AI SRE; enterprise-функции (SCIM/audit) в старших планах |
| **PagerDuty** (AIOps / Advance) | Enterprise incident platform | Starter **~$2,800/yr**, Essential **~$12k/yr**, Plus/Ultimate **$48k+/yr** (истор. add-ons: AIOps ~$699–799/mo+, Advance ~$415/mo+) | 700+ интеграций, ITSM; SaaS | Надёжность alerting в enterprise | Жёсткая критика цен, metered caps на Signal Events / AI Actions при штормах |
| **Datadog Bits AI** (Bits Investigation) | Встроенный AI SRE для клиентов Datadog | **AI Credits**: ~$500/mo (500 кр., annual) / $600 (monthly) / **$1.30 on-demand**. Средняя цена расследования: **$25 (дек. 2025) → ~$2.50 (конец 2026)** `[кр./запуск: 2.5–4 vs ~6.5]` | Нативно APM/logs/DBM/RUM/OTel | Сквозная корреляция на чистом OTel; Guardrails + RBAC inheritance; падение цены в 10× и времени 11m → 2m | Жёсткий lock-in в Datadog, **bill shock**, **HTTP 429 hard stop** при 0 кредитов, ежемесячное сгорание |
| **Grafana Assistant** (+ IRM / Sift / OnCall) | AI SRE для Grafana Cloud | IRM **~$20/active u/mo**; Assistant **~$20/active AI u/mo + ~$2/1M extra tokens** | Prom/Loki/Tempo, **Cloud MCP (OAuth 2.1)** | Тесная связка с OSS-экосистемой Grafana | **OnCall OSS архивирован (24.03.2026)**, Sift EOL (30.06.2027); **`ossMode: true` лишён Investigations, памяти, Watchers, Slack и Cloud MCP** |
| **Resolve AI** | Автономный AI Prod Engineer; Fortune 500 | **Quote-only Enterprise** (оценка **$1.5B**, >$190M инвестиций, ext. $40M от DST Global & Salesforce Ventures) | 40+ интеграций; SaaS или single-tenant / in-VPC Satellite; SOC 2 Type II | Параллельные гипотезы + reviewer-агент, gated writes; клиенты Coinbase, Salesforce, DoorDash, MongoDB | Недоступно SMB/mid-market; долгий онбординг; скепсис рынка к «$1.5B хайпу» |
| **Cleric** | Независимый AI SRE; mid-market | **$0.50/кр., безлимит мест**: Team **$700/mo** (1,400), Pro **$1,500/mo** (3,000), Scale **$3,000/mo** (6,000). RCA = **$5**, change check = **$1** | Datadog, Grafana, Sentry, K8s, GitHub, **MCP server**; SOC 2 | Лучшая прозрачность цен; 14-дневный трекинг регрессий; read-only + PRs | Закрытый SaaS; при нуле кредитов пауза; не исполняет write-фиксы |
| **Traversal** | Enterprise AI SRE (World Model / Causal Search) | **Quote-only Enterprise** (оценка **$1B**, +$120M Series B ноябрь 2026) | Поверх Datadog/Splunk/Dynatrace/Grafana; **SaaS, BYOC, on-prem/air-gap, BYOM** | Production World Model™ (10+ hops), MCP safety assertions; PepsiCo, Nubank, AmEx | Долгий sales-cycle, недоступно малым командам |
| **Shoreline.io** | Ex-cloud incident automation | **Закрыт / поглощён NVIDIA** (~$100M, июнь 2024) | Редирект на `nvidia.com` | — | Нельзя купить как standalone продукт |
| **NeuBird** (Hawkeye + Falcon) | Multi-cloud enterprise AI SRE | Credit model, custom (~$63.8M funding) | In-place read-only (**Zero Data Retention**), VPC/VNET, Bedrock/Vertex | Не копирует логи; режимы *Suggest → Recommend → Act* | Непредсказуемые расходы при штормах; недоверие к режиму *Act* |
| **Komodor** (Klaudia) | K8s-only AI SRE | Platform + AI tokens (истор. AWS Marketplace ~$150k+/yr) | K8s collector → cloud plane | 50+ суб-агентов, **Org Blueprints** (хранение ограничений компании) | Узко под K8s; выгрузка телеметрии в облако |
| **BigPanda** | Enterprise NOC Event Intelligence | Годовые блоки P20–P60 (AWS Marketplace P20 от **$231,840/yr**) | ITSM, CMDB, legacy | Масштаб дедупликации для NOC | Тяжёлый онбординг, зависимость от CMDB, чёрный ящик |
| **FireHydrant** (Freshworks) | IM + Signals + ServiceOps | Starter/Pro ~$25/u/mo; Enterprise $150–250/u/mo (**куплена за $88.7M**) | Freshservice, Slack/Teams/Zoom | Связка ITSM + IM | Ключевые AI-фичи за Enterprise paywall |
| **Dynatrace Intelligence** (ex Davis AI) | Causal deterministic AI + Agentic SRE | DPS + **$0.10 / AI unit** (tool calls ~$0.001) | Smartscape, Grail, MCP, `dtctl` | Топология Smartscape ограничивает галлюцинации | Риск выгорания AI units на циклах; lock-in; порог входа DQL |
| **Sherlocks.ai** | Доступный AI SRE (SMB → EE) | **Free $0** (30 RCA/mo); **Pro $500/mo** (unlimited); EE custom (air-gap) | SaaS / air-gap EE | Редкий прозрачный free/SMB тариф | Мало независимых отзывов `[ограниченная валидация]` |
| **AWS DevOps / Ops Agent** | Hyperscaler AI SRE (GA 31.03.2026) | **$0.0083/agent-sec (~$29.88/час работы)**; скидки AWS Support | CloudWatch/X-Ray + MCP | Cost guardrails перед тяжёлыми запросами; pre-deploy risk check | Привязка к AWS |
| **Azure SRE Agent** | Hyperscaler AI SRE (GA 10.03.2026) | **4 AAUs/час** (Always-On) + token AAUs | Azure + OpenAI/Anthropic + MCP + Python | Python interpreter, лестница *Review → Autonomous* | Фикс-плата в простое + сложный биллинг |

Ключевые источники: [incident.io](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFVFy_J9JQlif4iKVcaX9AFmNfg2YsFynpOQLjsz5B66x1p8azG2SYBGZuOZcGQBygpBh6hW8fcb-hZvI52dMV8Ye2giGdn3Rrx45ni9G3sdQ==) · [Rootly AI SRE](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFBTJSSCHAiilxgxzg48t2AVD3wxgpJ8ZLNLvYGeB7-JveJMkRTKAJaLB-aCN55UwML0-9l8_EkTODXuOzm0i6LpNgqLFBf9F-qtqgn4m9SBUZEzYLd) · [Rootly pricing](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGcRNTDw9e9lZRrIlwg0He4JMkt9E39Cshj3CEP5nCIB62gaN6qgRvVyXbFNJnvUgHIRyUbvJ3FwoWkzho0xaKKKqx72QsJtSqL3yf0k_WY56sTMqldNHfoijXDBn9-6PjX5deN) · [PagerDuty](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFtAg5iM82d6uNtQtcTK72FbuYd9eJnMKLi2htdcYR7_5CqvJEO4yu134lX1SpsYXjgXGogO2QDKYw_Cw-FTzVmALKVnS2yubit-NZYQhj4IveNvo8fZSGp) · [Datadog AI Credits](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGbmofyF2LeMPICSaFOvJLKLswx5DtQHcKg50T14uoaqj8DaH4HTuLqfj5-fzZWAIejDpZe-KZe0Mz5ZA9NVrzk0l8wuAKBlVzxyJ-sOE6u7EEdAiltssZJMav83De1GW8t_x-VU51eJJ2LZxGdibKe9nVa697-5g==) · [Datadog $25→$2.50](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHtP-oTb-ks_X1zgVM8hDijL9RIzj_byTTkH0iM6ttFRs9xXFGTSjSTEkCPlc2dwDSSQORU1XTia-TbuLk_NNegjkpS_mls5Z0Ji1lC7pK4yTt2RQjlPZo3YrzNDt65S58a-yVicqihG_nrgNMs_cfsWpnO7Z2xWvIvjgzRVg==) · [Grafana OnCall OSS archive](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFlFxUXMwBmTOa6JjzNITBqOSg_WRqaHOAFbkgFvaZsmi_D8lGVa-pAvzphNRVRI_Dc5bT4bNlj2_FEPO8cL7Lk-qX8yzaHeb3yZwWmITHIcZ7l1HAdcyh0Mg7w5T1ghLM9JWdeIjejGLwHIx8_7eQ=) · [Grafana Sift EOL](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQG-UOfJSmFfIXAZcasgITPsfpg9PdLn1qmaXEOUfYrIABj4QvB4MbiXTt_SbCNmknQoBlSADfU3EsUdDHX03RgSPnGMbeOw2KpcNL5agLaaLuB3Pbrta6YDkORYYZTVtC0BfYlvSt2CCtyVJhz1m538z7K8NDZPNGAQtl8z) · [Grafana Assistant `ossMode`](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHq2pj_BgELfx5pr4YGE85jnP0VwmBF8LzuckFSuCNY9yrz-doFkAtdoC2AjcY2TQ3XbiZEP2yfBsPfMs9N761Uz_z3-DMQXNvHlqLMXPnblyEVy27VZcKGiezQvlZv2NnzxPC7UicLvNBrV9UaS-qeVZCwDUZDb4Ly9U-wpWAIx9gpJwjv4bmj1FaeIf-y8s=) · [Resolve AI $1.5B](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFi7i7UP_d7w1jPUR3-GE1VdHuzVX__Nv7XPH--Er0XHFAOvgllzi0oU6D2yOTpSDZfpJNE4owl9cgwxYXn0uIrKAkfonvqg9v3Qaz0IyBmq4erfvDNmzZbr7z_C0sXjELEefOxjPwb3m4G_I1lf2zTl-4eA==) · [Cleric pricing](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHVBAfvzc1iR453gEa6UOVfWXv7H1XcYuOBegEMCT9d3xx6w1GDEDBqMeB6UDUPD_K9h1dXW-RlYppHivkl94tqU4-xBkP5ViiJnLq5qVs5bcwoiLAGxrxaTMooNt9--sReA==) · [Traversal $1B](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQG_RQctS3AZhrpPkQYhMD4yH4wZ22aF62KWKQdnjV5N2VriNb1JDyZlox69hc7GlSVJKK6Mpf-eWsFp-OkDdiqg53fkrsuHmnOn3LQXyE2nuNuqGR5OPbY0jJ9UTA==) · [NeuBird](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGKVnZWOp68Xv4UwO7QWxTuuA0sVDELiYnLuHMLKF7jmgQAuPBgLobvOqjTX2U_DXqTGVuR7NaBt6j-tdCq-8F5ZUboTeWcnS9D5GOj9d43sMS3XLohl7wfHBtTp5Y=) · [BigPanda AWS Marketplace](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEzsf0Df4haY-JYvqA4GdrIhhtBOtnfRe2KWRovmLAo2N1PgR875DWRSpiycKslkQj9admMs-RJK0ERHNO2vOX2td2QejCdCNDuNo337IVRMcKqpNnEsDjhjtYS8zt9U2dKOssiPUIU5FXnmHYcO1nazbc=) · [BigPanda Gartner](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFnHg4AfNRzJ-DBg4hjkUo3c3_Z2hkvRuGvJBUXCraiyfCGI9ng5uaBL47qr8xkxxMcbUvYrnHoRoTb5A_dLCwyBeSPxseEbsr-hoX-yCB84OXRZp8_lWcm97b3XxJFRhS9f3dPlci12zwcA-J8vRVF7kPAvqosI2v2YGnxTd07s0HfUVRa7ZNmmwpomvXjZ2mE44K3aomtmFfJMbA2ETds) · [Dynatrace AI units](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEVwpKJy3qd94g_rFNsK8V1Q00QGDgElGGuU_UKPHFb8mscp1GPTJwaUchqzFyHvd5Xy10PNwDO2ZfpWJ-loa_SXssiQF0mIZ_JwE0tll6e90kNf0YI1-dGwIyLraZnKQ==) · [Sherlocks.ai](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFTqCpWmXMq5pI1mvOE_mcEWxZaabXa4eAC2OMNDU5eiLFM0Bb8oSgfKyXpxAAazm0Gs0dU9x9F0Sj9pus5oPUG8Zn-i6xvqB2JG1VEx6rUOh4ZxeI1xg==) · [AWS DevOps Agent GA](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHjyG4ZE96TPRzP4V0SD5JKWaCn8al1z9t7f4lQcxcLATQ4TfATqXwnNwOpyxx-0KJvLtup15PyEQP8RXQV26N-t28achxKAA-B3Lr8b1L8PVGuq5hoQ0b0lWEMrjOv3D-bOJ9Dk-IbOu5GY-1E2j2EPyX_oVrk5b0TWRsCR9gMkj6jAEjJnOL9e9FagVdf) · [Azure SRE Agent](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHHUwo-I3qHnHRxo0rIpBaKmP1RjYQ8abQIkjvEY56g0gWAof0gp-frFToghw7DcGYuNalZfRrdtv82Tmtyy-P7qve4aotek5G_0sviC69U8CI2NwEGaxZCirT350evP1MT6fQxektzd8Sq).

**Урок Datadog Bits AI:** на старте в дек. 2025 г. 1 расследование стоило ~$25 и занимало ~11 мин; за 2026 год за счёт перестройки агентного харнесса и оркестрации моделей Datadog снизил среднюю цену на 90% (**~$2.50**) и время на 82% (**~2 мин**). Это прямое рыночное доказательство тезиса **harness engineering > голая модель**.

---

## 4. Реальная потребность рынка и боли пользователей (Voice of Customer)

### 4.1. За что команды реально готовы платить
- **First-pass триаж до пробуждения дежурного:** снятие 30–45 минут ручного переключения вкладок (мониторинг → логи → GitHub → старая wiki) в 3:00 ночи.
- **Корреляция «деплой / изменение ↔ симптом»** по конкретным таймстемпам, коммитам и лог-строкам.
- **Экономия времени на L2-разборе и постмортемах** (черновики PR на обновление runbook'а, понятные сводки для эскалации).
- **Предсказуемость биллинга и прозрачность доказательств** (отказ от скрытых overage и «чёрных ящиков»).

### 4.2. Главные причины разочарования и провалов пилотов
1. **Недоверие к авто-ремедиации:** консенсус `r/sre` и `r/devops` — *«read-only investigation — да; write в прод — только человек жмёт кнопку»* ([r/sre](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQG9hdnmBYZ7SlUl4ZXZt52M3CDwbgDhwQALyJQZ6jeREtN0sV_qRx-Cx5XiKJHC9ECb7NqAV8deQzO-ozeYTMd3IlpoS5A_u2xgRI6nzHzt1mG4MySKi8eQZcNs4l2DT_uTHnAcNRc6DGc6DwNo7Ex9UsPGJPIa3J3i6HZ3HF2T4lUEVywrQvicYnzq3ljMTdwwqItLMno=), [r/devops](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHEKf9wTu0CxAoNc18uS3RmogGxZGy33UJxw6yB9iSyoxNK7wZN7cyXgi3ECKZWrFKS6Jatdbs7kcrZmHJfHcuWJfsqB2BCY2v3dGSC63lEfHmjPiNnh9GTVyy-BUVrCcCDyRwdU1kdYUh3C6io52F4hZxQ9j8_q2AOzbpJTq-dUes7), [VentureBeat / NeuBird](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQG5EXXgAvuwzYczEmnMmcTscjtPALYGN3rNXHLkKp-uLWzJyCXIgxHNDgMLB7i0huN3iJNQcBIQTBZR-HWza8ZLnnwvSj9tNNkFHtLRDh2aDPE_279IrVAYeyo6McRSi-7vtAGFLdhcP3RL2Y_d9mk5Fo4pIhMuGHFGp31v3k6yDt0LLh4Axaf-44D0AK8LVsinZo8becJGQKaciiTM-0TXdHSG)).
2. **Memory Poisoning:** автозапись неподтверждённых гипотез LLM в векторную память превращает одну галлюцинацию в повторяющийся ложный диагноз ([r/sre](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGshn1wkw9l_iJLtKcqFjxa6zVm5I04UrpfMYg3AR-1z2TLjDj1agVuVTeKFVMdzsAnCDuLZu9tWYcqzKs68yAhIR0utX6aVx8Vo3UeOltD5ohxBL3ej9USbIkqTqdXg8TBryTOy02137XL28i_T9aqHiyLUaO0i8woLdKbPPJehTxR_OxY3NgLoc3MknXLjLNqTyy0IOX11iUW)).
3. **Stale Runbooks (Doc Bitrot):** LLM на базе протухших Confluence/Notion страниц уверенно рекомендует мёртвые CLI-команды и старые имена сервисов ([критический обзор](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQG9qwZYaQ1J2Qzm2vU_gT3GO2_z2YwqsEXBsoJ2GFO10zZvA7DLAnpGT5n4HHTAQsfsLKYiXw-NghYLrbOasPBCDBaz01ya_Qtsr8KSkG6ItWn0_VHUKVdQOqKwtEavGz4faywL4sylJO04GP_xxPbS8lmvD5aphjFln5nl-Qtvz-s=)).
4. **Alert fatigue под «AI-соусом»:** спам `anomaly detected` вместо спама `CPU > 90%` не лечит плохую гигиену мониторинга ([r/devops](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFuKLA_hE-yiBtQYQ4Bo1L8R2Fl9jz28Owc9Ocro7VWUZzml0Q0GqYSI59YbJxqdY6Xx-z3gRZGmgbi2PLTct_z9sVnPqa1pQ9tCRTGp72zP74QM4bMnV9WhqDPqpZ0LH2lZ4WfPq3MatwKQR1VdtR2TqCmpAnmiZ8aniX5Q54tW0ZxunZ-eBLUW3jfH4i7aoPbOW5Yhqnd)).
5. **Тонкие AI-обёртки и bill shock:** пересказ логов через API проигрывает встроенным инструментам вендоров, а отсутствие step/cost caps сжигает бюджет при штормах.
6. **Грязная телеметрия и долгий онбординг:** AI хорошо работает на чистых OTel-логах, но деградирует до общих советов на шумных логах без тегов; CMDB-зависимые системы (BigPanda) требуют месяцев внедрения.
7. **PII / секреты и регуляторика:** EU AI Act Art. 13, HIPAA §164.312, FINRA Notice 24-09; при этом наивный `[REDACTED]` ломает корреляцию спанов и подсчёт токенов.
8. **Риск дескиллинга:** тревога на HN, что инженеры разучатся диагностировать прод, если инструмент работает как чёрный ящик без доказательной цепочки.
9. **Реалии локальных LLM (Ollama):** модели `<8B` слабо справляются с tool calling и JSON-схемами; модели 70B+ требуют дорогого VRAM; один инстанс Ollama душит очередь при смешении интерактивных и фоновых запросов ([r/kubernetes / homelab](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFYQqJEypDbrfVk-aDGqom3LxBbFpYf-g67xaIbqgXZZtE7VkLOMQmtGZrHa_jmKkP6ZnobK7IrPbJ-eyiu7cIU0U0zqpIrZdbCOGhcO7M4uHVjWJhT0yifgjl-VAMuySnFXYZGZE6TBHzAMclI9DBPjKIz8UDZCHvc)).

---

## 5. Разбор по 5 инженерным осям RunbookPilot

| Ось | Что делают лидеры и OSS | Системные грабли (2025–2026) | Вывод для RunbookPilot |
|---|---|---|---|
| **1. MCP** | Rootly/Cleric/Datadog/Grafana/AWS/Azure имеют MCP; Onyx (двусторонний), K8sGPT (`--mcp`), HolmesGPT (клиент + opt-in Remediation MCP), DrDroid (`hindsight`), kagent (`/mcp`). | **XPIA** (indirect prompt injection из логов/runbook'ов), **Tool Poisoning**, **Log-To-Leak** ([OpenReview](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGn274MSGjzFwSGyc4T8zn76sWoZ96NktTJ4btouMifDKPiEh5-CLbHfzvGhG1ajW7coaPY8GtMyv7lU7soeq1w3xOySVvVKkihYMaVfbvFSUZ2hvWeO81HjELPmsgjRA==)), context overflow без пагинации, статические токены вместо OAuth 2.1 (Grafana OSS), слепое доверие к `tool.annotations`. | Read-only MCP по умолчанию + отдельный Write MCP Proxy; жёсткая пагинация/капы; хост не верит `annotations` сервера; SSRF-блоклист и OAuth/bearer auth. |
| **2. RAG по runbook'ам** | Onyx (BM25+dense), IncidentFox (RAPTOR+KG), DrDroid `hindsight` (Git-backed память), Runme (CI-тест MD), Rootly (`Inconclusive` fallback). | Потеря error-кодов в чистых векторах;stale runbooks; silent RAG failures и **галлюцинированные ссылки `[5,7]` при `[1–4]`** (Onyx); автозапись LLM-гипотез (memory poisoning). | Гибридный BM25 + Dense + RRF; `last_verified_date` TTL decay + `[STALE WARNING]`; пост-валидатор цитат (100% gate); `Inconclusive` fallback; запрет авто-записи в память. |
| **3. PII & Secret Redaction** | K8sGPT `--anonymize`, HolmesGPT (отдельные секреты), Datadog Sensitive Data Scanner / Pipelines, NeuBird ZDR, Traversal BYOM/on-prem, Presidio. | Утечка секретов в трейсы/чекпоинты; наивный `[REDACTED]` разрушает корреляцию ID и token count. | Defense-in-depth до LLM/чеков/трейсов: secrets regex/entropy + lightweight PII (и опц. Presidio NER); **format-preserving детерминированная сессионная псевдонимизация**; логирование только метаданных аудита. |
| **4. HITL & безопасность мутаций** | Read-only default везде; HolmesGPT (`allowedCommands` + `approval_required_tools`), IncidentFox (gVisor), Komodor (Org Blueprints), Resolve AI (gated writes), NeuBird (*Suggest→Recommend→Act*). | Двойное выполнение при ретрае/resume; отсутствие blast radius preview; отсутствие неизменяемого audit trail. | LangGraph `interrupt()` + `Command(resume=...)`; side effects строго *после* interrupt; `idempotency_key`; Org Blueprints YAML; blast radius; dry-run; immutable audit log + post-check. |
| **5. Evals и «models vs harnesses»** | **AIOpsLab**, **ITBench-AA** (под харнессом **Stirrup**; лидеры 2026: GPT-5.6 Sol Max ~56.2%, Step 5 Preview ~55.6%, Gemini 3.8 Flash High ~52.5% AP@FullRecall — [Artificial Analysis](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFLupiSK4tUeSwRmdN3hG7otXPVe3q2zHP1AJz60Dl-7aGWpnGVJQz8Zl7xcF94OsfeMa-p7dPGB8y-KkY2datkANLkVlb7pr7TTKTAyFrKrkRrSp9yV90XK2YaKssyDQccJ-2EDbR-54W5YwE=)), **OpenRCA** (~11.3–36% на ранних прогонах), **HolmesGPT** (Braintrust + GH Actions), `aurora-lab`. | **Naming vs Proving gap** (называют пострадавший сервис, путают корень с симптомом); огромный **scaffold effect**; зависимость от платного SaaS-трекера; отсутствие тестов на XPIA/PII/cost. | Zero-key локальный CI Eval Harness (replay + live LLM режимы) с **матрицей 2×N (bare vs harness × дешёвая/локальная vs frontier модель)**, AP@FullRecall, 100% Citation Validity, 0% PII leak, 100% XPIA canary defense и cost gate. |

---

## 6. ТОП-10 лучших практик («Перенять») vs ТОП-10 антипаттернов («Искоренить на корню»)

### Обязательно перенять в RunbookPilot
1. **Read-Only by Default + изолированный Write MCP Proxy** (`tools/list` allowlist, `approval_required_tools`, `--disable-write`).
2. **Гибридный RAG (BM25 + Dense + RRF) с контролем свежести** (`last_verified_date`, TTL warning, Git-backed курированная память как DrDroid `hindsight`, CI-линт runbook'ов по духу Runme).
3. **Пост-валидация всех цитат + честный fallback `Inconclusive`** (паттерн Rootly, защита от бага Onyx).
4. **Запрет авто-записи неподтверждённых гипотез LLM** в базу знаний (защита от memory poisoning).
5. **Format-preserving PII & Secret Redaction** до LLM, чекпоинтов и OTel-трейсов + audit-метаданные вместо сырого PII.
6. **Жёсткие лимиты рантайма и бюджета** (пагинация MCP, таймауты/cap на размер ответов, `ulimit`/sandbox-ограничения, SSRF-блоклист, бюджет шагов/токенов/USD на расследование).
7. **Детерминированный pre-check перед LLM** (как Coroot/Dynatrace Smartscape: сначала структурированные проверки, потом синтез LLM).
8. **8-шаговый safety-конвейер мутаций** (Org Blueprints → dry-run → blast radius → `idempotency_key` → HITL card → single execution → audit trail → post-check).
9. **Воспроизводимый CI Eval Harness с разделением `models vs harnesses`** (YAML-фикстуры, AP@FullRecall, process supervision, Go/No-Go гейт на PR без обязательного платного SaaS).
10. **Честный профиль моделей** (отдельные eval-цифры для API и локальных моделей Ollama/vLLM с предупреждением о `<8B` и советом разделять очереди).

### Искоренить на корню в RunbookPilot
1. **Авто-ремедиация по умолчанию в проде.**
2. **Авто-обучение памяти на сырых выводах LLM** (memory poisoning).
3. **Чисто векторный RAG без BM25 и без метаданных свежести runbook'ов.**
4. **Правдоподобный текст без проверяемых ссылок на строки логов / секции runbook'ов** (и непроверенные индексы цитат).
5. **Непагинированный дамп мегабайтов логов через MCP** (context overflow + XPIA).
6. **Отсутствие редакции секретов/PII либо слепая замена на `[REDACTED]` без сохранения корреляции.**
7. **Неограниченные ReAct-циклы без step/token/cost budget** (bill shock).
8. **Vendor lock-in и узкий K8s-only фокус** (игнорирование прикладных и L2-инцидентов).
9. **«Вайб-демо» без регрессионного CI eval harness.**
10. **Маркетинговое обещание, что «7B-модель в Ollama заменит frontier без харнесса».**

---

## 7. Пробелы рынка (White Space для RunbookPilot)

1. **Self-hosted / Compliance-first mid-market вакуум** после M&A (Shoreline, Keep, FireHydrant, Robusta, Deductive AI) и архивации Grafana OnCall OSS / урезки Grafana Assistant в `ossMode`.
2. **Единый слой «L2 Support + Runbook Intelligence»:** шире K8s-сканера (K8sGPT), глубже alert-роутера (Keep), интерактивнее RAG-чата (Onyx) — объединяет live MCP-триаж, гибридный RAG со свежестью, пост-валидацию цитат и Git-подтверждённую память.
3. **Security-by-Design MCP Gateway из коробки:** read-only фильтр, пагинация, защита от XPIA/Log-To-Leak/SSRF, format-preserving PII/secret redaction и отказ от слепого доверия к tool annotations.
4. **Прозрачный LangGraph-харнесс + встроенный zero-key CI Eval Harness:** доказательство эффекта харнесса цифрами прямо в GitHub Actions без платных кредитов и внешних SaaS-трекеров.

---

## 8. Неподтверждённые факты, расхождения и ограничения

| Пункт | Статус | Детали |
|---|---|---|
| **Datadog Bits AI: кредитов на 1 расследование** | `[расхождение источников]` | Одни обзоры дают `2.5–4`, другие — `~6.5` кредитов; при этом официальная динамика `$25 → ~$2.50` подтверждена Datadog. |
| **K8sGPT: GitHub Stars** | `[расхождение источников]` | `4k+` (старые срезы) vs `8k+` (свежие обзоры). |
| **Live-звёзды остальных OSS-репо** | `[ограничение проверки]` | Оценки из индексов 2025–2026 без прямого GitHub REST API; для `kagent` и `RunbookAI` число звёзд `[не подтверждено]`. |
| **Закрытые прайсы и суммы сделок** | `[не подтверждено]` | Цены Resolve AI, Traversal, Rootly AI SRE, Robusta EE, Komodor EE; суммы сделок Elastic/Keep и Freshworks/Robusta не раскрывались. |
| **Keep нативный MCP после Issue `#6618`** | `[не подтверждено]` | Подтверждён запрос комьюнити; мерж официального in-tree MCP не подтверждён. |
| **HolmesGPT NER PII-редакция** | `[не подтверждено]` | Подтверждено удаление отдельных секретов/signed URL; полный NER PII-слой класса Presidio не подтверждён. |
| **Защита от XPIA внутри закрытых SaaS** | `[не подтверждено]` | Детали реализации у Resolve AI, Traversal, Cleric и Bits AI публично не раскрыты. |
| **Единый независимый бенчмарк коммерческих AI SRE** | `[не подтверждено]` | Публичного head-to-head прогона на одном датасете не найдено; vendor benchmarks подвержены self-reported смещению. |
| **Прямые пермалинки Reddit/HN** | `[ограничение выдачи]` | Сохранены рабочие HTTP-редиректы `vertexaisearch.cloud.google.com/grounding-api-redirect/...` без угадывания slug'ов. |
| **Sherlocks.ai и OpsMate** | `[мало данных]` | Недостаточно независимых отзывов и свежих данных о релизах. |
