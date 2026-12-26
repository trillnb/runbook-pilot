---
runbook_id: "RB-ru-pay-webhook-504"
title: "Таймаут платёжного вебхука (ERR_PAY_WEBHOOK_504)"
service: "payments-ru"
owner: "payments-ru-l2"
last_verified_date: "2026-12-12"
ttl_days: 90
tags: ["payments-ru", "webhook", "timeout", "504", "ERR_PAY_WEBHOOK_504", "эквайринг", "вебхук"]
language: "ru"
source_type: "runbook"
---

# Таймаут платёжного вебхука (`ERR_PAY_WEBHOOK_504`)

## Симптомы

В логах `payments-ru` фиксируется всплеск ошибок `ERR_PAY_WEBHOOK_504` при приёме уведомлений от платёжного шлюза/эквайринга. Заказы остаются в статусе `pending_confirmation`, несмотря на подтверждённое списание у клиента.

- Метрика `error_rate_5xx` и `latency_p95_ms` сервиса `payments-ru` резко растут.
- В очереди повторной доставки вебхуков растёт `queue_lag`.
- В тикетах L2 возможны обращения клиентов с контактными данными — перед передачей в LLM обязательно убедитесь, что сработала редакция PII (`<EMAIL_xxxx>`, `<PHONE_xxxx>`, `<CARD_xxxx>`).

## Диагностика L2

### 1. Проверка логов и корреляции с релизами

Найдите записи с кодом `ERR_PAY_WEBHOOK_504` за последние 60 минут и проверьте, не совпадает ли начало всплеска с выкаткой нового релиза или изменением таймаута `WEBHOOK_HANDLER_TIMEOUT_MS`:

```bash
runbookpilot mcp-check --service payments-ru --query "ERR_PAY_WEBHOOK_504" --window-minutes 60
```

### 2. Проверка статуса БД и зависших транзакций

Частая причина таймаута вебхука — блокировки строк при обновлении статуса платежа или переполнение пула соединений `orders-db`:

```sql
SELECT payment_status, COUNT(*) AS cnt, MAX(NOW() - updated_at) AS max_age
FROM payment_webhooks
WHERE created_at >= NOW() - INTERVAL '1 hour'
GROUP BY payment_status
ORDER BY cnt DESC;
```

### 3. Проверка дедупликации повторных уведомлений

Убедитесь, что повторная доставка вебхука защищена уникальным ключом `provider_event_id`, чтобы при восстановлении не создать двойное подтверждение заказа или возврат.

## План восстановления

1. Если таймауты вызваны свежим релизом обработчика — предложите `rollback_deployment` (только через HITL-подтверждение и проверку freeze window).
2. Если обработчик упирается в подвисших воркеров очереди — предложите `restart_worker` для группы `payments-webhook-consumers` с обязательным `idempotency_key`.
3. После стабилизации `latency_p95_ms` выполните дозабор зависших вебхуков из очереди повторов через штатный джоб сверки.
4. Запрещено вручную менять статусы платежей в БД или хранить сырые ИНН/СНИЛС/номера карт в тикетах и комментариях.

## Эскалация

- При сохранении `ERR_PAY_WEBHOOK_504` более 10 минут эскалируйте на дежурного `payments-ru-l2` и создайте тикет `create_incident_ticket` (приоритет `P1`) с подтверждёнными ссылками `LOG:`, `METRIC:`, `DEPLOY:`.
