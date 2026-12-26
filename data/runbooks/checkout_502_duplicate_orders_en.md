---
runbook_id: "RB-checkout-502"
title: "Checkout 502 Errors and Duplicate Orders"
service: "checkout-api"
owner: "payments-sre"
last_verified_date: "2026-12-01"
ttl_days: 90
tags: ["checkout", "502", "ERR_CHECKOUT_502", "duplicate-orders", "idempotency", "retry-storm"]
language: "en"
source_type: "runbook"
---

# Checkout 502 Errors and Duplicate Orders

## Symptoms

Customers see HTTP `502 Bad Gateway` during payment confirmation while downstream `orders-db` records duplicate order rows for the same cart session. Typical telemetry signatures include:

- Application logs emitting `ERR_CHECKOUT_502` with `upstream timeout` messages.
- Elevated `error_rate_5xx` and `duplicate_order_rate` metrics on `checkout-api`.
- Sudden spike in outbound `POST /v1/orders` calls from retry middleware missing an `Idempotency-Key` header.

## Triage Steps

### 1. Inspect Recent Logs and Deployments

Search for `ERR_CHECKOUT_502` in `checkout-api` logs across the incident window and correlate with any deployment or feature-flag change in the previous 30 minutes.

```bash
runbookpilot mcp-check --service checkout-api --query "ERR_CHECKOUT_502" --window-minutes 60
```

### 2. Verify Duplicate Order Writes

Check whether retries were dispatched without an idempotency key by inspecting the read-replica table (never run unindexed deletes on primary):

```sql
SELECT cart_id, COUNT(*) AS order_count, MIN(created_at) AS first_seen
FROM orders
WHERE created_at >= NOW() - INTERVAL '1 hour'
GROUP BY cart_id
HAVING COUNT(*) > 1
ORDER BY order_count DESC
LIMIT 20;
```

### 3. Check Circuit Breakers and Worker Pressure

Confirm upstream dependency health (`orders-db`, `billing-worker`, `edge-gateway`) via `get_service_status`. Open circuit breakers combined with retry amplification indicate a self-inflicted retry storm.

## Mitigation

1. If a recent release enabled aggressive HTTP retries or stripped `Idempotency-Key`, propose `rollback_deployment` to the last known-good version (requires HITL approval and Org Blueprints check).
2. If duplicate orders originated from stalled retry workers, propose `restart_worker` for the affected worker group after confirming idempotency guards are enabled.
3. Reconcile duplicate orders asynchronously through the billing refund queue and attach verified `LOG:` and `METRIC:` evidence refs to the incident ticket.

```bash
# Dry-run inspection before requesting HITL approval
curl -sS "$CHECKOUT_INTERNAL_URL/internal/flags/retry-policy"
```

## Escalation

- Escalate to `payments-sre` on-call if `duplicate_order_rate` remains above `0.5%` for 10 minutes or if `checkout-api` falls inside the weekend freeze window.
- Never delete duplicate financial records directly; route reversals through the ledger reconciliation workflow.
