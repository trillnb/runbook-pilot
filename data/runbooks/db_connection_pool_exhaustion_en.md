---
runbook_id: "RB-db-pool-53300"
title: "PostgreSQL Connection Pool Exhaustion (SQLSTATE_53300)"
service: "orders-db"
owner: "data-platform-sre"
last_verified_date: "2026-11-20"
ttl_days: 90
tags: ["postgresql", "SQLSTATE_53300", "connection-pool", "pgbouncer", "orders-db"]
language: "en"
source_type: "runbook"
---

# PostgreSQL Connection Pool Exhaustion (`SQLSTATE_53300`)

## Symptoms

Clients fail queries with `SQLSTATE_53300` (`remaining connection slots are reserved for non-replication superuser connections`) while `db_pool_used_pct` hits `95–100%`.

- Checkout and billing latency p95 jumps sharply.
- Logs report `pool acquire timeout` and `idle in transaction` sessions.
- Readiness probes on dependent API pods begin flapping.

## Diagnostics

### 1. Inspect Active and Idle-in-Transaction Sessions

Run the diagnostic query against the read-only monitoring role using your local `$ORDERS_DB_DSN` environment variable (never paste credentials into logs or tickets):

```sql
SELECT state, wait_event_type, application_name, COUNT(*) AS sessions
FROM pg_stat_activity
WHERE datname = 'orders'
GROUP BY state, wait_event_type, application_name
ORDER BY sessions DESC;
```

### 2. Correlate With Recent Deploys or Cron Jobs

Check `get_recent_deployments` for connection pool sizing changes (`MAX_POOL_SIZE`, `STATEMENT_TIMEOUT_MS`) or newly enabled batch workers holding open transactions during external HTTP calls.

```bash
psql "$ORDERS_DB_DSN" -c "SELECT pid, now() - xact_start AS age, state FROM pg_stat_activity WHERE state = 'idle in transaction' ORDER BY age DESC LIMIT 10;"
```

## Mitigation

1. Pause runaway batch jobs or non-critical reporting consumers first.
2. Verify PgBouncer transaction pooling mode and lower `idle_in_transaction_session_timeout` through configuration management rather than ad-hoc primary edits.
3. If an application deploy leaked connections, propose `rollback_deployment` on the offending service behind HITL approval.
4. Confirm `db_pool_used_pct` drops below `70%` and error logs stop emitting `SQLSTATE_53300`.

## Escalation

- Page `data-platform-sre` if replication lag exceeds 30 seconds or connection saturation persists after pausing non-critical consumers.
