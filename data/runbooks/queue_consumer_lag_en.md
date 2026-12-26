---
runbook_id: "RB-queue-consumer-lag"
title: "Queue Consumer Lag Spike and Worker Recovery"
service: "billing-worker"
owner: "billing-platform"
last_verified_date: "2026-12-05"
ttl_days: 90
tags: ["queue", "kafka", "consumer-lag", "queue_lag", "billing-worker", "restart_worker"]
language: "en"
source_type: "runbook"
---

# Queue Consumer Lag Spike and Worker Recovery

## Symptoms

`queue_lag` climbs steadily on `billing-worker` while upstream invoice/event publish rates stay normal.

- Consumer group logs show repeated rebalance timeouts, `commit offset failed`, or stuck partition leases.
- `replicas_ready` may still equal `replicas_desired` if hung worker threads pass shallow liveness probes.

## Diagnostics

### 1. Measure Partition Lag and Consumer Health

Inspect consumer group offset lag and verify whether lag is concentrated in one stuck partition or spread evenly across all partitions:

```bash
kafka-consumer-groups.sh \
  --bootstrap-server "$KAFKA_BOOTSTRAP" \
  --group billing-worker-prod \
  --describe
```

### 2. Check Downstream Bottlenecks

Query `orders-db` (`db_pool_used_pct`) and payment webhook latency before restarting consumers. Restarting workers against a saturated database only amplifies backlog churn.

```bash
runbookpilot mcp-check --service billing-worker --metric queue_lag --window-minutes 60
```

## Mitigation

1. If downstream dependencies are healthy and lag is confined to wedged consumer threads, propose `restart_worker` for the affected `worker_group` (HITL approval required; check `payments_weekend_freeze`).
2. Confirm idempotency keys are enforced on invoice handlers before replaying dead-letter queue messages.
3. Monitor `queue_lag` until lag drops by at least 20% over two consecutive scrape intervals (`step_sec=60`).

## Escalation

- Escalate to `billing-platform` if dead-letter queue volume exceeds 500 messages or if rebalance storms continue after a single worker group restart.
