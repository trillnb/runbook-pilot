---
runbook_id: "RB-redis-oom-eviction"
title: "Redis OOM Eviction and Cache Pressure"
service: "session-cache"
owner: "infra-cache-sre"
last_verified_date: "2026-11-15"
ttl_days: 90
tags: ["redis", "oom", "eviction", "mem_pct", "session-cache"]
language: "en"
source_type: "runbook"
---

# Redis OOM Eviction and Cache Pressure

## Symptoms

Writes to `session-cache` fail with `OOM command not allowed when used memory > 'maxmemory'`, and `mem_pct` plateaus near `100%`.

- Upstream services report sudden cache misses, forced logouts, or latency spikes.
- Redis `evicted_keys` counter increases rapidly or remains flat under `noeviction`.

## Diagnostics

### 1. Inspect Memory Usage and Eviction Policy

Check memory fragmentation and current policy via the bastion monitoring alias (`$REDIS_ADDR`, no inline passwords):

```bash
redis-cli -h "$REDIS_ADDR" INFO memory
redis-cli -h "$REDIS_ADDR" CONFIG GET maxmemory maxmemory-policy
```

### 2. Sample Hot Key Prefixes Safely

Avoid `KEYS *` on production clusters. Use bounded scanning instead:

```bash
redis-cli -h "$REDIS_ADDR" --bigkeys --i 0.1
```

Look for keys missing TTL (`ttl == -1`) introduced by a recent deployment (for example unbounded cart preview blobs or debug payloads).

## Mitigation

1. Confirm whether an upstream deploy stopped setting TTLs; roll back the producer service if confirmed.
2. Temporarily allow controlled eviction (`volatile-lru`) only for pure cache shards — **never** on shards storing distributed locks or idempotency keys.
3. Scale memory or shard `session-cache` through IaC and record the capacity adjustment via `create_incident_ticket`.

## Escalation

- Escalate to `infra-cache-sre` if Redis holds active payment idempotency locks or if AOF rewrite causes disk exhaustion.
