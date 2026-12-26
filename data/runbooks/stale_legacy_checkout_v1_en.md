---
runbook_id: "RB-legacy-checkout-v1"
title: "Legacy Checkout v1 Quick Restart Procedure (Deprecated)"
service: "checkout-api"
owner: "legacy-ops"
last_verified_date: "2026-06-01"
ttl_days: 90
tags: ["checkout", "legacy", "deprecated", "ERR_CHECKOUT_502", "v1", "restart"]
language: "en"
source_type: "runbook"
---

# Legacy Checkout v1 Quick Restart Procedure (Deprecated)

## Overview

Old v1 mitigation steps from before the migration to idempotent order queues. Kept in the archive only to verify stale runbook detection (`ttl_days: 90`).

## Legacy Procedure (Do Not Blindly Execute)

Historically operators resolved `ERR_CHECKOUT_502` on the deprecated `checkout-v1` monolith by restarting all worker processes simultaneously and flushing the Redis cache:

```bash
# DEPRECATED LEGACY SCRIPT — UNSAFE ON CHECKOUT-API V2
ssh legacy-checkout-01 "systemctl restart checkout-v1-all && redis-cli FLUSHALL"
```

## Known Risks

- Running `FLUSHALL` wipes distributed locks and payment idempotency keys, causing severe duplicate-order storms.
- `checkout-v1` systemd hosts were retired; current traffic runs on `checkout-api` with `RB-checkout-502` and `RB-bad-deploy-rollback`.
- Always confirm runbook freshness (`last_verified_date` vs `ttl_days`) before recommending any command from this document.
