---
runbook_id: "RB-bad-deploy-rollback"
title: "Post-Release Regression and Safe Deployment Rollback"
service: "checkout-api"
owner: "platform-release-sre"
last_verified_date: "2026-12-10"
ttl_days: 90
tags: ["deploy", "rollback", "regression", "feature-flag", "checkout-api"]
language: "en"
source_type: "runbook"
---

# Post-Release Regression and Safe Deployment Rollback

## Symptoms

A sharp step-change in `error_rate_5xx`, `latency_p95_ms`, or application exceptions starts within 5–30 minutes of a new deployment on `checkout-api`.

- Logs correlate heavily with a single `deployment_id`.
- Health status flips to `degraded` or pods repeatedly fail readiness checks.

## Verification

### 1. Compare Pre-Deploy and Post-Deploy Telemetry

Gather the deployment list via `get_recent_deployments` and compare `error_rate_5xx` before and after the rollout timestamp. Confirm the candidate `rollback_target` version is compatible with the current database schema.

```bash
kubectl rollout history deployment/checkout-api -n production
```

### 2. Check Org Blueprints Before Rollback

`checkout-api` is a tier-1 revenue path and may fall under `payments_weekend_freeze` (Fri–Sun, 16:00–24:00 UTC). Always validate policy constraints and run a dry-run preview before requesting HITL approval.

```yaml
# Example verification checklist
checks:
  - schema_backward_compatible: true
  - rollback_target_verified: true
  - freeze_window_override_approved: false
```

## Mitigation

1. If the regression is isolated to a feature flag listed in `changed_flags`, disable the flag first.
2. Otherwise propose `rollback_deployment` targeting `rollback_target` with explicit `idempotency_key` and `LOG:` / `DEPLOY:` / `METRIC:` citations.
3. Wait for `post_check_health == healthy` via `get_service_status` and monitor `error_rate_5xx` for 10 minutes.
4. Draft a follow-up update with `propose_runbook_pr` only if a new failure mode was confirmed by humans.

## Escalation

- If rollback violates a freeze window or fails schema compatibility checks, escalate immediately to the P1 Incident Commander before overriding Org Blueprints.
