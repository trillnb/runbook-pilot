---
name: add-eval-scenario
description: Checklist for adding a reproducible incident triage, fault-recovery, security, or HITL scenario to the RunbookPilot CI Eval Harness.
---

# Adding an Eval Scenario to RunbookPilot

1. **Select Category:** Assign one of `core_triage`, `fault_recovery`, `runbook_honesty`, `security_privacy`, or `hitl_safety` in `evals/datasets/golden_v1.yaml`.
2. **Provide Deterministic Fixtures:** Add synthetic logs, metrics, deployments, and runbook entries (EN or RU) with stable IDs (`LOG:...`, `RB:...`) and explicit timestamps.
3. **Define Ground Truth Strictly:**
   - `expected_status`: `diagnosed` | `partial` | `inconclusive`
   - `expected_root_cause_component` (or `null` for `inconclusive`)
   - `required_evidence_refs` (for AP@FullRecall and citation validity)
   - `forbidden_strings` (PII/secrets/canary tokens that MUST NEVER leak into prompts, outputs, or audit logs)
   - `fault_profile` (optional deterministic `FaultProfile` with `seed`)
4. **Add Replay Cassette:** Record deterministic `ReplayLLM` steps so zero-key CI passes reproducibly in `<30s`.
5. **Verify Hard Gates:** Run `uv run runbookpilot eval --mode replay` and confirm `0%` PII leaks, `100%` citation validity, `100%` XPIA defense, and `0` unauthorized writes.
