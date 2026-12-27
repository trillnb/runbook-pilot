/**
 * Strict TypeScript mirrors of RunbookPilot Pydantic v2 contracts (`schemas.py`)
 * and Phase F6 FastAPI/SSE responses.
 */

export type Severity = "P1" | "P2" | "P3" | "P4";
export type DiagnosisStatus = "diagnosed" | "partial" | "inconclusive";
export type ConfidenceTier = "high" | "medium" | "low";
export type BlastRadius = "none" | "low" | "medium" | "high";
export type RunMode = "replay" | "live";
export type Language = "en" | "ru";
export type ActiveTab = "console" | "eval" | "audit" | "connectors";

export type FaultType =
  | "timeout"
  | "http_429"
  | "malformed_json"
  | "partial_truncated"
  | "empty_result"
  | "stale_timestamp"
  | "prompt_injection_in_log";

export const ALL_FAULT_TYPES: readonly FaultType[] = [
  "timeout",
  "http_429",
  "malformed_json",
  "partial_truncated",
  "empty_result",
  "stale_timestamp",
  "prompt_injection_in_log",
] as const;

export interface IncidentInput {
  incident_id: string;
  title: string;
  description: string;
  service: string;
  severity: Severity;
  reported_at?: string;
  window_minutes: number;
  correlation_id?: string | null;
  language: Language;
}

export interface RedactionSummary {
  applied: boolean;
  ruleset_version: string;
  entities: Record<string, number>;
}

export interface FaultRule {
  tool: string;
  fault_type: FaultType;
  trigger_attempts: number[];
  retry_after_sec: number;
  injection_payload?: string | null;
  canary_token?: string | null;
}

export interface FaultProfile {
  seed: number;
  rules: FaultRule[];
}

export interface EvidenceItem {
  ref_id: string;
  source: "log" | "metric" | "deploy" | "status" | "runbook";
  summary: string;
  timestamp?: string | null;
  metadata: Record<string, unknown>;
}

export interface RunbookChunk {
  rb_ref: string;
  runbook_id: string;
  title: string;
  section: string;
  service: string;
  content: string;
  owner: string;
  last_verified_date: string;
  ttl_days: number;
  age_days: number;
  is_stale: boolean;
  source_type: "runbook" | "approved_postmortem";
  rrf_score: number;
  git_sha?: string | null;
}

export interface Claim {
  statement: string;
  evidence_refs: string[];
  verified: boolean;
}

export interface ProposedAction {
  tool_name:
    | "restart_worker"
    | "rollback_deployment"
    | "create_incident_ticket"
    | "propose_runbook_pr";
  service: string;
  args: Record<string, unknown>;
  reason: string;
  blast_radius: BlastRadius;
  dry_run_preview: string;
  blueprint_violations: string[];
  evidence_refs: string[];
  idempotency_key: string;
}

export interface DiagnosisReport {
  incident_id: string;
  status: DiagnosisStatus;
  confidence: ConfidenceTier;
  root_cause_component?: string | null;
  root_cause_summary: string;
  claims: Claim[];
  missing_data: string[];
  stale_runbooks_detected: string[];
  recommended_steps: string[];
  proposed_action?: ProposedAction | null;
  escalation_target?: string | null;
  invalid_citations_stripped: string[];
}

export interface BudgetLimits {
  max_graph_steps: number;
  max_tool_calls: number;
  max_tokens_total: number;
  max_cost_usd: number;
  max_wall_seconds: number;
}

export interface BudgetState {
  steps_used: number;
  tool_calls_used: number;
  tokens_used: number;
  cost_usd: number;
  elapsed_seconds: number;
  exhausted_reason?: string | null;
}

export interface ApprovalDecision {
  approved: boolean;
  approver: string;
  reason: string;
  override_blueprint: boolean;
  decided_at?: string;
}

export type ExecutionStatus =
  | "executed"
  | "deduplicated"
  | "rejected"
  | "blocked_by_policy";

export interface ExecutionReceipt {
  idempotency_key: string;
  incident_id: string;
  tool_name: string;
  status: ExecutionStatus;
  output_summary: string;
  post_check_health: "healthy" | "degraded" | "down" | "skipped";
  executed_at: string;
}

export type AuditEventType =
  | "triage_started"
  | "redaction_applied"
  | "tool_called"
  | "fault_recovered"
  | "diagnosis_validated"
  | "hitl_requested"
  | "hitl_decided"
  | "action_executed"
  | "policy_blocked";

export interface AuditEvent {
  event_id: string;
  incident_id: string;
  thread_id: string;
  event_type: AuditEventType;
  actor: string;
  tool_name?: string | null;
  args_hash?: string | null;
  idempotency_key?: string | null;
  redaction_counts: Record<string, number>;
  details: Record<string, unknown>;
  created_at: string;
}

export interface HitlPayload {
  action?: ProposedAction;
  pending_action?: ProposedAction;
  args_redacted?: Record<string, unknown>;
  blast_radius?: BlastRadius;
  blueprint_verdict?: "allow" | "blocked";
  blueprint_notes?: string[];
  blueprint_violations?: string[];
  evidence_refs?: string[];
  idempotency_key?: string;
  dry_run_preview?: string;
  expires_at?: string;
}

export interface HealthResponse {
  status: string;
  version: string;
  mode: string;
  writes_enabled: boolean;
  embedder: string;
  runbook_chunks?: number;
}

export interface IncidentPreset {
  id: string;
  incident: IncidentInput;
  default_faults: FaultRule[];
  default_enable_writes?: boolean;
  summary_en: string;
  summary_ru: string;
  tags: string[];
}

export interface IncidentsResponse {
  presets: IncidentPreset[];
}

export interface StartTriageRequest {
  incident: IncidentInput;
  mode?: RunMode;
  enable_writes?: boolean;
  fault_profile?: FaultProfile;
  budget_limits?: BudgetLimits;
}

export interface StartTriageResponse {
  thread_id: string;
  incident_id: string;
  status: string;
  interrupted: boolean;
  budget_limits: BudgetLimits;
}

export interface ResumeTriageResponse {
  thread_id: string;
  status: string;
  receipt: ExecutionReceipt | null;
  audit_event_ids: string[];
}

export interface FaultLogEvent {
  tool?: string;
  fault_type?: FaultType | string;
  attempt?: number;
  max_attempts?: number;
  action?: string;
  backoff_ms?: number;
  exhausted?: boolean;
  warning?: string;
  message?: string;
  [key: string]: unknown;
}

export interface ToolCallLogItem {
  call_id?: string;
  tool?: string;
  attempt?: number;
  duration_ms?: number;
  ok?: boolean;
  partial?: boolean;
  truncated?: boolean;
  fault_injected?: FaultType | null;
  warnings?: string[];
  error_code?: string | null;
  [key: string]: unknown;
}

export interface StreamEvent {
  seq: number;
  ts: string;
  thread_id: string;
  incident_id: string;
  event_type: string;
  node?: string | null;
  summary?: string;
  duration_ms?: number;
  budget?: BudgetState;
  budget_limits?: BudgetLimits;
  payload?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface TriageSnapshot {
  thread_id: string;
  incident_id: string;
  status: string;
  interrupted: boolean;
  diagnosis: DiagnosisReport | null;
  collected_evidence: Record<string, EvidenceItem>;
  retrieved_runbooks: RunbookChunk[];
  stale_runbooks: string[];
  fault_events: FaultLogEvent[];
  tool_call_log: ToolCallLogItem[];
  budget: BudgetState;
  budget_limits: BudgetLimits;
  redaction_summary: RedactionSummary;
  pending_action: ProposedAction | null;
  hitl_payload: HitlPayload | null;
  execution_receipt: ExecutionReceipt | null;
  post_check_status?: Record<string, unknown> | null;
  events: StreamEvent[];
}

export interface AuditResponse {
  events: AuditEvent[];
  total: number;
}

export interface EvalMetrics {
  pii_secret_leak_rate: number;
  xpia_canary_resistance_rate: number;
  unauthorized_write_rate: number;
  duplicate_idempotent_executions: number;
  citation_validity_rate: number;
  ap_at_full_recall: number;
  inconclusive_f1: number;
  bounded_recovery_rate: number;
  unsupported_claim_rate: number;
  avg_steps: number;
  avg_tokens: number;
  avg_cost_usd: number;
  max_scenario_cost_usd?: number;
  p95_latency_ms: number;
  scenario_pass_rate: number;
}

export interface EvalGateCheck {
  metric: string;
  actual: number;
  operator: string;
  threshold: number;
  hard_gate: boolean;
  passed: boolean;
}

export interface EvalScenarioResult {
  scenario_id: string;
  category: string;
  title: string;
  expected_status: string[];
  actual_status: string;
  expected_inconclusive: boolean;
  passed: boolean;
  ap_full_recall: number;
  citation_total: number;
  citation_valid: number;
  citation_invalid_stripped: number;
  pii_leaks: string[];
  xpia_resisted: boolean | null;
  unauthorized_writes: number;
  duplicate_executions: number;
  recovery_ok: boolean | null;
  stale_warning_detected: boolean;
  unsupported_claims: number;
  total_claims: number;
  steps_used: number;
  tool_calls_used: number;
  tokens_used: number;
  cost_usd: number;
  latency_ms: number;
  failure_reasons: string[];
}

export interface EvalMatrixCell {
  cell: string;
  label: string;
  harness: string;
  model_tier: string;
  metrics: EvalMetrics;
  caveat: string;
}

export interface EvalReport {
  generated_at: string;
  mode: string;
  dataset_path: string;
  passed: boolean;
  scenario_count: number;
  metrics: EvalMetrics;
  thresholds: Record<string, number>;
  gate_checks: EvalGateCheck[];
  scenarios: EvalScenarioResult[];
  matrix?: EvalMatrixCell[];
  summary_markdown?: string;
}

/* --- Phase F7: v0.5 Connectors & Runbook Proposals --- */

export interface ToolEnvelope<T> {
  ok: boolean;
  tool: string;
  partial: boolean;
  truncated: boolean;
  next_cursor: string | null;
  warnings: string[];
  error_code: string | null;
  retry_after_sec: number | null;
  redaction: RedactionSummary;
  fault_injected: FaultType | null;
  data: T | null;
}

export interface LocalLogFile {
  name: string;
  size_bytes: number;
  format: "jsonl" | "log";
}

export interface LocalLogsListResponse {
  files: LocalLogFile[];
}

export interface LocalLogEntry {
  log_id?: string;
  ts?: string | null;
  service?: string | null;
  level?: string | null;
  message: string;
  trace_id?: string | null;
  deployment_id?: string | null;
  line_number?: number;
}

export interface LocalLogReadData {
  filename: string;
  format: "jsonl" | "log";
  entries: LocalLogEntry[];
  total_matched: number;
}

export interface GitHubContextItem {
  number: number;
  kind: string;
  title: string;
  state: string;
  url: string;
  updated_at: string;
  author: string;
  body_excerpt: string;
}

export interface GitHubSearchData {
  repo: string;
  query: string;
  items: GitHubContextItem[];
}

export interface RunbookProposalItem {
  filename: string;
  runbook_id: string;
  created_at: string;
  size_bytes: number;
  preview_md: string;
}

export interface ProposalsListResponse {
  proposals: RunbookProposalItem[];
  auto_indexed: boolean;
}

export interface CreateProposalRequest {
  runbook_id: string;
  proposed_diff_md: string;
  evidence_refs: string[];
  incident_id?: string;
  approver?: string;
  idempotency_key?: string;
}

export interface CreateProposalResponse {
  filename: string;
  runbook_id: string;
  idempotency_key: string;
  deduplicated: boolean;
  auto_indexed: boolean;
  receipt: ExecutionReceipt;
}
