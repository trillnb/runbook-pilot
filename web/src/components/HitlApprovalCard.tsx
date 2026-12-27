import { AlertTriangle, Check, Copy, RotateCcw, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { useState } from "react";
import { useI18n } from "../i18n";
import { TokenizedText } from "../lib/tokenizer";
import type {
  ApprovalDecision,
  ExecutionReceipt,
  HitlPayload,
  ProposedAction,
} from "../types/api";

interface HitlApprovalCardProps {
  interrupted: boolean;
  pendingAction: ProposedAction | null;
  hitlPayload: HitlPayload | null;
  receipt: ExecutionReceipt | null;
  isSubmitting: boolean;
  submitError: string | null;
  onSubmitDecision: (decision: ApprovalDecision) => void;
  onJumpToRef: (refId: string) => void;
}

export function HitlApprovalCard({
  interrupted,
  pendingAction,
  hitlPayload,
  receipt,
  isSubmitting,
  submitError,
  onSubmitDecision,
  onJumpToRef,
}: HitlApprovalCardProps) {
  const { t, formatDateTime } = useI18n();
  const [approver, setApprover] = useState("oncall-lead");
  const [reason, setReason] = useState("");
  const [overrideBlueprint, setOverrideBlueprint] = useState(false);
  const [copiedKey, setCopiedKey] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [lastSubmitted, setLastSubmitted] = useState<ApprovalDecision | null>(null);

  const action: ProposedAction | null =
    pendingAction ?? hitlPayload?.pending_action ?? hitlPayload?.action ?? null;

  if (!action && !receipt) return null;

  const violations =
    action?.blueprint_violations ??
    hitlPayload?.blueprint_violations ??
    hitlPayload?.blueprint_notes ??
    [];
  const hasViolations = violations.length > 0;
  const verdict: "allow" | "blocked" =
    hitlPayload?.blueprint_verdict ?? (hasViolations ? "blocked" : "allow");
  const idempotencyKey =
    action?.idempotency_key ?? hitlPayload?.idempotency_key ?? receipt?.idempotency_key ?? "";
  const blastRadius = action?.blast_radius ?? hitlPayload?.blast_radius ?? "medium";
  const preview = action?.dry_run_preview ?? hitlPayload?.dry_run_preview ?? "";
  const args = action?.args ?? hitlPayload?.args_redacted ?? {};
  const refs = action?.evidence_refs ?? hitlPayload?.evidence_refs ?? [];

  const canApprove =
    !isSubmitting &&
    approver.trim().length >= 2 &&
    (!hasViolations || (overrideBlueprint && reason.trim().length > 0));

  const handleCopyKey = () => {
    if (!idempotencyKey || !navigator.clipboard?.writeText) return;
    void navigator.clipboard.writeText(idempotencyKey).then(
      () => {
        setCopiedKey(true);
        window.setTimeout(() => setCopiedKey(false), 1500);
      },
      () => {},
    );
  };

  const submit = (approved: boolean) => {
    setValidationError(null);
    const trimmedApprover = approver.trim();
    const trimmedReason = reason.trim();

    if (trimmedApprover.length < 2) {
      setValidationError(t.hitl.approverRequiredError);
      return;
    }
    if (approved && hasViolations && (!overrideBlueprint || !trimmedReason)) {
      setValidationError(t.hitl.overrideRequiredError);
      return;
    }

    const decision: ApprovalDecision = {
      approved,
      approver: trimmedApprover,
      reason: trimmedReason,
      override_blueprint: approved && hasViolations ? overrideBlueprint : false,
    };
    setLastSubmitted(decision);
    onSubmitDecision(decision);
  };

  const handleDuplicateResume = () => {
    if (isSubmitting) return;
    const replayDecision: ApprovalDecision = lastSubmitted ?? {
      approved: true,
      approver: approver.trim() || "oncall-lead",
      reason: reason.trim() || "idempotency check",
      override_blueprint: hasViolations && overrideBlueprint,
    };
    onSubmitDecision(replayDecision);
  };

  return (
    <section
      className="card hitl-card"
      data-verdict={verdict}
      aria-labelledby="hitl-heading"
      data-testid="hitl-card"
    >
      <div className="card-header">
        <h2 id="hitl-heading" className="card-title">
          {t.hitl.title}
        </h2>
        <span
          className="status-badge"
          data-status={verdict}
          data-testid="hitl-blueprint-verdict"
        >
          {verdict === "allow" ? (
            <ShieldCheck size={14} strokeWidth={1.5} aria-hidden="true" />
          ) : (
            <ShieldAlert size={14} strokeWidth={1.5} aria-hidden="true" />
          )}
          <span>
            {verdict === "allow" ? t.hitl.verdictAllow : t.hitl.verdictBlocked}
          </span>
        </span>
      </div>

      {action && (
        <>
          <div className="hitl-meta-grid">
            <div className="meta-cell">
              <span className="meta-cell-label">{t.hitl.toolLabel}</span>
              <span className="meta-cell-value mono" translate="no" data-testid="hitl-tool-name">
                {action.tool_name}
              </span>
            </div>
            <div className="meta-cell">
              <span className="meta-cell-label">{t.hitl.serviceLabel}</span>
              <span className="meta-cell-value mono" translate="no">
                {action.service}
              </span>
            </div>
            <div className="meta-cell">
              <span className="meta-cell-label">{t.hitl.blastRadiusLabel}</span>
              <span
                className="status-badge"
                data-status={blastRadius}
                data-testid="hitl-blast-radius"
                style={{ alignSelf: "flex-start" }}
              >
                {t.hitl.blastValues[blastRadius]}
              </span>
            </div>
          </div>

          <div className="sub-section">
            <h3 className="sub-heading">{t.hitl.reasonLabel}</h3>
            <p className="root-cause-summary" style={{ fontSize: "var(--text-sm)" }}>
              <TokenizedText text={action.reason} onCitationClick={onJumpToRef} />
            </p>
          </div>

          {hasViolations && (
            <div className="violations-box" role="alert" data-testid="hitl-violations">
              <div style={{ display: "inline-flex", alignItems: "center", gap: 6, fontWeight: 500, fontSize: "var(--text-sm)", color: "var(--status-fail)" }}>
                <AlertTriangle size={15} strokeWidth={1.5} aria-hidden="true" />
                <span>{t.hitl.violationsTitle}</span>
              </div>
              <ul className="plain-list" style={{ color: "var(--text-primary)" }}>
                {violations.map((v, i) => (
                  <li key={i}>{v}</li>
                ))}
              </ul>
            </div>
          )}

          {preview && (
            <div className="sub-section">
              <h3 className="sub-heading">{t.hitl.previewLabel}</h3>
              <pre className="code-block" data-testid="hitl-dry-run-preview">
                <TokenizedText text={preview} />
              </pre>
            </div>
          )}

          {Object.keys(args).length > 0 && (
            <div className="sub-section">
              <h3 className="sub-heading">{t.hitl.argsLabel}</h3>
              <pre className="code-block">
                <TokenizedText text={JSON.stringify(args, null, 2)} />
              </pre>
            </div>
          )}

          {refs.length > 0 && (
            <div className="sub-section">
              <h3 className="sub-heading">{t.hitl.evidenceRefsLabel}</h3>
              <div className="claim-refs-row">
                {refs.map((refId) => (
                  <button
                    key={refId}
                    type="button"
                    className="cite-chip"
                    translate="no"
                    onClick={() => onJumpToRef(refId)}
                  >
                    [{refId}]
                  </button>
                ))}
              </div>
            </div>
          )}
        </>
      )}

      {idempotencyKey && (
        <div className="sub-section">
          <h3 className="sub-heading">{t.hitl.idempotencyLabel}</h3>
          <div className="key-copy-row">
            <span className="key-copy-val" translate="no" data-testid="hitl-idempotency-key">
              {idempotencyKey}
            </span>
            <button
              type="button"
              className="btn-secondary"
              style={{ height: 28, fontSize: "var(--text-xs)", padding: "0 10px" }}
              data-testid="copy-idempotency-btn"
              onClick={handleCopyKey}
            >
              {copiedKey ? (
                <Check size={13} strokeWidth={1.5} aria-hidden="true" />
              ) : (
                <Copy size={13} strokeWidth={1.5} aria-hidden="true" />
              )}
              <span>{copiedKey ? t.hitl.copiedKey : t.hitl.copyKey}</span>
            </button>
          </div>
        </div>
      )}

      {!interrupted && !receipt && action && (
        <div
          className="inconclusive-callout"
          role="status"
          data-testid="hitl-readonly-advisory"
        >
          <strong style={{ color: "var(--text-primary)", fontWeight: 500, display: "block", marginBottom: 4 }}>
            {t.hitl.readOnlyAdvisoryTitle}
          </strong>
          {t.hitl.readOnlyAdvisoryNote}
        </div>
      )}

      {interrupted && !receipt && action && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit(true);
          }}
          style={{ display: "flex", flexDirection: "column", gap: "var(--space-3)" }}
        >
          <div className="hitl-form-grid">
            <div className="field-group">
              <label className="field-label" htmlFor="hitl-approver">
                {t.hitl.approverLabel}
              </label>
              <input
                id="hitl-approver"
                name="approver"
                type="text"
                autoComplete="off"
                spellCheck={false}
                className="text-input mono"
                data-testid="hitl-approver-input"
                placeholder={t.hitl.approverPlaceholder}
                value={approver}
                onChange={(e) => setApprover(e.target.value)}
              />
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="hitl-reason">
                {t.hitl.decisionReasonLabel}
              </label>
              <input
                id="hitl-reason"
                name="reason"
                type="text"
                autoComplete="off"
                className="text-input"
                data-testid="hitl-reason-input"
                placeholder={t.hitl.decisionReasonPlaceholder}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
            </div>
          </div>

          {hasViolations && (
            <label
              className="toggle-row"
              data-checked={overrideBlueprint ? "true" : "false"}
              data-testid="hitl-override-checkbox"
            >
              <input
                type="checkbox"
                name="override_blueprint"
                checked={overrideBlueprint}
                onChange={(e) => setOverrideBlueprint(e.target.checked)}
              />
              <span>{t.hitl.overrideLabel}</span>
            </label>
          )}

          {(validationError || submitError) && (
            <p className="field-error" role="alert" data-testid="hitl-error">
              {validationError ?? submitError}
            </p>
          )}

          <div className="hitl-actions-row">
            <button
              type="submit"
              className="btn-primary"
              disabled={!canApprove}
              data-testid="hitl-approve-btn"
            >
              <Check size={15} strokeWidth={1.75} aria-hidden="true" />
              <span>{isSubmitting ? t.hitl.submitting : t.hitl.approveButton}</span>
            </button>
            <button
              type="button"
              className="btn-danger"
              disabled={isSubmitting || approver.trim().length < 2}
              data-testid="hitl-reject-btn"
              onClick={() => submit(false)}
            >
              <X size={15} strokeWidth={1.75} aria-hidden="true" />
              <span>{isSubmitting ? t.hitl.submitting : t.hitl.rejectButton}</span>
            </button>
          </div>
        </form>
      )}

      {receipt && (
        <div className="receipt-box" data-testid="hitl-receipt">
          <div className="card-header">
            <h3 className="card-title" style={{ fontSize: "var(--text-sm)" }}>
              {t.hitl.receiptTitle}
            </h3>
            <span
              className="status-badge"
              data-status={receipt.status}
              data-testid="hitl-receipt-status"
            >
              {t.hitl.receiptStatus[receipt.status]}
            </span>
          </div>

          <p className="root-cause-summary" style={{ fontSize: "var(--text-sm)" }}>
            <TokenizedText text={receipt.output_summary} />
          </p>

          <div className="meta-kv-row">
            <span className="meta-tag">
              {t.hitl.postCheckLabel}:{" "}
              <span
                className="mono"
                style={{
                  marginLeft: 6,
                  color:
                    receipt.post_check_health === "healthy"
                      ? "var(--status-pass)"
                      : receipt.post_check_health === "down"
                        ? "var(--status-fail)"
                        : "var(--text-primary)",
                }}
              >
                {t.hitl.postCheckValues[receipt.post_check_health]}
              </span>
            </span>
            <span className="meta-tag mono tabular">{formatDateTime(receipt.executed_at)}</span>
          </div>

          {submitError && (
            <p className="field-error" role="alert">
              {submitError}
            </p>
          )}

          <div className="hitl-actions-row">
            <button
              type="button"
              className="btn-secondary"
              disabled={isSubmitting}
              data-testid="hitl-double-resume-btn"
              onClick={handleDuplicateResume}
            >
              <RotateCcw size={14} strokeWidth={1.5} aria-hidden="true" />
              <span>{isSubmitting ? t.hitl.submitting : t.hitl.testDoubleResume}</span>
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
