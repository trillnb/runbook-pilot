import { AlertTriangle, CheckCircle2, HelpCircle, ShieldOff } from "lucide-react";
import { useI18n } from "../i18n";
import { TokenizedText } from "../lib/tokenizer";
import type { DiagnosisReport } from "../types/api";

interface DiagnosisPanelProps {
  diagnosis: DiagnosisReport | null;
  onJumpToRef: (refId: string) => void;
}

export function DiagnosisPanel({ diagnosis, onJumpToRef }: DiagnosisPanelProps) {
  const { t } = useI18n();

  if (!diagnosis) {
    return (
      <section className="card" aria-labelledby="diagnosis-heading" data-testid="diagnosis-panel">
        <h2 id="diagnosis-heading" className="card-title">
          {t.diagnosis.title}
        </h2>
        <p className="muted-note" data-testid="diagnosis-empty">
          {t.diagnosis.empty}
        </p>
      </section>
    );
  }

  const StatusIcon =
    diagnosis.status === "diagnosed"
      ? CheckCircle2
      : diagnosis.status === "inconclusive"
        ? HelpCircle
        : AlertTriangle;

  return (
    <section className="card" aria-labelledby="diagnosis-heading" data-testid="diagnosis-panel">
      <div className="card-header">
        <h2 id="diagnosis-heading" className="card-title">
          {t.diagnosis.title}
        </h2>
        <div className="verdict-row">
          <span
            className="status-badge"
            data-status={diagnosis.status}
            data-testid="diagnosis-status"
          >
            <StatusIcon size={14} strokeWidth={1.5} aria-hidden="true" />
            <span>{t.diagnosis.statusLabels[diagnosis.status]}</span>
          </span>
          <span className="meta-tag" data-testid="diagnosis-confidence">
            {t.diagnosis.confidenceLabel}: {t.diagnosis.confidenceValues[diagnosis.confidence]}
          </span>
        </div>
      </div>

      {diagnosis.status === "inconclusive" && (
        <div className="inconclusive-callout" data-testid="inconclusive-callout">
          {t.diagnosis.inconclusiveNote}
        </div>
      )}

      <p className="root-cause-summary" data-testid="diagnosis-summary">
        <TokenizedText text={diagnosis.root_cause_summary} onCitationClick={onJumpToRef} />
      </p>

      {(diagnosis.root_cause_component || diagnosis.escalation_target) && (
        <div className="meta-kv-row">
          {diagnosis.root_cause_component && (
            <span className="meta-tag">
              {t.diagnosis.componentLabel}:{" "}
              <span className="mono" translate="no" style={{ marginLeft: 6 }}>
                {diagnosis.root_cause_component}
              </span>
            </span>
          )}
          {diagnosis.escalation_target && (
            <span className="meta-tag">
              {t.diagnosis.escalationLabel}:{" "}
              <span className="mono" translate="no" style={{ marginLeft: 6 }}>
                {diagnosis.escalation_target}
              </span>
            </span>
          )}
        </div>
      )}

      <div className="sub-section">
        <h3 className="sub-heading">{t.diagnosis.claimsTitle}</h3>
        {diagnosis.claims.length === 0 ? (
          <p className="muted-note">{t.diagnosis.noClaims}</p>
        ) : (
          <ul className="claims-list" data-testid="diagnosis-claims">
            {diagnosis.claims.map((claim, idx) => (
              <li key={idx} className="claim-item">
                <p className="claim-statement">
                  <TokenizedText text={claim.statement} onCitationClick={onJumpToRef} />
                </p>
                <div className="claim-refs-row">
                  <span
                    className="meta-tag"
                    data-tone={claim.verified ? "pass" : "warn"}
                  >
                    {claim.verified ? t.diagnosis.verified : t.diagnosis.unverified}
                  </span>
                  {claim.evidence_refs.map((refId) => (
                    <button
                      key={refId}
                      type="button"
                      className="cite-chip"
                      translate="no"
                      title={`${t.diagnosis.jumpToEvidence}: ${refId}`}
                      data-testid={`cite-chip-${refId}`}
                      onClick={() => onJumpToRef(refId)}
                    >
                      [{refId}]
                    </button>
                  ))}
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>

      {diagnosis.missing_data.length > 0 && (
        <div className="sub-section" data-testid="diagnosis-missing-data">
          <h3 className="sub-heading">{t.diagnosis.missingDataTitle}</h3>
          <ul className="plain-list">
            {diagnosis.missing_data.map((item, idx) => (
              <li key={idx}>
                <TokenizedText text={item} onCitationClick={onJumpToRef} />
              </li>
            ))}
          </ul>
        </div>
      )}

      {diagnosis.stale_runbooks_detected.length > 0 && (
        <div className="sub-section" data-testid="diagnosis-stale-runbooks">
          <h3 className="sub-heading" style={{ color: "var(--status-warn)" }}>
            {t.diagnosis.staleRunbooksTitle}
          </h3>
          <div className="claim-refs-row">
            {diagnosis.stale_runbooks_detected.map((rb) => {
              const cleanRef = rb.replace(/\s*:\s*\[STALE.*$/i, "").trim();
              const targetRef = cleanRef.startsWith("RB:") ? cleanRef : `RB:${cleanRef}`;
              return (
                <button
                  key={rb}
                  type="button"
                  className="meta-tag mono"
                  data-tone="warn"
                  translate="no"
                  style={{ cursor: "pointer" }}
                  onClick={() => onJumpToRef(targetRef)}
                >
                  <AlertTriangle size={12} strokeWidth={1.5} aria-hidden="true" style={{ marginRight: 4 }} />
                  {rb}
                </button>
              );
            })}
          </div>
        </div>
      )}

      {diagnosis.invalid_citations_stripped.length > 0 && (
        <div className="sub-section" data-testid="diagnosis-stripped-citations">
          <h3 className="sub-heading" style={{ color: "var(--status-fail)" }}>
            <ShieldOff size={12} strokeWidth={1.5} aria-hidden="true" style={{ marginRight: 4, verticalAlign: "middle" }} />
            {t.diagnosis.strippedCitationsTitle}
          </h3>
          <div className="claim-refs-row">
            {diagnosis.invalid_citations_stripped.map((ref) => (
              <span key={ref} className="meta-tag mono" data-tone="fail" translate="no">
                {ref}
              </span>
            ))}
          </div>
        </div>
      )}

      {diagnosis.recommended_steps.length > 0 && (
        <div className="sub-section">
          <h3 className="sub-heading">{t.diagnosis.recommendedTitle}</h3>
          <ol className="plain-list">
            {diagnosis.recommended_steps.map((step, idx) => (
              <li key={idx}>
                <TokenizedText text={step} onCitationClick={onJumpToRef} />
              </li>
            ))}
          </ol>
        </div>
      )}
    </section>
  );
}
