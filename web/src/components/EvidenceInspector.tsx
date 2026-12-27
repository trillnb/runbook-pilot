import { AlertTriangle, CheckCircle2, Lock, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useI18n } from "../i18n";
import { TokenizedText, useTokenHighlight } from "../lib/tokenizer";
import type {
  EvidenceItem,
  FaultLogEvent,
  RedactionSummary,
  RunbookChunk,
} from "../types/api";

type EvidenceFilter = "all" | "log" | "metric" | "deploy" | "status" | "runbook";

interface EvidenceInspectorProps {
  evidenceMap: Record<string, EvidenceItem>;
  runbooks: RunbookChunk[];
  redaction: RedactionSummary;
  faultEvents: FaultLogEvent[];
  highlightedRef: string | null;
  onSelectCitation: (refId: string) => void;
}

export function EvidenceInspector({
  evidenceMap,
  runbooks,
  redaction,
  faultEvents,
  highlightedRef,
  onSelectCitation,
}: EvidenceInspectorProps) {
  const { t, formatNumber, formatTime } = useI18n();
  const { pinnedToken, copiedToken, clearHighlight } = useTokenHighlight();
  const [filter, setFilter] = useState<EvidenceFilter>("all");
  const itemRefs = useRef<Map<string, HTMLElement>>(new Map());

  const runbookByRef = useMemo(() => {
    const map = new Map<string, RunbookChunk>();
    for (const rb of runbooks) {
      map.set(rb.rb_ref, rb);
      map.set(`RB:${rb.rb_ref}`, rb);
    }
    return map;
  }, [runbooks]);

  const items = useMemo(() => {
    const all = Object.values(evidenceMap);
    if (filter === "all") return all;
    return all.filter((item) => item.source === filter);
  }, [evidenceMap, filter]);

  useEffect(() => {
    if (!highlightedRef) return;
    const match = evidenceMap[highlightedRef];
    if (match && filter !== "all" && filter !== match.source) {
      setFilter("all");
    }
    const timer = window.setTimeout(() => {
      const el = itemRefs.current.get(highlightedRef);
      el?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }, 40);
    return () => window.clearTimeout(timer);
  }, [highlightedRef, evidenceMap, filter]);

  const entityEntries = Object.entries(redaction.entities).filter(([, count]) => count > 0);
  const totalRedacted = entityEntries.reduce((sum, [, count]) => sum + count, 0);

  const filterKeys: EvidenceFilter[] = ["all", "log", "metric", "deploy", "status", "runbook"];

  return (
    <section className="card" aria-labelledby="evidence-heading" data-testid="evidence-panel">
      <div className="card-header">
        <h2 id="evidence-heading" className="card-title">
          {t.evidence.title}
        </h2>
        <span className="meta-tag mono tabular" data-testid="evidence-count">
          {Object.keys(evidenceMap).length}
        </span>
      </div>

      {/* Redaction summary strip */}
      <div className="redaction-strip" data-testid="redaction-summary">
        <div className="card-header" style={{ gap: 8 }}>
          <span
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 6,
              fontSize: "var(--text-xs)",
              fontWeight: 500,
              color: "var(--text-secondary)",
            }}
          >
            <Lock size={13} strokeWidth={1.5} aria-hidden="true" />
            <span>{t.evidence.redactionTitle}</span>
          </span>
          <span className="meta-tag mono tabular">
            {totalRedacted > 0
              ? `${formatNumber(totalRedacted)} ${t.evidence.redactionTotal}`
              : t.evidence.redactionClean}
          </span>
        </div>

        {entityEntries.length > 0 && (
          <div className="meta-kv-row">
            {entityEntries.map(([entity, count]) => (
              <span key={entity} className="meta-tag mono tabular" translate="no">
                {entity}: {count}
              </span>
            ))}
            <span className="meta-tag mono" style={{ color: "var(--text-muted)" }}>
              {t.evidence.redactionRuleset} v{redaction.ruleset_version}
            </span>
          </div>
        )}

        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
          }}
        >
          <span className="rail-hint">{t.evidence.correlationHint}</span>
          {(pinnedToken || copiedToken) && (
            <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              {copiedToken && (
                <span className="meta-tag" data-tone="pass" role="status" aria-live="polite">
                  {t.evidence.copiedToken}: <span className="mono">{copiedToken}</span>
                </span>
              )}
              {pinnedToken && (
                <button
                  type="button"
                  className="filter-btn"
                  data-testid="clear-token-highlight"
                  onClick={clearHighlight}
                >
                  <X size={12} strokeWidth={1.5} aria-hidden="true" style={{ verticalAlign: "middle", marginRight: 4 }} />
                  {t.evidence.clearHighlight}
                </button>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Source filters */}
      <div className="filter-strip" role="group" aria-label={t.evidence.title}>
        {filterKeys.map((key) => (
          <button
            key={key}
            type="button"
            className="filter-btn"
            aria-pressed={filter === key}
            data-testid={`evidence-filter-${key}`}
            onClick={() => setFilter(key)}
          >
            {t.evidence.filters[key]}
          </button>
        ))}
      </div>

      {/* Evidence items list */}
      {items.length === 0 ? (
        <p className="muted-note" data-testid="evidence-empty">
          {t.evidence.empty}
        </p>
      ) : (
        <div className="evidence-list" data-testid="evidence-list">
          {items.map((item) => {
            const rb =
              item.source === "runbook"
                ? runbookByRef.get(item.ref_id) ??
                  runbookByRef.get(item.ref_id.replace(/^RB:/, ""))
                : undefined;
            const isStale = Boolean(rb?.is_stale || item.metadata?.is_stale);
            const isHighlighted = highlightedRef === item.ref_id;

            return (
              <article
                key={item.ref_id}
                ref={(el) => {
                  if (el) itemRefs.current.set(item.ref_id, el);
                  else itemRefs.current.delete(item.ref_id);
                }}
                id={`evidence-${item.ref_id}`}
                className="evidence-item"
                data-highlighted={isHighlighted ? "true" : "false"}
                data-stale={isStale ? "true" : "false"}
                data-testid={`evidence-item-${item.ref_id}`}
              >
                <div className="evidence-item-head">
                  <span className="evidence-ref" translate="no">
                    [{item.ref_id}]
                  </span>
                  <div className="meta-kv-row">
                    {item.source === "runbook" && (
                      <span
                        className="meta-tag"
                        data-tone={isStale ? "warn" : "pass"}
                        data-testid={isStale ? "runbook-stale-badge" : "runbook-fresh-badge"}
                      >
                        {isStale ? (
                          <AlertTriangle size={12} strokeWidth={1.5} aria-hidden="true" style={{ marginRight: 4 }} />
                        ) : (
                          <CheckCircle2 size={12} strokeWidth={1.5} aria-hidden="true" style={{ marginRight: 4 }} />
                        )}
                        {isStale ? t.evidence.staleWarning : t.evidence.freshBadge}
                        {rb ? ` · ${rb.age_days}${t.evidence.daysAgo}` : ""}
                      </span>
                    )}
                    {rb && (
                      <span className="meta-tag mono tabular">
                        {t.evidence.rrfLabel} {rb.rrf_score.toFixed(3)}
                      </span>
                    )}
                    {item.timestamp && (
                      <span className="meta-tag mono tabular">
                        {formatTime(item.timestamp)}
                      </span>
                    )}
                  </div>
                </div>

                {rb && (
                  <div className="rail-hint">
                    <span>{rb.title}</span> — <span>{rb.section}</span> (
                    {t.evidence.ownerLabel}: <span translate="no">{rb.owner}</span>,{" "}
                    {t.evidence.verifiedLabel}: <span translate="no">{rb.last_verified_date}</span>,{" "}
                    {t.evidence.ttlLabel} {rb.ttl_days}d)
                  </div>
                )}

                <p className="evidence-body">
                  <TokenizedText text={item.summary} onCitationClick={onSelectCitation} />
                </p>
              </article>
            );
          })}
        </div>
      )}

      {/* Fault recovery log */}
      <div className="sub-section" data-testid="fault-recovery-log">
        <h3 className="sub-heading">{t.evidence.faultRecoveryTitle}</h3>
        {faultEvents.length === 0 ? (
          <p className="rail-hint">{t.evidence.noFaults}</p>
        ) : (
          <div className="evidence-list" style={{ maxHeight: 180 }}>
            {faultEvents.map((fe, idx) => {
              const exhausted = Boolean(fe.exhausted);
              return (
                <div
                  key={idx}
                  className="evidence-item"
                  data-testid={`fault-event-${idx}`}
                >
                  <div className="evidence-item-head">
                    <span className="evidence-ref" translate="no">
                      {String(fe.tool ?? "tool")} · {String(fe.fault_type ?? "fault")}
                    </span>
                    <span className="meta-tag" data-tone={exhausted ? "fail" : "warn"}>
                      {exhausted ? t.evidence.exhaustedLabel : t.evidence.recoveredLabel}
                      {fe.attempt != null ? ` (${t.evidence.attemptLabel} ${String(fe.attempt)})` : ""}
                    </span>
                  </div>
                  {(fe.action || fe.warning || fe.message) && (
                    <span className="rail-hint">
                      {String(fe.action ?? "")}
                      {fe.warning || fe.message ? ` — ${String(fe.warning ?? fe.message)}` : ""}
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}
