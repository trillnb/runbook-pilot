import { AlertTriangle, CheckCircle2, Clock, PauseCircle, ShieldAlert } from "lucide-react";
import { useI18n } from "../i18n";
import type { BudgetLimits, BudgetState, StreamEvent } from "../types/api";

interface TimelineAndBudgetProps {
  threadId: string | null;
  events: StreamEvent[];
  budget: BudgetState;
  budgetLimits: BudgetLimits;
}

function Meter({
  label,
  valueText,
  limitText,
  ratio,
  testId,
}: {
  label: string;
  valueText: string;
  limitText: string;
  ratio: number;
  testId: string;
}) {
  const clamped = Math.max(0, Math.min(1, Number.isFinite(ratio) ? ratio : 0));
  const isWarn = clamped >= 0.75 && clamped < 1;
  const isFull = clamped >= 1;

  return (
    <div className="budget-meter" data-testid={testId}>
      <div className="budget-label-row">
        <span className="budget-name">{label}</span>
        <span className="budget-val mono tabular">
          {valueText} / {limitText}
        </span>
      </div>
      <div
        className="meter-track"
        role="progressbar"
        aria-label={label}
        aria-valuenow={Math.round(clamped * 100)}
        aria-valuemin={0}
        aria-valuemax={100}
      >
        <div
          className="meter-fill"
          data-warn={isWarn ? "true" : "false"}
          data-full={isFull ? "true" : "false"}
          style={{ transform: `scaleX(${clamped})` }}
        />
      </div>
    </div>
  );
}

export function TimelineAndBudget({
  threadId,
  events,
  budget,
  budgetLimits,
}: TimelineAndBudgetProps) {
  const { t, formatNumber, formatUsd, formatTime } = useI18n();

  const nodeLabel = (node?: string | null, fallbackType?: string): string => {
    if (node) {
      const dict = t.timeline.nodeLabels as Record<string, string>;
      if (dict[node]) return dict[node];
      return node;
    }
    return fallbackType ?? "event";
  };

  const getEventSummary = (evt: StreamEvent): string => {
    if (typeof evt.summary === "string" && evt.summary) return evt.summary;
    const payload = evt.payload;
    if (payload && typeof payload.summary === "string") return payload.summary;
    if (evt.event_type === "fault_recovered") {
      const tool = String(evt.tool ?? payload?.tool ?? "");
      const ft = String(evt.fault_type ?? payload?.fault_type ?? "");
      return `${tool} — ${ft}`;
    }
    if (evt.event_type === "redaction_applied") {
      const red = (evt.summary && typeof evt.summary === "object"
        ? evt.summary
        : payload?.summary) as { entities?: Record<string, number> } | undefined;
      if (red?.entities) {
        const total = Object.values(red.entities).reduce((acc, n) => acc + n, 0);
        return `${total} ${t.evidence.redactionTotal}`;
      }
    }
    if (evt.event_type === "hitl_interrupt") {
      return t.stream.interrupted;
    }
    if (evt.event_type === "run_completed") {
      const st = String(evt.final_status ?? payload?.final_status ?? "");
      return st ? st : t.stream.closed;
    }
    return evt.event_type;
  };

  const renderIcon = (evt: StreamEvent) => {
    if (evt.event_type === "fault_recovered") {
      return <AlertTriangle size={14} strokeWidth={1.5} aria-hidden="true" style={{ color: "var(--accent)" }} />;
    }
    if (evt.event_type === "hitl_interrupt") {
      return <PauseCircle size={14} strokeWidth={1.5} aria-hidden="true" style={{ color: "var(--accent)" }} />;
    }
    if (evt.event_type === "run_error") {
      return <ShieldAlert size={14} strokeWidth={1.5} aria-hidden="true" style={{ color: "var(--status-fail)" }} />;
    }
    if (evt.event_type === "run_completed" || evt.event_type === "node_completed") {
      return <CheckCircle2 size={14} strokeWidth={1.5} aria-hidden="true" style={{ color: "var(--status-pass)" }} />;
    }
    return <Clock size={14} strokeWidth={1.5} aria-hidden="true" style={{ color: "var(--text-muted)" }} />;
  };

  return (
    <div className="console-grid-top">
      <section className="card card-compact" aria-labelledby="timeline-heading" data-testid="timeline-panel">
        <div className="card-header">
          <h2 id="timeline-heading" className="card-title">
            {t.timeline.title}
          </h2>
          {threadId && (
            <span className="meta-tag mono" translate="no" data-testid="active-thread-id">
              {t.timeline.threadLabel}: {threadId.slice(0, 14)}
            </span>
          )}
        </div>

        {events.length === 0 ? (
          <p className="muted-note" data-testid="timeline-empty">
            {t.timeline.empty}
          </p>
        ) : (
          <ol className="timeline-list" data-testid="timeline-list">
            {events.map((evt, idx) => {
              const isHighlighted =
                evt.event_type === "hitl_interrupt" ||
                evt.event_type === "fault_recovered" ||
                evt.event_type === "run_error";
              const summary = getEventSummary(evt);
              return (
                <li
                  key={`${evt.seq}-${evt.event_type}-${idx}`}
                  className="timeline-row"
                  data-highlight={isHighlighted ? "true" : "false"}
                  data-testid={`timeline-event-${evt.event_type}`}
                >
                  <span className="timeline-seq mono tabular">{evt.seq}</span>
                  <div className="timeline-main">
                    <span
                      className="timeline-node-name"
                      style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
                    >
                      {renderIcon(evt)}
                      <span>{nodeLabel(evt.node, evt.event_type)}</span>
                    </span>
                    {summary && summary !== evt.event_type && (
                      <span className="timeline-summary">{summary}</span>
                    )}
                  </div>
                  <span className="timeline-time mono tabular">{formatTime(evt.ts)}</span>
                </li>
              );
            })}
          </ol>
        )}
      </section>

      <section className="card card-compact" aria-labelledby="budget-heading" data-testid="budget-panel">
        <div className="card-header">
          <h2 id="budget-heading" className="card-title">
            {t.budget.title}
          </h2>
          {budget.exhausted_reason && (
            <span className="meta-tag" data-tone="fail" data-testid="budget-exhausted-badge">
              {t.budget.exhausted}
            </span>
          )}
        </div>

        <div className="budget-grid">
          <Meter
            label={t.budget.steps}
            valueText={formatNumber(budget.steps_used)}
            limitText={formatNumber(budgetLimits.max_graph_steps)}
            ratio={budget.steps_used / budgetLimits.max_graph_steps}
            testId="budget-steps"
          />
          <Meter
            label={t.budget.toolCalls}
            valueText={formatNumber(budget.tool_calls_used)}
            limitText={formatNumber(budgetLimits.max_tool_calls)}
            ratio={budget.tool_calls_used / budgetLimits.max_tool_calls}
            testId="budget-tool-calls"
          />
          <Meter
            label={t.budget.tokens}
            valueText={formatNumber(budget.tokens_used)}
            limitText={formatNumber(budgetLimits.max_tokens_total)}
            ratio={budget.tokens_used / budgetLimits.max_tokens_total}
            testId="budget-tokens"
          />
          <Meter
            label={t.budget.costUsd}
            valueText={formatUsd(budget.cost_usd)}
            limitText={formatUsd(budgetLimits.max_cost_usd)}
            ratio={budget.cost_usd / budgetLimits.max_cost_usd}
            testId="budget-cost"
          />
          <Meter
            label={t.budget.elapsed}
            valueText={`${formatNumber(budget.elapsed_seconds, 1)}s`}
            limitText={`${formatNumber(budgetLimits.max_wall_seconds, 1)}s`}
            ratio={budget.elapsed_seconds / budgetLimits.max_wall_seconds}
            testId="budget-elapsed"
          />
        </div>
      </section>
    </div>
  );
}
