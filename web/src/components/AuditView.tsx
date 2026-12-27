import { RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useI18n } from "../i18n";
import { getAuditEvents } from "../lib/api";
import type { AuditEvent } from "../types/api";

interface AuditViewProps {
  initialThreadFilter?: string;
}

export function AuditView({ initialThreadFilter = "" }: AuditViewProps) {
  const { t, formatDateTime, formatNumber } = useI18n();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [threadInput, setThreadInput] = useState(initialThreadFilter);
  const [incidentInput, setIncidentInput] = useState("");
  const [appliedThread, setAppliedThread] = useState(initialThreadFilter);
  const [appliedIncident, setAppliedIncident] = useState("");

  const load = useCallback(
    (threadId: string, incidentId: string, signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      getAuditEvents(
        {
          threadId: threadId || undefined,
          incidentId: incidentId || undefined,
          limit: 100,
        },
        signal,
      )
        .then((res) => {
          setEvents(res.events);
          setTotal(res.total);
          setLoading(false);
        })
        .catch((err: unknown) => {
          if (err instanceof DOMException && err.name === "AbortError") return;
          setError(err instanceof Error ? err.message : t.audit.error);
          setLoading(false);
        });
    },
    [t.audit.error],
  );

  useEffect(() => {
    const ctrl = new AbortController();
    load(appliedThread, appliedIncident, ctrl.signal);
    return () => ctrl.abort();
  }, [appliedThread, appliedIncident, load]);

  return (
    <div className="page-view" data-testid="audit-view">
      <div className="card-header">
        <div>
          <h1 className="page-title">{t.audit.title}</h1>
          <p className="muted-note" style={{ marginTop: 4 }}>
            {t.audit.totalLabel}:{" "}
            <span className="mono tabular">{formatNumber(total)}</span>
          </p>
        </div>
        <button
          type="button"
          className="btn-secondary"
          data-testid="audit-refresh-btn"
          onClick={() => load(appliedThread, appliedIncident)}
        >
          <RefreshCw size={14} strokeWidth={1.5} aria-hidden="true" />
          <span>{t.audit.refresh}</span>
        </button>
      </div>

      <section className="card card-compact">
        <form
          className="audit-filter-bar"
          onSubmit={(e) => {
            e.preventDefault();
            setAppliedThread(threadInput.trim());
            setAppliedIncident(incidentInput.trim());
          }}
        >
          <div className="field-group">
            <label className="field-label" htmlFor="audit-thread-filter">
              {t.audit.filterThreadLabel}
            </label>
            <input
              id="audit-thread-filter"
              type="text"
              name="thread_id"
              autoComplete="off"
              spellCheck={false}
              className="text-input mono"
              placeholder={t.audit.filterThreadPlaceholder}
              value={threadInput}
              onChange={(e) => setThreadInput(e.target.value)}
            />
          </div>

          <div className="field-group">
            <label className="field-label" htmlFor="audit-incident-filter">
              {t.audit.filterIncidentLabel}
            </label>
            <input
              id="audit-incident-filter"
              type="text"
              name="incident_id"
              autoComplete="off"
              spellCheck={false}
              className="text-input mono"
              placeholder={t.audit.filterIncidentPlaceholder}
              value={incidentInput}
              onChange={(e) => setIncidentInput(e.target.value)}
            />
          </div>

          <button type="submit" className="btn-secondary">
            {t.audit.applyFilter}
          </button>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => {
              setThreadInput("");
              setIncidentInput("");
              setAppliedThread("");
              setAppliedIncident("");
            }}
          >
            {t.audit.clearFilter}
          </button>
        </form>
      </section>

      {loading && (
        <p className="muted-note" role="status">
          {t.audit.loading}
        </p>
      )}

      {error && (
        <div className="banner-error" role="alert">
          <span>
            {t.audit.error} ({error})
          </span>
        </div>
      )}

      {!loading && !error && (
        <section className="card card-compact">
          {events.length === 0 ? (
            <p className="muted-note" data-testid="audit-empty">
              {t.audit.empty}
            </p>
          ) : (
            <div className="table-scroll">
              <table className="data-table" data-testid="audit-table">
                <thead>
                  <tr>
                    <th>{t.audit.columns.time}</th>
                    <th>{t.audit.columns.event}</th>
                    <th>{t.audit.columns.incident}</th>
                    <th>{t.audit.columns.actor}</th>
                    <th>{t.audit.columns.tool}</th>
                    <th>{t.audit.columns.redaction}</th>
                    <th>{t.audit.columns.key}</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((ev) => {
                    const redEntries = Object.entries(ev.redaction_counts ?? {}).filter(
                      ([, c]) => c > 0,
                    );
                    const isBlocked = ev.event_type === "policy_blocked";
                    return (
                      <tr key={ev.event_id}>
                        <td className="mono rail-hint" style={{ whiteSpace: "nowrap" }}>
                          {formatDateTime(ev.created_at)}
                        </td>
                        <td>
                          <span
                            className="meta-tag mono"
                            data-tone={isBlocked ? "fail" : undefined}
                            translate="no"
                          >
                            {ev.event_type}
                          </span>
                        </td>
                        <td>
                          <div className="mono" style={{ fontSize: "var(--text-xs)" }} translate="no">
                            {ev.incident_id}
                          </div>
                          <div className="mono rail-hint" translate="no">
                            {ev.thread_id.slice(0, 14)}
                          </div>
                        </td>
                        <td className="mono" style={{ fontSize: "var(--text-xs)" }} translate="no">
                          {ev.actor}
                        </td>
                        <td className="mono rail-hint" translate="no">
                          {ev.tool_name ?? "—"}
                        </td>
                        <td className="mono rail-hint" translate="no">
                          {redEntries.length > 0
                            ? redEntries.map(([k, v]) => `${k}:${v}`).join(" ")
                            : "—"}
                        </td>
                        <td className="mono rail-hint" translate="no">
                          {ev.idempotency_key
                            ? ev.idempotency_key.slice(0, 12)
                            : ev.args_hash
                              ? ev.args_hash.slice(0, 12)
                              : "—"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
