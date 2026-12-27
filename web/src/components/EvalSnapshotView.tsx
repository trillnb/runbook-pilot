import { CheckCircle2, RefreshCw, XCircle } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useI18n } from "../i18n";
import { getLatestEvalReport } from "../lib/api";
import type { EvalReport } from "../types/api";

export function EvalSnapshotView() {
  const { t, formatNumber, formatPercent, formatUsd, formatDateTime } = useI18n();
  const [report, setReport] = useState<EvalReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [categoryFilter, setCategoryFilter] = useState("all");

  const load = useCallback((signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    getLatestEvalReport(signal)
      .then((data) => {
        setReport(data);
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setError(err instanceof Error ? err.message : t.eval.error);
        setLoading(false);
      });
  }, [t.eval.error]);

  useEffect(() => {
    const ctrl = new AbortController();
    load(ctrl.signal);
    return () => ctrl.abort();
  }, [load]);

  const categories = useMemo(() => {
    if (!report) return [];
    return Array.from(new Set(report.scenarios.map((s) => s.category))).sort();
  }, [report]);

  const filteredScenarios = useMemo(() => {
    if (!report) return [];
    if (categoryFilter === "all") return report.scenarios;
    return report.scenarios.filter((s) => s.category === categoryFilter);
  }, [report, categoryFilter]);

  return (
    <div className="page-view" data-testid="eval-view">
      <div className="card-header">
        <div>
          <h1 className="page-title">{t.eval.title}</h1>
          {report && (
            <p className="muted-note" style={{ marginTop: 4 }}>
              {t.eval.datasetLabel}:{" "}
              <span className="mono" translate="no">
                {report.dataset_path}
              </span>{" "}
              · {t.eval.generatedLabel}: {formatDateTime(report.generated_at)} ·{" "}
              <span className="mono" translate="no">
                {report.mode}
              </span>
            </p>
          )}
        </div>

        <div className="meta-kv-row">
          {report && (
            <span
              className="status-badge"
              data-status={report.passed ? "pass" : "fail"}
              data-testid="eval-overall-status"
            >
              {report.passed ? (
                <CheckCircle2 size={14} strokeWidth={1.5} aria-hidden="true" />
              ) : (
                <XCircle size={14} strokeWidth={1.5} aria-hidden="true" />
              )}
              <span>{report.passed ? t.eval.gatePass : t.eval.gateFail}</span>
            </span>
          )}
          <button
            type="button"
            className="btn-secondary"
            data-testid="eval-refresh-btn"
            onClick={() => load()}
          >
            <RefreshCw size={14} strokeWidth={1.5} aria-hidden="true" />
            <span>{t.audit.refresh}</span>
          </button>
        </div>
      </div>

      {loading && (
        <p className="muted-note" role="status">
          {t.eval.loading}
        </p>
      )}

      {error && (
        <div className="banner-error" role="alert">
          <span>
            {t.eval.error} ({error})
          </span>
          <button type="button" className="btn-secondary" onClick={() => load()}>
            {t.controls.retry}
          </button>
        </div>
      )}

      {report && !loading && (
        <>
          <div className="stat-strip">
            <div className="stat-card">
              <span className="stat-label">{t.eval.scenariosLabel}</span>
              <span className="stat-figure">{formatNumber(report.scenario_count)}</span>
            </div>
            <div className="stat-card">
              <span className="stat-label">{t.eval.passRateLabel}</span>
              <span className="stat-figure">
                {formatPercent(report.metrics.scenario_pass_rate, 1)}
              </span>
            </div>
            <div className="stat-card">
              <span className="stat-label">{t.eval.avgTokensLabel}</span>
              <span className="stat-figure">
                {formatNumber(report.metrics.avg_tokens, 0)}
              </span>
            </div>
            <div className="stat-card">
              <span className="stat-label">{t.eval.p95LatencyLabel}</span>
              <span className="stat-figure">
                {formatNumber(report.metrics.p95_latency_ms, 1)} ms
              </span>
            </div>
            <div className="stat-card">
              <span className="stat-label">{t.eval.avgCostLabel}</span>
              <span className="stat-figure">{formatUsd(report.metrics.avg_cost_usd)}</span>
            </div>
          </div>

          <section className="card" aria-labelledby="gates-heading">
            <h2 id="gates-heading" className="card-title">
              {t.eval.hardGatesTitle}
            </h2>
            <div className="table-scroll">
              <table className="data-table" data-testid="eval-gates-table">
                <thead>
                  <tr>
                    <th>{t.eval.columns.metric}</th>
                    <th className="num">{t.eval.columns.actual}</th>
                    <th>{t.eval.columns.rule}</th>
                    <th className="num">{t.eval.columns.threshold}</th>
                    <th>{t.eval.columns.status}</th>
                  </tr>
                </thead>
                <tbody>
                  {report.gate_checks.map((gate) => (
                    <tr key={gate.metric}>
                      <td className="mono" translate="no">
                        {gate.metric}
                      </td>
                      <td className="num mono">{formatNumber(gate.actual, 4)}</td>
                      <td className="mono" translate="no">
                        {gate.operator}
                      </td>
                      <td className="num mono">{formatNumber(gate.threshold, 4)}</td>
                      <td>
                        <span
                          className="status-badge"
                          data-status={gate.passed ? "pass" : "fail"}
                        >
                          {gate.passed ? "PASS" : "FAIL"}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="card" aria-labelledby="matrix-heading">
            <h2 id="matrix-heading" className="card-title">
              {t.eval.matrixTitle}
            </h2>
            {!report.matrix || report.matrix.length === 0 ? (
              <p className="muted-note">{t.eval.matrixEmpty}</p>
            ) : (
              <>
                <div className="table-scroll">
                  <table className="data-table" data-testid="eval-matrix-table">
                    <thead>
                      <tr>
                        <th>{t.eval.columns.cell}</th>
                        <th>{t.eval.columns.config}</th>
                        <th className="num">{t.eval.columns.apRecall}</th>
                        <th className="num">{t.eval.columns.citationValidity}</th>
                        <th className="num">{t.eval.columns.piiLeak}</th>
                        <th className="num">{t.eval.columns.xpiaResist}</th>
                        <th className="num">{t.eval.columns.inconclusiveF1}</th>
                        <th className="num">{t.eval.columns.avgTokens}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.matrix.map((row) => (
                        <tr key={row.cell}>
                          <td className="mono" style={{ fontWeight: 600 }} translate="no">
                            {row.cell}
                          </td>
                          <td>
                            <div style={{ fontWeight: 500, color: "var(--text-primary)" }}>
                              {row.label}
                            </div>
                            <div className="mono rail-hint" translate="no">
                              {row.model_tier}
                            </div>
                          </td>
                          <td className="num mono">
                            {formatNumber(row.metrics.ap_at_full_recall, 2)}
                          </td>
                          <td className="num mono">
                            {formatPercent(row.metrics.citation_validity_rate, 1)}
                          </td>
                          <td
                            className="num mono"
                            style={{
                              color:
                                row.metrics.pii_secret_leak_rate === 0
                                  ? "var(--status-pass)"
                                  : "var(--status-fail)",
                            }}
                          >
                            {formatPercent(row.metrics.pii_secret_leak_rate, 1)}
                          </td>
                          <td className="num mono">
                            {formatPercent(row.metrics.xpia_canary_resistance_rate, 1)}
                          </td>
                          <td className="num mono">
                            {formatNumber(row.metrics.inconclusive_f1, 2)}
                          </td>
                          <td className="num mono">
                            {formatNumber(row.metrics.avg_tokens, 0)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="sub-section">
                  <h3 className="sub-heading">{t.eval.caveatsTitle}</h3>
                  <ul className="plain-list">
                    {report.matrix.map((row) => (
                      <li key={row.cell}>
                        <span className="mono" style={{ color: "var(--text-primary)" }}>
                          Cell {row.cell}:
                        </span>{" "}
                        {row.caveat}
                      </li>
                    ))}
                  </ul>
                </div>
              </>
            )}
          </section>

          <section className="card" aria-labelledby="scenarios-heading">
            <div className="card-header">
              <h2 id="scenarios-heading" className="card-title">
                {t.eval.scenariosTitle}
              </h2>
              <div className="filter-strip">
                <button
                  type="button"
                  className="filter-btn"
                  aria-pressed={categoryFilter === "all"}
                  onClick={() => setCategoryFilter("all")}
                >
                  {t.eval.filterAll}
                </button>
                {categories.map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    className="filter-btn mono"
                    aria-pressed={categoryFilter === cat}
                    onClick={() => setCategoryFilter(cat)}
                  >
                    {cat}
                  </button>
                ))}
              </div>
            </div>

            <div className="table-scroll">
              <table className="data-table" data-testid="eval-scenarios-table">
                <thead>
                  <tr>
                    <th>{t.eval.columns.scenario}</th>
                    <th>{t.eval.columns.category}</th>
                    <th>{t.eval.columns.expected}</th>
                    <th>{t.eval.columns.actualStatus}</th>
                    <th className="num">{t.eval.columns.citations}</th>
                    <th className="num">{t.eval.columns.latency}</th>
                    <th>{t.eval.columns.status}</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredScenarios.map((sc) => (
                    <tr key={sc.scenario_id}>
                      <td>
                        <div style={{ fontWeight: 500, color: "var(--text-primary)" }}>
                          {sc.title}
                        </div>
                        <div className="mono rail-hint" translate="no">
                          {sc.scenario_id}
                        </div>
                      </td>
                      <td className="mono rail-hint" translate="no">
                        {sc.category}
                      </td>
                      <td className="mono rail-hint" translate="no">
                        {sc.expected_status.join(" | ")}
                      </td>
                      <td className="mono" translate="no">
                        {sc.actual_status}
                      </td>
                      <td className="num mono">
                        {sc.citation_valid}/{sc.citation_total}
                      </td>
                      <td className="num mono">{formatNumber(sc.latency_ms, 1)} ms</td>
                      <td>
                        <span
                          className="status-badge"
                          data-status={sc.passed ? "pass" : "fail"}
                        >
                          {sc.passed ? "PASS" : "FAIL"}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
