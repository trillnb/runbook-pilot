import {
  AlertTriangle,
  ExternalLink,
  FileText,
  GitPullRequest,
  Lock,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { useI18n } from "../i18n";
import {
  createRunbookProposal,
  getLocalLogFiles,
  getRunbookProposals,
  readLocalLogFile,
  searchGitHubContext,
} from "../lib/api";
import { TokenizedText, useTokenHighlight } from "../lib/tokenizer";
import type {
  CreateProposalResponse,
  GitHubSearchData,
  LocalLogFile,
  LocalLogReadData,
  RunbookProposalItem,
  ToolEnvelope,
} from "../types/api";

function getSafeHttpsUrl(raw: string): string | null {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === "https:" && parsed.hostname) {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function ConnectorsView() {
  const { t, formatNumber, formatDateTime, formatTime } = useI18n();
  const { pinnedToken, copiedToken, clearHighlight } = useTokenHighlight();

  // Local Log Files Inspector state
  const [logFiles, setLogFiles] = useState<LocalLogFile[]>([]);
  const [filesLoading, setFilesLoading] = useState(true);
  const [filesError, setFilesError] = useState<string | null>(null);
  const [selectedFile, setSelectedFile] = useState("");
  const selectedFileRef = useRef("");
  selectedFileRef.current = selectedFile;
  const [logQuery, setLogQuery] = useState("");
  const logQueryRef = useRef("");
  logQueryRef.current = logQuery;
  const logReqIdRef = useRef(0);
  const [logEnvelope, setLogEnvelope] = useState<ToolEnvelope<LocalLogReadData> | null>(null);
  const [logsLoading, setLogsLoading] = useState(false);
  const [logsError, setLogsError] = useState<string | null>(null);

  // GitHub Read-Only Context state
  const [ghRepo, setGhRepo] = useState("trillnb/runbook-pilot");
  const [ghQuery, setGhQuery] = useState("");
  const [ghEnvelope, setGhEnvelope] = useState<ToolEnvelope<GitHubSearchData> | null>(null);
  const [ghLoading, setGhLoading] = useState(false);
  const [ghValidationError, setGhValidationError] = useState<string | null>(null);
  const [ghError, setGhError] = useState<string | null>(null);

  // Runbook PR Proposals state
  const [proposals, setProposals] = useState<RunbookProposalItem[]>([]);
  const [autoIndexed, setAutoIndexed] = useState(false);
  const [proposalsLoading, setProposalsLoading] = useState(true);
  const [proposalsError, setProposalsError] = useState<string | null>(null);
  const [expandedProposal, setExpandedProposal] = useState<string | null>(null);

  const [runbookId, setRunbookId] = useState("");
  const [approver, setApprover] = useState("oncall-lead");
  const [evidenceRefsInput, setEvidenceRefsInput] = useState("");
  const [proposedDiff, setProposedDiff] = useState("");
  const [proposalSubmitting, setProposalSubmitting] = useState(false);
  const [proposalFormError, setProposalFormError] = useState<string | null>(null);
  const [lastCreated, setLastCreated] = useState<CreateProposalResponse | null>(null);

  const loadLogContent = useCallback(
    (filename: string, query: string, cursor: string | null = null) => {
      if (!filename) return;
      const reqId = ++logReqIdRef.current;
      setLogsLoading(true);
      setLogsError(null);
      readLocalLogFile(filename, { query: query.trim() || undefined, cursor, limit: 25 })
        .then((env) => {
          if (reqId !== logReqIdRef.current) return;
          setLogEnvelope(env);
          if (!env.ok) {
            setLogsError(env.warnings.join("; ") || env.error_code || t.connectors.logs.loadError);
          }
          setLogsLoading(false);
        })
        .catch((err: unknown) => {
          if (reqId !== logReqIdRef.current) return;
          setLogsError(err instanceof Error ? err.message : t.connectors.logs.loadError);
          setLogsLoading(false);
        });
    },
    [t.connectors.logs.loadError],
  );

  const loadLogFiles = useCallback(
    (signal?: AbortSignal) => {
      setFilesLoading(true);
      setFilesError(null);
      getLocalLogFiles(signal)
        .then((res) => {
          setLogFiles(res.files);
          setFilesLoading(false);
          const first = res.files[0];
          if (first) {
            const target =
              res.files.find((f) => f.name === selectedFileRef.current)?.name ?? first.name;
            setSelectedFile(target);
            loadLogContent(target, logQueryRef.current, null);
          }
        })
        .catch((err: unknown) => {
          if (err instanceof DOMException && err.name === "AbortError") return;
          setFilesError(err instanceof Error ? err.message : t.connectors.logs.loadError);
          setFilesLoading(false);
        });
    },
    [loadLogContent, t.connectors.logs.loadError],
  );

  const loadProposals = useCallback(
    (signal?: AbortSignal) => {
      setProposalsLoading(true);
      setProposalsError(null);
      getRunbookProposals(signal)
        .then((res) => {
          setProposals(res.proposals);
          setAutoIndexed(Boolean(res.auto_indexed));
          setProposalsLoading(false);
        })
        .catch((err: unknown) => {
          if (err instanceof DOMException && err.name === "AbortError") return;
          setProposalsError(err instanceof Error ? err.message : t.connectors.proposals.loadError);
          setProposalsLoading(false);
        });
    },
    [t.connectors.proposals.loadError],
  );

  useEffect(() => {
    const ctrl = new AbortController();
    loadLogFiles(ctrl.signal);
    loadProposals(ctrl.signal);
    return () => ctrl.abort();
  }, [loadLogFiles, loadProposals]);

  const handleGitHubSearch = async () => {
    setGhValidationError(null);
    setGhError(null);
    const repo = ghRepo.trim();
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
      setGhValidationError(t.connectors.github.repoRequiredError);
      return;
    }
    setGhLoading(true);
    try {
      const env = await searchGitHubContext({
        repo,
        query: ghQuery.trim() || undefined,
        limit: 10,
      });
      setGhEnvelope(env);
      if (!env.ok) {
        setGhError(
          env.warnings.join("; ") ||
            env.error_code ||
            t.connectors.github.connectorFallbackError,
        );
      }
    } catch (err: unknown) {
      setGhError(
        err instanceof Error ? err.message : t.connectors.github.connectorFallbackError,
      );
    } finally {
      setGhLoading(false);
    }
  };

  const handleCreateProposal = async () => {
    setProposalFormError(null);
    setLastCreated(null);
    const cleanRb = runbookId.trim();
    const cleanDiff = proposedDiff.trim();
    if (!cleanRb || !cleanDiff) {
      setProposalFormError(t.connectors.proposals.requiredError);
      return;
    }
    const refs = evidenceRefsInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    setProposalSubmitting(true);
    try {
      const res = await createRunbookProposal({
        runbook_id: cleanRb,
        proposed_diff_md: cleanDiff,
        evidence_refs: refs,
        approver: approver.trim() || undefined,
      });
      setLastCreated(res);
      setRunbookId("");
      setEvidenceRefsInput("");
      setProposedDiff("");
      loadProposals();
    } catch (err: unknown) {
      setProposalFormError(
        err instanceof Error ? err.message : t.connectors.proposals.submitError,
      );
    } finally {
      setProposalSubmitting(false);
    }
  };

  const logEntries = logEnvelope?.data?.entries ?? [];
  const logRedactionEntries = Object.entries(logEnvelope?.redaction?.entities ?? {}).filter(
    ([, c]) => c > 0,
  );
  const logRedactionTotal = logRedactionEntries.reduce((sum, [, c]) => sum + c, 0);

  return (
    <div className="page-view" data-testid="connectors-view">
      <div className="card-header">
        <div>
          <h1 className="page-title">{t.connectors.title}</h1>
          <p className="muted-note" style={{ marginTop: 4 }}>
            {t.connectors.subtitle}
          </p>
        </div>

        {(pinnedToken || copiedToken) && (
          <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            {copiedToken && (
              <span className="meta-tag" data-tone="pass" role="status" aria-live="polite">
                {t.evidence.copiedToken}: <span className="mono">{copiedToken}</span>
              </span>
            )}
            {pinnedToken && (
              <button
                type="button"
                className="filter-btn"
                onClick={clearHighlight}
              >
                <X
                  size={12}
                  strokeWidth={1.5}
                  aria-hidden="true"
                  style={{ verticalAlign: "middle", marginRight: 4 }}
                />
                {t.evidence.clearHighlight}
              </button>
            )}
          </div>
        )}
      </div>

      {/* Top row: Local Log Files Inspector + GitHub Read-Only Context */}
      <div className="connectors-grid">
        <section
          className="card"
          aria-labelledby="local-logs-heading"
          data-testid="connectors-logs-panel"
        >
          <div className="card-header">
            <h2
              id="local-logs-heading"
              className="card-title"
              style={{ display: "inline-flex", alignItems: "center", gap: 8 }}
            >
              <FileText size={16} strokeWidth={1.5} aria-hidden="true" style={{ color: "var(--text-secondary)" }} />
              <span>{t.connectors.logs.title}</span>
            </h2>
            <button
              type="button"
              className="btn-secondary"
              style={{ height: 30, fontSize: "var(--text-xs)" }}
              onClick={() => loadLogFiles()}
              data-testid="logs-refresh-btn"
            >
              <RefreshCw size={13} strokeWidth={1.5} aria-hidden="true" />
              <span>{t.audit.refresh}</span>
            </button>
          </div>

          {filesError && (
            <div className="banner-error" role="alert">
              <span>{filesError}</span>
            </div>
          )}

          {filesLoading ? (
            <p className="muted-note" role="status">
              {t.connectors.logs.loadingButton}
            </p>
          ) : logFiles.length === 0 ? (
            <p className="muted-note">{t.connectors.logs.emptyFiles}</p>
          ) : (
            <form
              className="audit-filter-bar"
              onSubmit={(e) => {
                e.preventDefault();
                loadLogContent(selectedFile, logQuery, null);
              }}
            >
              <div className="field-group">
                <label className="field-label" htmlFor="local-log-file-select">
                  {t.connectors.logs.fileLabel}
                </label>
                <select
                  id="local-log-file-select"
                  name="log_file"
                  className="select-input mono"
                  data-testid="logs-file-select"
                  value={selectedFile}
                  onChange={(e) => {
                    const next = e.target.value;
                    setSelectedFile(next);
                    loadLogContent(next, logQuery, null);
                  }}
                >
                  {logFiles.map((f) => (
                    <option key={f.name} value={f.name}>
                      {f.name} ({f.format}, {formatNumber(f.size_bytes)} B)
                    </option>
                  ))}
                </select>
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="local-log-query">
                  {t.connectors.logs.queryLabel}
                </label>
                <input
                  id="local-log-query"
                  name="query"
                  type="text"
                  autoComplete="off"
                  spellCheck={false}
                  className="text-input mono"
                  data-testid="logs-query-input"
                  placeholder={t.connectors.logs.queryPlaceholder}
                  value={logQuery}
                  onChange={(e) => setLogQuery(e.target.value)}
                />
              </div>

              <button
                type="submit"
                className="btn-secondary"
                disabled={!selectedFile || logsLoading}
                data-testid="logs-load-btn"
              >
                <Search size={14} strokeWidth={1.5} aria-hidden="true" />
                <span>
                  {logsLoading ? t.connectors.logs.loadingButton : t.connectors.logs.loadButton}
                </span>
              </button>
            </form>
          )}

          {logEnvelope && (
            <div className="redaction-strip" data-testid="logs-redaction-summary">
              <div className="meta-kv-row" style={{ justifyContent: "space-between" }}>
                <span
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 6,
                    fontSize: "var(--text-xs)",
                    color: "var(--text-secondary)",
                    fontWeight: 500,
                  }}
                >
                  <Lock size={13} strokeWidth={1.5} aria-hidden="true" />
                  <span>{t.evidence.redactionTitle}</span>
                </span>
                <div className="meta-kv-row">
                  <span className="meta-tag mono tabular">
                    {logRedactionTotal > 0
                      ? `${formatNumber(logRedactionTotal)} ${t.evidence.redactionTotal}`
                      : t.connectors.logs.redactionClean}
                  </span>
                  {logEnvelope.data && (
                    <span className="meta-tag mono tabular">
                      {t.connectors.logs.matchedLabel}:{" "}
                      {formatNumber(logEnvelope.data.total_matched)}
                    </span>
                  )}
                  {logEnvelope.truncated && (
                    <span className="meta-tag" data-tone="warn">
                      {t.connectors.logs.truncatedBadge}
                    </span>
                  )}
                  {logEnvelope.partial && (
                    <span className="meta-tag" data-tone="warn">
                      {t.connectors.logs.partialBadge}
                    </span>
                  )}
                </div>
              </div>

              {logRedactionEntries.length > 0 && (
                <div className="meta-kv-row">
                  {logRedactionEntries.map(([entity, count]) => (
                    <span key={entity} className="meta-tag mono tabular" translate="no">
                      {entity}: {count}
                    </span>
                  ))}
                </div>
              )}

              {logEnvelope.ok && logEnvelope.warnings.length > 0 && (
                <div
                  className="inconclusive-callout"
                  role="status"
                  data-testid="logs-warnings-banner"
                  style={{ padding: "8px 12px", fontSize: "var(--text-xs)" }}
                >
                  {logEnvelope.warnings.map((w, i) => (
                    <div key={i} style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <AlertTriangle
                        size={13}
                        strokeWidth={1.5}
                        aria-hidden="true"
                        style={{ color: "var(--accent)", flexShrink: 0 }}
                      />
                      <span>
                        <TokenizedText text={w} />
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {logsError && (
            <div className="banner-error" role="alert" data-testid="logs-error-banner">
              <span>{logsError}</span>
            </div>
          )}

          {logEntries.length === 0 && !logsLoading && logEnvelope?.ok ? (
            <p className="muted-note" data-testid="logs-empty">
              {t.connectors.logs.emptyEntries}
            </p>
          ) : (
            <div className="evidence-list" style={{ maxHeight: 360 }} data-testid="logs-entries-list">
              {logEntries.map((entry, idx) => (
                <article
                  key={`${entry.log_id ?? entry.line_number ?? idx}-${idx}`}
                  className="evidence-item"
                  data-testid={`connector-log-entry-${idx}`}
                >
                  <div className="evidence-item-head">
                    <span className="evidence-ref" translate="no">
                      {entry.log_id ?? `line:${entry.line_number ?? idx + 1}`}
                    </span>
                    <div className="meta-kv-row">
                      {entry.service && (
                        <span className="meta-tag mono" translate="no">
                          {entry.service}
                        </span>
                      )}
                      {entry.level && (
                        <span
                          className="meta-tag mono"
                          data-tone={
                            entry.level.toUpperCase() === "ERROR"
                              ? "fail"
                              : entry.level.toUpperCase() === "WARN"
                                ? "warn"
                                : undefined
                          }
                          translate="no"
                        >
                          {entry.level}
                        </span>
                      )}
                      {entry.ts && (
                        <span className="meta-tag mono tabular">
                          {formatTime(entry.ts)}
                        </span>
                      )}
                    </div>
                  </div>
                  <p className="evidence-body">
                    <TokenizedText text={entry.message} />
                  </p>
                </article>
              ))}
            </div>
          )}

          {logEnvelope?.next_cursor && (
            <div className="hitl-actions-row">
              <button
                type="button"
                className="btn-secondary"
                disabled={logsLoading}
                data-testid="logs-next-page-btn"
                onClick={() =>
                  loadLogContent(selectedFile, logQuery, logEnvelope.next_cursor)
                }
              >
                {t.connectors.logs.nextPage}
              </button>
              <button
                type="button"
                className="btn-secondary"
                disabled={logsLoading}
                onClick={() => loadLogContent(selectedFile, logQuery, null)}
              >
                {t.connectors.logs.resetPage}
              </button>
            </div>
          )}
        </section>

        <section
          className="card"
          aria-labelledby="github-heading"
          data-testid="connectors-github-panel"
        >
          <div className="card-header">
            <h2
              id="github-heading"
              className="card-title"
              style={{ display: "inline-flex", alignItems: "center", gap: 8 }}
            >
              <GitPullRequest
                size={16}
                strokeWidth={1.5}
                aria-hidden="true"
                style={{ color: "var(--text-secondary)" }}
              />
              <span>{t.connectors.github.title}</span>
            </h2>
            <span className="meta-tag" data-tone="pass" data-testid="github-allowlist-badge">
              <ShieldCheck size={12} strokeWidth={1.5} aria-hidden="true" style={{ marginRight: 4 }} />
              {t.connectors.github.allowlistBadge}
            </span>
          </div>

          <form
            className="audit-filter-bar"
            onSubmit={(e) => {
              e.preventDefault();
              void handleGitHubSearch();
            }}
          >
            <div className="field-group">
              <label className="field-label" htmlFor="gh-repo-input">
                {t.connectors.github.repoLabel}
              </label>
              <input
                id="gh-repo-input"
                name="repo"
                type="text"
                autoComplete="off"
                spellCheck={false}
                className="text-input mono"
                data-testid="github-repo-input"
                placeholder={t.connectors.github.repoPlaceholder}
                value={ghRepo}
                onChange={(e) => setGhRepo(e.target.value)}
              />
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="gh-query-input">
                {t.connectors.github.queryLabel}
              </label>
              <input
                id="gh-query-input"
                name="gh_query"
                type="text"
                autoComplete="off"
                spellCheck={false}
                className="text-input"
                data-testid="github-query-input"
                placeholder={t.connectors.github.queryPlaceholder}
                value={ghQuery}
                onChange={(e) => setGhQuery(e.target.value)}
              />
            </div>

            <button
              type="submit"
              className="btn-secondary"
              disabled={ghLoading}
              data-testid="github-search-btn"
            >
              <Search size={14} strokeWidth={1.5} aria-hidden="true" />
              <span>
                {ghLoading
                  ? t.connectors.github.searchingButton
                  : t.connectors.github.searchButton}
              </span>
            </button>
          </form>

          {ghValidationError && (
            <p className="field-error" role="alert">
              {ghValidationError}
            </p>
          )}

          {ghError && (
            <div
              className="inconclusive-callout"
              role="status"
              data-testid="github-error-banner"
            >
              <strong style={{ color: "var(--text-primary)", fontWeight: 500, display: "inline-flex", alignItems: "center", gap: 6, marginBottom: 4 }}>
                <AlertTriangle size={14} strokeWidth={1.5} aria-hidden="true" style={{ color: "var(--accent)" }} />
                {t.connectors.github.connectorErrorTitle}
              </strong>
              <div>{ghError}</div>
            </div>
          )}

          {!ghEnvelope && !ghLoading && !ghError && (
            <p className="muted-note">{t.connectors.github.empty}</p>
          )}

          {ghEnvelope?.ok && (ghEnvelope.data?.items.length ?? 0) === 0 && (
            <p className="muted-note" data-testid="github-empty">
              {t.connectors.github.noResults}
            </p>
          )}

          {ghEnvelope?.ok && ghEnvelope.warnings.length > 0 && (
            <div
              className="inconclusive-callout"
              role="status"
              data-testid="github-warnings-banner"
              style={{ padding: "8px 12px", fontSize: "var(--text-xs)" }}
            >
              {ghEnvelope.warnings.map((w, i) => (
                <div key={i}>
                  <TokenizedText text={w} />
                </div>
              ))}
            </div>
          )}

          {ghEnvelope?.data && ghEnvelope.data.items.length > 0 && (
            <div className="evidence-list" style={{ maxHeight: 360 }} data-testid="github-items-list">
              {ghEnvelope.data.items.map((item) => {
                const safeUrl = getSafeHttpsUrl(item.url);
                return (
                  <article
                    key={`${item.kind}-${item.number}`}
                    className="evidence-item"
                    data-testid={`github-item-${item.number}`}
                  >
                    <div className="evidence-item-head">
                      <span className="evidence-ref" translate="no">
                        {item.kind} #{item.number}
                      </span>
                      <div className="meta-kv-row">
                        <span className="meta-tag mono" translate="no">
                          {item.state}
                        </span>
                        <span className="meta-tag mono tabular">
                          {formatDateTime(item.updated_at)}
                        </span>
                      </div>
                    </div>

                    <div style={{ fontWeight: 500, color: "var(--text-primary)", fontSize: "var(--text-sm)", overflowWrap: "anywhere" }}>
                      <TokenizedText text={item.title} />
                    </div>

                    {item.body_excerpt && (
                      <p className="evidence-body">
                        <TokenizedText text={item.body_excerpt} />
                      </p>
                    )}

                    <div className="evidence-item-head">
                      <span className="rail-hint mono" translate="no">
                        {item.author}
                      </span>
                      {safeUrl ? (
                        <a
                          href={safeUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="ext-link"
                        >
                          <span>{t.connectors.github.openExternal}</span>
                          <ExternalLink size={12} strokeWidth={1.5} aria-hidden="true" />
                        </a>
                      ) : (
                        <span className="rail-hint">{t.connectors.github.invalidUrl}</span>
                      )}
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {/* Bottom full-width section: Runbook PR Proposals */}
      <section
        className="card"
        aria-labelledby="proposals-heading"
        data-testid="connectors-proposals-panel"
      >
        <div className="card-header">
          <h2 id="proposals-heading" className="card-title">
            {t.connectors.proposals.title}
          </h2>
          <span className="meta-tag mono" data-tone={autoIndexed ? "fail" : "pass"} translate="no">
            auto_indexed: {String(autoIndexed)}
          </span>
        </div>

        <div className="inconclusive-callout" data-testid="anti-poisoning-notice">
          <strong style={{ color: "var(--text-primary)", fontWeight: 500, display: "block", marginBottom: 4 }}>
            {t.connectors.proposals.antiPoisoningTitle}
          </strong>
          {t.connectors.proposals.antiPoisoningNote}
        </div>

        <div className="proposals-layout">
          <form
            className="proposal-form"
            onSubmit={(e) => {
              e.preventDefault();
              void handleCreateProposal();
            }}
            data-testid="proposal-form"
          >
            <div className="hitl-form-grid">
              <div className="field-group">
                <label className="field-label" htmlFor="prop-runbook-id">
                  {t.connectors.proposals.runbookIdLabel}
                </label>
                <input
                  id="prop-runbook-id"
                  name="runbook_id"
                  type="text"
                  autoComplete="off"
                  spellCheck={false}
                  className="text-input mono"
                  data-testid="proposal-runbook-id-input"
                  placeholder={t.connectors.proposals.runbookIdPlaceholder}
                  value={runbookId}
                  onChange={(e) => setRunbookId(e.target.value)}
                />
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="prop-approver">
                  {t.connectors.proposals.approverLabel}
                </label>
                <input
                  id="prop-approver"
                  name="approver"
                  type="text"
                  autoComplete="off"
                  spellCheck={false}
                  className="text-input mono"
                  data-testid="proposal-approver-input"
                  placeholder={t.connectors.proposals.approverPlaceholder}
                  value={approver}
                  onChange={(e) => setApprover(e.target.value)}
                />
              </div>
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="prop-evidence-refs">
                {t.connectors.proposals.evidenceRefsLabel}
              </label>
              <input
                id="prop-evidence-refs"
                name="evidence_refs"
                type="text"
                autoComplete="off"
                spellCheck={false}
                className="text-input mono"
                data-testid="proposal-evidence-refs-input"
                placeholder={t.connectors.proposals.evidenceRefsPlaceholder}
                value={evidenceRefsInput}
                onChange={(e) => setEvidenceRefsInput(e.target.value)}
              />
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="prop-diff">
                {t.connectors.proposals.diffLabel}
              </label>
              <textarea
                id="prop-diff"
                name="proposed_diff_md"
                spellCheck={false}
                className="text-area mono"
                data-testid="proposal-diff-input"
                placeholder={t.connectors.proposals.diffPlaceholder}
                value={proposedDiff}
                onChange={(e) => setProposedDiff(e.target.value)}
              />
            </div>

            {proposalFormError && (
              <p className="field-error" role="alert" data-testid="proposal-form-error">
                {proposalFormError}
              </p>
            )}

            {lastCreated && (
              <div
                className="meta-tag"
                data-tone={lastCreated.deduplicated ? "warn" : "pass"}
                role="status"
                aria-live="polite"
                data-testid="proposal-created-banner"
                style={{ padding: "8px 10px", justifyContent: "space-between", flexWrap: "wrap", gap: 6 }}
              >
                <span>
                  {lastCreated.deduplicated
                    ? t.connectors.proposals.deduplicatedBanner
                    : t.connectors.proposals.createdBanner}
                </span>
                <span className="mono" translate="no">
                  {lastCreated.filename}
                </span>
              </div>
            )}

            <div className="hitl-actions-row">
              <button
                type="submit"
                className="btn-primary"
                disabled={proposalSubmitting}
                data-testid="proposal-submit-btn"
              >
                {proposalSubmitting
                  ? t.connectors.proposals.submittingButton
                  : t.connectors.proposals.submitButton}
              </button>
            </div>
          </form>

          <div className="sub-section" data-testid="proposals-list-container">
            {proposalsLoading && (
              <p className="muted-note" role="status">
                {t.connectors.logs.loadingButton}
              </p>
            )}
            {proposalsError && (
              <div className="banner-error" role="alert">
                <span>{proposalsError}</span>
              </div>
            )}
            {!proposalsLoading && !proposalsError && proposals.length === 0 && (
              <p className="muted-note" data-testid="proposals-empty">
                {t.connectors.proposals.empty}
              </p>
            )}
            {!proposalsLoading && proposals.length > 0 && (
              <div className="evidence-list" style={{ maxHeight: 380 }} data-testid="proposals-list">
                {proposals.map((prop) => {
                  const isOpen = expandedProposal === prop.filename;
                  return (
                    <article
                      key={prop.filename}
                      className="evidence-item"
                      data-testid={`proposal-item-${prop.filename}`}
                    >
                      <div className="evidence-item-head">
                        <span className="evidence-ref" translate="no">
                          {prop.runbook_id}
                        </span>
                        <div className="meta-kv-row">
                          <span className="meta-tag mono tabular">
                            {formatNumber(prop.size_bytes)} B
                          </span>
                          <span className="meta-tag mono tabular">
                            {formatDateTime(prop.created_at)}
                          </span>
                        </div>
                      </div>
                      <div className="evidence-item-head">
                        <span className="rail-hint mono" translate="no">
                          {prop.filename}
                        </span>
                        <button
                          type="button"
                          className="filter-btn"
                          aria-expanded={isOpen}
                          data-testid={`proposal-toggle-${prop.filename}`}
                          onClick={() =>
                            setExpandedProposal(isOpen ? null : prop.filename)
                          }
                        >
                          {isOpen
                            ? t.connectors.proposals.hidePreview
                            : t.connectors.proposals.showPreview}
                        </button>
                      </div>
                      {isOpen && (
                        <pre className="code-block" data-testid={`proposal-preview-${prop.filename}`}>
                          <TokenizedText text={prop.preview_md} />
                        </pre>
                      )}
                    </article>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
