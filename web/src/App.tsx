import { useCallback, useEffect, useRef, useState } from "react";
import { AuditView } from "./components/AuditView";
import { ConnectorsView } from "./components/ConnectorsView";
import { ControlRail } from "./components/ControlRail";
import { DiagnosisPanel } from "./components/DiagnosisPanel";
import { EvalSnapshotView } from "./components/EvalSnapshotView";
import { EvidenceInspector } from "./components/EvidenceInspector";
import { HitlApprovalCard } from "./components/HitlApprovalCard";
import { TimelineAndBudget } from "./components/TimelineAndBudget";
import { TopBar, type StreamStatus } from "./components/TopBar";
import { useI18n } from "./i18n";
import {
  getHealth,
  getIncidentPresets,
  getTriageSnapshot,
  resumeTriage,
  startTriage,
  subscribeTriageStream,
} from "./lib/api";
import { useTokenHighlight } from "./lib/tokenizer";
import type {
  ActiveTab,
  ApprovalDecision,
  BudgetLimits,
  BudgetState,
  DiagnosisReport,
  EvidenceItem,
  ExecutionReceipt,
  FaultLogEvent,
  FaultRule,
  FaultType,
  HealthResponse,
  HitlPayload,
  IncidentPreset,
  ProposedAction,
  RedactionSummary,
  RunbookChunk,
  RunMode,
  StreamEvent,
  TriageSnapshot,
} from "./types/api";

const DEFAULT_LIMITS: BudgetLimits = {
  max_graph_steps: 12,
  max_tool_calls: 8,
  max_tokens_total: 32_000,
  max_cost_usd: 0.25,
  max_wall_seconds: 90,
};

const EMPTY_BUDGET: BudgetState = {
  steps_used: 0,
  tool_calls_used: 0,
  tokens_used: 0,
  cost_usd: 0,
  elapsed_seconds: 0,
  exhausted_reason: null,
};

const EMPTY_REDACTION: RedactionSummary = {
  applied: false,
  ruleset_version: "1.0",
  entities: {},
};

function readInitialTab(): ActiveTab {
  try {
    const q = new URLSearchParams(window.location.search).get("tab");
    if (q === "eval" || q === "audit" || q === "connectors" || q === "console") return q;
  } catch {
    // Ignore location errors.
  }
  return "console";
}

function readUrlParam(name: string): string | null {
  try {
    return new URLSearchParams(window.location.search).get(name);
  } catch {
    return null;
  }
}

function updateUrlParams(updates: Record<string, string | null>) {
  try {
    const url = new URL(window.location.href);
    for (const [k, v] of Object.entries(updates)) {
      if (v === null || v === "") url.searchParams.delete(k);
      else url.searchParams.set(k, v);
    }
    window.history.replaceState({}, "", url.toString());
  } catch {
    // Non-critical URL sync.
  }
}

function pickDefaultToolForFault(fault: FaultType): string {
  if (fault === "stale_timestamp") return "query_metrics";
  return "search_logs";
}

export function App() {
  const { t } = useI18n();
  const { clearHighlight } = useTokenHighlight();

  const [activeTab, setActiveTab] = useState<ActiveTab>(readInitialTab);
  const [mobileRailOpen, setMobileRailOpen] = useState(true);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState(false);

  const [presets, setPresets] = useState<IncidentPreset[]>([]);
  const [presetsLoading, setPresetsLoading] = useState(true);
  const [presetsError, setPresetsError] = useState<string | null>(null);
  const [selectedPresetId, setSelectedPresetId] = useState<string>(
    () => readUrlParam("preset") ?? "",
  );

  const [mode, setMode] = useState<RunMode>("replay");
  const [selectedFaults, setSelectedFaults] = useState<Set<FaultType>>(() => new Set());
  const [enableWrites, setEnableWrites] = useState(false);

  const [threadId, setThreadId] = useState<string | null>(() => readUrlParam("thread"));
  const [streamStatus, setStreamStatus] = useState<StreamStatus>("idle");
  const [isStarting, setIsStarting] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);

  const [events, setEvents] = useState<StreamEvent[]>([]);
  const [budget, setBudget] = useState<BudgetState>(EMPTY_BUDGET);
  const [budgetLimits, setBudgetLimits] = useState<BudgetLimits>(DEFAULT_LIMITS);
  const [redaction, setRedaction] = useState<RedactionSummary>(EMPTY_REDACTION);
  const [evidenceMap, setEvidenceMap] = useState<Record<string, EvidenceItem>>({});
  const [runbooks, setRunbooks] = useState<RunbookChunk[]>([]);
  const [faultEvents, setFaultEvents] = useState<FaultLogEvent[]>([]);
  const [diagnosis, setDiagnosis] = useState<DiagnosisReport | null>(null);
  const [pendingAction, setPendingAction] = useState<ProposedAction | null>(null);
  const [hitlPayload, setHitlPayload] = useState<HitlPayload | null>(null);
  const [isInterrupted, setIsInterrupted] = useState(false);
  const [receipt, setReceipt] = useState<ExecutionReceipt | null>(null);

  const [isResuming, setIsResuming] = useState(false);
  const [resumeError, setResumeError] = useState<string | null>(null);
  const [highlightedRef, setHighlightedRef] = useState<string | null>(null);

  const unsubRef = useRef<(() => void) | null>(null);
  const highlightTimerRef = useRef<number | null>(null);

  const applySnapshot = useCallback((snap: TriageSnapshot) => {
    setThreadId(snap.thread_id);
    setBudget(snap.budget ?? EMPTY_BUDGET);
    setBudgetLimits(snap.budget_limits ?? DEFAULT_LIMITS);
    setRedaction(snap.redaction_summary ?? EMPTY_REDACTION);
    setEvidenceMap(snap.collected_evidence ?? {});
    setRunbooks(snap.retrieved_runbooks ?? []);
    setFaultEvents(snap.fault_events ?? []);
    setDiagnosis(snap.diagnosis ?? null);
    setPendingAction(snap.pending_action ?? null);
    setHitlPayload(snap.hitl_payload ?? null);
    setIsInterrupted(Boolean(snap.interrupted && !snap.execution_receipt));
    setReceipt(snap.execution_receipt ?? null);
    if (Array.isArray(snap.events) && snap.events.length > 0) {
      setEvents(snap.events);
    }
    if (snap.interrupted && !snap.execution_receipt) {
      setStreamStatus("interrupted");
    } else if (snap.status && snap.status !== "started") {
      setStreamStatus("closed");
    }
  }, []);

  const loadHealth = useCallback(() => {
    getHealth()
      .then((h) => {
        setHealth(h);
        setHealthError(false);
      })
      .catch(() => {
        setHealthError(true);
      });
  }, []);

  const loadPresets = useCallback(() => {
    setPresetsLoading(true);
    setPresetsError(null);
    getIncidentPresets()
      .then((res) => {
        setPresets(res.presets);
        setPresetsLoading(false);
        setSelectedPresetId((prev) => {
          const exists = res.presets.find((p) => p.id === prev);
          const next = exists ?? res.presets[0];
          if (next) {
            if (!exists) {
              setSelectedFaults(new Set(next.default_faults.map((f) => f.fault_type)));
              setEnableWrites(Boolean(next.default_enable_writes));
            }
            return next.id;
          }
          return prev;
        });
      })
      .catch((err: unknown) => {
        setPresetsError(err instanceof Error ? err.message : t.controls.presetLoadError);
        setPresetsLoading(false);
      });
  }, [t.controls.presetLoadError]);

  useEffect(() => {
    loadHealth();
    loadPresets();
  }, [loadHealth, loadPresets]);

  // Restore snapshot from deep-linked ?thread=... on first load.
  useEffect(() => {
    const initialThread = readUrlParam("thread");
    if (!initialThread) return;
    const ctrl = new AbortController();
    getTriageSnapshot(initialThread, ctrl.signal)
      .then((snap) => applySnapshot(snap))
      .catch(() => {
        // Thread may have been cleared after server restart; keep console usable.
        updateUrlParams({ thread: null });
        setThreadId(null);
      });
    return () => ctrl.abort();
  }, [applySnapshot]);

  // Cleanup SSE and timers on unmount.
  useEffect(() => {
    return () => {
      unsubRef.current?.();
      if (highlightTimerRef.current !== null) {
        window.clearTimeout(highlightTimerRef.current);
      }
    };
  }, []);

  const handleTabChange = useCallback((tab: ActiveTab) => {
    setActiveTab(tab);
    updateUrlParams({ tab });
  }, []);

  const handleSelectPreset = useCallback(
    (id: string) => {
      setSelectedPresetId(id);
      updateUrlParams({ preset: id });
      const found = presets.find((p) => p.id === id);
      if (found) {
        setSelectedFaults(new Set(found.default_faults.map((f) => f.fault_type)));
        setEnableWrites(Boolean(found.default_enable_writes));
      }
    },
    [presets],
  );

  const handleToggleFault = useCallback((fault: FaultType) => {
    setSelectedFaults((prev) => {
      const next = new Set(prev);
      if (next.has(fault)) next.delete(fault);
      else next.add(fault);
      return next;
    });
  }, []);

  const handleStreamEvent = useCallback((evt: StreamEvent) => {
    setEvents((prev) => {
      if (prev.some((p) => p.seq === evt.seq && p.event_type === evt.event_type)) {
        return prev;
      }
      return [...prev, evt];
    });

    const payload = evt.payload;
    if (evt.budget) setBudget(evt.budget);
    else if (payload?.budget && typeof payload.budget === "object") {
      setBudget(payload.budget as BudgetState);
    }
    if (evt.budget_limits) setBudgetLimits(evt.budget_limits);

    if (evt.event_type === "redaction_applied") {
      const summaryObj = (
        evt.summary && typeof evt.summary === "object" ? evt.summary : payload?.summary
      ) as RedactionSummary | undefined;
      if (summaryObj && typeof summaryObj.entities === "object") {
        setRedaction(summaryObj);
      }
    }

    if (evt.event_type === "runbook_retrieved") {
      const chunks = (evt.chunks ?? payload?.chunks) as RunbookChunk[] | undefined;
      if (Array.isArray(chunks)) setRunbooks(chunks);
    }

    if (evt.event_type === "evidence_added") {
      const items = (evt.items ?? payload?.items) as EvidenceItem[] | undefined;
      if (Array.isArray(items) && items.length > 0) {
        setEvidenceMap((prev) => {
          const next = { ...prev };
          for (const item of items) {
            if (item?.ref_id) next[item.ref_id] = item;
          }
          return next;
        });
      }
    }

    if (evt.event_type === "fault_recovered") {
      const faultObj: FaultLogEvent = {
        tool: typeof evt.tool === "string" ? evt.tool : undefined,
        fault_type: typeof evt.fault_type === "string" ? evt.fault_type : undefined,
        attempt: typeof evt.attempt === "number" ? evt.attempt : undefined,
        action: typeof evt.action === "string" ? evt.action : undefined,
        exhausted: Boolean(evt.exhausted),
        warning: typeof evt.warning === "string" ? evt.warning : undefined,
      };
      setFaultEvents((prev) => [...prev, faultObj]);
    }

    if (evt.event_type === "diagnosis_ready") {
      const report = (evt.report ?? payload?.report) as DiagnosisReport | undefined;
      if (report) setDiagnosis(report);
    }

    if (evt.event_type === "hitl_interrupt") {
      setHitlPayload(evt as unknown as HitlPayload);
      const pa = (evt.pending_action ?? evt.action ?? payload?.pending_action) as
        | ProposedAction
        | undefined;
      if (pa) setPendingAction(pa);
      setIsInterrupted(true);
      setStreamStatus("interrupted");
    }

    if (evt.event_type === "action_result") {
      const rec = (evt.receipt ?? payload?.receipt) as ExecutionReceipt | undefined;
      if (rec) setReceipt(rec);
    }
  }, []);

  const handleRunTriage = useCallback(async () => {
    const preset = presets.find((p) => p.id === selectedPresetId) ?? presets[0];
    if (!preset) return;

    unsubRef.current?.();
    unsubRef.current = null;
    clearHighlight();
    setRunError(null);
    setResumeError(null);
    setEvents([]);
    setBudget(EMPTY_BUDGET);
    setRedaction(EMPTY_REDACTION);
    setEvidenceMap({});
    setRunbooks([]);
    setFaultEvents([]);
    setDiagnosis(null);
    setPendingAction(null);
    setHitlPayload(null);
    setIsInterrupted(false);
    setReceipt(null);
    setHighlightedRef(null);
    setIsStarting(true);

    const rules: FaultRule[] = Array.from(selectedFaults).map((faultType) => {
      const fromPreset = preset.default_faults.find((f) => f.fault_type === faultType);
      if (fromPreset) return fromPreset;
      return {
        tool: pickDefaultToolForFault(faultType),
        fault_type: faultType,
        trigger_attempts: [1],
        retry_after_sec: 0.2,
      };
    });

    try {
      const res = await startTriage({
        incident: preset.incident,
        mode,
        enable_writes: enableWrites,
        fault_profile: { seed: 42, rules },
      });

      setThreadId(res.thread_id);
      setIsInterrupted(Boolean(res.interrupted));
      setBudgetLimits(res.budget_limits ?? DEFAULT_LIMITS);
      updateUrlParams({ thread: res.thread_id, preset: preset.id, tab: "console" });
      setActiveTab("console");
      if (window.innerWidth <= 860) {
        setMobileRailOpen(false);
      }

      unsubRef.current = subscribeTriageStream(res.thread_id, {
        onEvent: (evt) => {
          handleStreamEvent(evt);
          if (evt.event_type === "hitl_interrupt" || evt.event_type === "run_completed") {
            void getTriageSnapshot(res.thread_id)
              .then((snap) => applySnapshot(snap))
              .catch(() => {});
          }
        },
        onStatus: (nextStatus) => {
          setStreamStatus((prev) =>
            prev === "interrupted" && nextStatus === "closed" ? "interrupted" : nextStatus,
          );
        },
        onError: (msg) => {
          setRunError(msg);
          void getTriageSnapshot(res.thread_id)
            .then((snap) => applySnapshot(snap))
            .catch(() => {});
        },
      });
    } catch (err: unknown) {
      setRunError(err instanceof Error ? err.message : t.errors.triageStartFailed);
      setStreamStatus("error");
    } finally {
      setIsStarting(false);
    }
  }, [
    presets,
    selectedPresetId,
    selectedFaults,
    mode,
    enableWrites,
    clearHighlight,
    handleStreamEvent,
    applySnapshot,
    t.errors.triageStartFailed,
  ]);

  const handleResumeDecision = useCallback(
    async (decision: ApprovalDecision) => {
      if (!threadId) return;
      setIsResuming(true);
      setResumeError(null);
      try {
        const res = await resumeTriage(threadId, decision);
        if (res.receipt) setReceipt(res.receipt);
        setIsInterrupted(false);
        setStreamStatus("closed");
        const snap = await getTriageSnapshot(threadId);
        applySnapshot(snap);
      } catch (err: unknown) {
        setResumeError(err instanceof Error ? err.message : t.hitl.resumeError);
      } finally {
        setIsResuming(false);
      }
    },
    [threadId, applySnapshot, t.hitl.resumeError],
  );

  const handleJumpToRef = useCallback((refId: string) => {
    setHighlightedRef(refId);
    if (highlightTimerRef.current !== null) {
      window.clearTimeout(highlightTimerRef.current);
    }
    highlightTimerRef.current = window.setTimeout(() => {
      setHighlightedRef((curr) => (curr === refId ? null : curr));
    }, 2800);
  }, []);

  const isRunning =
    isStarting || streamStatus === "connecting" || streamStatus === "live" || streamStatus === "reconnecting";

  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link">
        {t.skipToMain}
      </a>

      <TopBar
        activeTab={activeTab}
        onTabChange={handleTabChange}
        mode={mode}
        streamStatus={streamStatus}
        health={health}
        healthError={healthError}
        mobileRailOpen={mobileRailOpen}
        onToggleMobileRail={() => setMobileRailOpen((prev) => !prev)}
      />

      <main id="main-content" className="main-container">
        {activeTab === "console" && (
          <div className="console-layout">
            <ControlRail
              open={mobileRailOpen}
              presets={presets}
              presetsLoading={presetsLoading}
              presetsError={presetsError}
              onRetryPresets={loadPresets}
              selectedPresetId={selectedPresetId}
              onSelectPreset={handleSelectPreset}
              mode={mode}
              onModeChange={setMode}
              selectedFaults={selectedFaults}
              onToggleFault={handleToggleFault}
              enableWrites={enableWrites}
              onToggleWrites={setEnableWrites}
              isRunning={isRunning}
              onRunTriage={() => void handleRunTriage()}
            />

            <div className="workspace" data-testid="console-workspace">
              <h1 className="sr-only">
                {t.appName} — {t.tabs.console}
              </h1>
              {runError && (
                <div className="banner-error" role="alert" data-testid="run-error-banner">
                  <span>{runError}</span>
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => setRunError(null)}
                  >
                    {t.errors.dismiss}
                  </button>
                </div>
              )}

              <TimelineAndBudget
                threadId={threadId}
                events={events}
                budget={budget}
                budgetLimits={budgetLimits}
              />

              <HitlApprovalCard
                key={threadId ?? "none"}
                interrupted={isInterrupted}
                pendingAction={pendingAction}
                hitlPayload={hitlPayload}
                receipt={receipt}
                isSubmitting={isResuming}
                submitError={resumeError}
                onSubmitDecision={(d) => void handleResumeDecision(d)}
                onJumpToRef={handleJumpToRef}
              />

              <div className="console-grid-bottom">
                <DiagnosisPanel diagnosis={diagnosis} onJumpToRef={handleJumpToRef} />
                <EvidenceInspector
                  evidenceMap={evidenceMap}
                  runbooks={runbooks}
                  redaction={redaction}
                  faultEvents={faultEvents}
                  highlightedRef={highlightedRef}
                  onSelectCitation={handleJumpToRef}
                />
              </div>
            </div>
          </div>
        )}

        {activeTab === "eval" && <EvalSnapshotView />}

        {activeTab === "audit" && <AuditView initialThreadFilter={threadId ?? ""} />}

        {activeTab === "connectors" && <ConnectorsView />}
      </main>
    </div>
  );
}
