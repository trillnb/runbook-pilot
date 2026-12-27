import type {
  ApprovalDecision,
  AuditResponse,
  CreateProposalRequest,
  CreateProposalResponse,
  EvalReport,
  GitHubSearchData,
  HealthResponse,
  IncidentsResponse,
  LocalLogReadData,
  LocalLogsListResponse,
  ProposalsListResponse,
  ResumeTriageResponse,
  StartTriageRequest,
  StartTriageResponse,
  StreamEvent,
  ToolEnvelope,
  TriageSnapshot,
} from "../types/api";

const API_BASE = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/+$/, "");

function apiUrl(path: string): string {
  return `${API_BASE}${path}`;
}

export class ApiError extends Error {
  status: number;
  detail: string;

  constructor(status: number, detail: string) {
    super(detail || `HTTP ${status}`);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

async function fetchJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(apiUrl(path), {
    ...init,
    headers: {
      Accept: "application/json",
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...init?.headers,
    },
  });

  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { detail?: unknown; message?: unknown };
      if (typeof body.detail === "string") detail = body.detail;
      else if (typeof body.message === "string") detail = body.message;
      else if (body.detail != null) detail = JSON.stringify(body.detail);
    } catch {
      try {
        const text = await res.text();
        if (text) detail = text.slice(0, 240);
      } catch {
        // Keep status message.
      }
    }
    throw new ApiError(res.status, detail);
  }
  return (await res.json()) as T;
}

export function getHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return fetchJson<HealthResponse>("/health", { signal });
}

export function getIncidentPresets(signal?: AbortSignal): Promise<IncidentsResponse> {
  return fetchJson<IncidentsResponse>("/api/incidents", { signal });
}

export function startTriage(payload: StartTriageRequest): Promise<StartTriageResponse> {
  return fetchJson<StartTriageResponse>("/api/triage", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function getTriageSnapshot(
  threadId: string,
  signal?: AbortSignal,
): Promise<TriageSnapshot> {
  return fetchJson<TriageSnapshot>(`/api/triage/${encodeURIComponent(threadId)}`, { signal });
}

export function resumeTriage(
  threadId: string,
  decision: ApprovalDecision,
): Promise<ResumeTriageResponse> {
  return fetchJson<ResumeTriageResponse>(
    `/api/triage/${encodeURIComponent(threadId)}/resume`,
    {
      method: "POST",
      body: JSON.stringify(decision),
    },
  );
}

export function getAuditEvents(
  params: { threadId?: string; incidentId?: string; limit?: number } = {},
  signal?: AbortSignal,
): Promise<AuditResponse> {
  const qs = new URLSearchParams();
  if (params.threadId) qs.set("thread_id", params.threadId);
  if (params.incidentId) qs.set("incident_id", params.incidentId);
  qs.set("limit", String(params.limit ?? 100));
  return fetchJson<AuditResponse>(`/api/audit?${qs.toString()}`, { signal });
}

export function getLatestEvalReport(signal?: AbortSignal): Promise<EvalReport> {
  return fetchJson<EvalReport>("/api/eval/latest", { signal });
}

export function getLocalLogFiles(signal?: AbortSignal): Promise<LocalLogsListResponse> {
  return fetchJson<LocalLogsListResponse>("/api/connectors/logs", { signal });
}

export function readLocalLogFile(
  filename: string,
  params: { query?: string; cursor?: string | null; limit?: number } = {},
  signal?: AbortSignal,
): Promise<ToolEnvelope<LocalLogReadData>> {
  const qs = new URLSearchParams();
  if (params.query) qs.set("query", params.query);
  if (params.cursor) qs.set("cursor", params.cursor);
  qs.set("limit", String(params.limit ?? 25));
  return fetchJson<ToolEnvelope<LocalLogReadData>>(
    `/api/connectors/logs/${encodeURIComponent(filename)}?${qs.toString()}`,
    { signal },
  );
}

export function searchGitHubContext(
  params: { repo: string; query?: string; limit?: number },
  signal?: AbortSignal,
): Promise<ToolEnvelope<GitHubSearchData>> {
  const qs = new URLSearchParams();
  qs.set("repo", params.repo);
  if (params.query) qs.set("query", params.query);
  qs.set("limit", String(params.limit ?? 10));
  return fetchJson<ToolEnvelope<GitHubSearchData>>(
    `/api/connectors/github?${qs.toString()}`,
    { signal },
  );
}

export function getRunbookProposals(signal?: AbortSignal): Promise<ProposalsListResponse> {
  return fetchJson<ProposalsListResponse>("/api/proposals", { signal });
}

export function createRunbookProposal(
  payload: CreateProposalRequest,
): Promise<CreateProposalResponse> {
  return fetchJson<CreateProposalResponse>("/api/proposals", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export interface StreamHandlers {
  onEvent: (event: StreamEvent) => void;
  onStatus: (status: "connecting" | "live" | "reconnecting" | "closed" | "error") => void;
  onError?: (message: string) => void;
}

/**
 * Subscribe to LangGraph SSE stream using `EventSource` with automatic
 * `last_event_id` resume across transient disconnects.
 */
export function subscribeTriageStream(
  threadId: string,
  handlers: StreamHandlers,
  initialLastEventId = 0,
): () => void {
  let closed = false;
  let lastSeq = initialLastEventId;
  let source: EventSource | null = null;
  let reconnectTimer: number | null = null;
  let retries = 0;

  const knownEvents = [
    "run_started",
    "node_started",
    "node_completed",
    "redaction_applied",
    "runbook_retrieved",
    "tool_called",
    "evidence_added",
    "fault_recovered",
    "diagnosis_ready",
    "hitl_interrupt",
    "action_result",
    "audit_event",
    "run_completed",
    "run_error",
  ];

  const handleMessage = (rawEvent: MessageEvent<string>, eventTypeOverride?: string) => {
    if (closed) return;
    try {
      const parsed = JSON.parse(rawEvent.data) as StreamEvent;
      if (rawEvent.lastEventId) {
        const idNum = Number.parseInt(rawEvent.lastEventId, 10);
        if (Number.isFinite(idNum) && idNum > lastSeq) lastSeq = idNum;
      }
      if (typeof parsed.seq === "number" && parsed.seq > lastSeq) {
        lastSeq = parsed.seq;
      }
      const event: StreamEvent = {
        ...parsed,
        event_type: parsed.event_type || eventTypeOverride || "message",
      };
      handlers.onEvent(event);

      if (
        event.event_type === "run_completed" ||
        event.event_type === "hitl_interrupt" ||
        event.event_type === "run_error"
      ) {
        if (event.event_type === "run_error") {
          const msg =
            typeof event.message === "string"
              ? event.message
              : typeof event.payload?.message === "string"
                ? event.payload.message
                : "Stream reported an error";
          handlers.onError?.(msg);
          handlers.onStatus("error");
        } else {
          handlers.onStatus("closed");
        }
        closed = true;
        source?.close();
        source = null;
      }
    } catch {
      // Ignore malformed keep-alive or non-JSON frames safely.
    }
  };

  const connect = () => {
    if (closed) return;
    handlers.onStatus(retries === 0 ? "connecting" : "reconnecting");
    const qs = lastSeq > 0 ? `?last_event_id=${encodeURIComponent(String(lastSeq))}` : "";
    const url = apiUrl(`/api/triage/${encodeURIComponent(threadId)}/stream${qs}`);
    source = new EventSource(url);

    source.onopen = () => {
      if (closed) return;
      retries = 0;
      handlers.onStatus("live");
    };

    source.onmessage = (e) => handleMessage(e as MessageEvent<string>);
    for (const evtName of knownEvents) {
      source.addEventListener(evtName, (e) =>
        handleMessage(e as MessageEvent<string>, evtName),
      );
    }

    source.onerror = () => {
      if (closed) return;
      source?.close();
      source = null;
      if (retries >= 3) {
        handlers.onStatus("error");
        handlers.onError?.("Lost connection to SSE stream");
        closed = true;
        return;
      }
      retries += 1;
      handlers.onStatus("reconnecting");
      reconnectTimer = window.setTimeout(connect, 600 * retries);
    };
  };

  connect();

  return () => {
    closed = true;
    if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
    source?.close();
    source = null;
  };
}
