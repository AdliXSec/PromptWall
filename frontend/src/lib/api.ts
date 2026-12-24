import { useSyncExternalStore } from "react";
import type {
  ApiKey,
  CanaryResponse,
  EvalCase,
  EvaluationReport,
  FirewallPolicy,
  Health,
  InspectionResult,
  LearnPatternRequest,
  LogDetail,
  LogPage,
  OutboundInspectionResult,
  PatternEntry,
  PatternList,
  SignupResult,
  Stats,
  Workspace,
} from "./types";

// ----------------------------------------------------------------------------- connection settings

export interface ConnectionSettings {
  /** Empty = same origin (the Vite dev proxy, or a reverse proxy in front of both services). */
  baseUrl: string;
  adminKey: string;
  clientKey: string;
}

const STORAGE_KEY = "promptwall.connection.v1";
// Set by the server that hosts the console (/config.js), else at build time.
const ENV_BASE = window.__PROMPTWALL_API__ || ((import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "");

function readStored(): ConnectionSettings {
  const fallback = { baseUrl: ENV_BASE, adminKey: "", clientKey: "" };
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    const stored = raw ? { ...fallback, ...(JSON.parse(raw) as Partial<ConnectionSettings>) } : fallback;
    return { ...stored, baseUrl: stored.baseUrl || ENV_BASE };
  } catch {
    return fallback;
  }
}

let current: ConnectionSettings = readStored();
const listeners = new Set<() => void>();

export function getSettings(): ConnectionSettings {
  return current;
}

export function saveSettings(next: ConnectionSettings): void {
  current = { ...next, baseUrl: next.baseUrl.trim().replace(/\/+$/, "") };
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(current));
  } catch {
    // storage unavailable (private mode): keep the in-memory value for this session
  }
  listeners.forEach((fn) => fn());
}

/** Signed in with a view-only key: every page opens, but the server refuses changes. */
export function useViewOnly(): boolean {
  return useSettings().adminKey.startsWith("pw_view_");
}

export const VIEW_ONLY_MESSAGE = "Access limited: this key is view-only, so nothing was changed.";

export function useSettings(): ConnectionSettings {
  return useSyncExternalStore(
    (fn) => {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    () => current,
  );
}

/** Absolute base used in integration snippets. */
export function publicBaseUrl(settings: ConnectionSettings = current): string {
  return settings.baseUrl || window.location.origin;
}

/** Subprotocol the backend echoes on /ws/telemetry; the admin key rides beside it. */
export const TELEMETRY_SUBPROTOCOL = "promptwall.v1";

// Characters allowed in a Sec-WebSocket-Protocol value (an HTTP token). Generated pw_admin_ keys
// always qualify; a hand-picked ADMIN_API_KEY might not, and `new WebSocket` throws on those.
const HTTP_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/**
 * URL and subprotocols for the telemetry socket. Browsers cannot set headers on a WebSocket
 * handshake, so the admin key travels as a subprotocol (`promptwall.v1, <key>`) rather than in the
 * URL, which servers and proxies write to their access logs.
 */
export function telemetrySocket(settings: ConnectionSettings = current): { url: string; protocols: string[] } {
  const base = new URL(publicBaseUrl(settings));
  base.protocol = base.protocol === "https:" ? "wss:" : "ws:";
  base.pathname = `${base.pathname.replace(/\/+$/, "")}/ws/telemetry`;
  const key = settings.adminKey;
  if (!key) return { url: base.toString(), protocols: [] };
  if (HTTP_TOKEN.test(key)) return { url: base.toString(), protocols: [TELEMETRY_SUBPROTOCOL, key] };
  // Not expressible as a subprotocol: fall back to the deprecated query token (masked in the
  // backend's log). Generated keys never take this path.
  base.searchParams.set("token", key);
  return { url: base.toString(), protocols: [] };
}

// ----------------------------------------------------------------------------- requests

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

function describeDetail(body: unknown, status: number): string {
  if (body && typeof body === "object") {
    const detail = (body as { detail?: unknown }).detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      return detail
        .map((d) => {
          const item = d as { loc?: unknown[]; msg?: string };
          const where = Array.isArray(item.loc) ? item.loc.filter((p) => p !== "body").join(".") : "";
          return where ? `${where}: ${item.msg}` : item.msg;
        })
        .join("; ");
    }
    const err = (body as { error?: { message?: string } }).error;
    if (err?.message) return err.message;
  }
  if (status === 429) return "Too many requests. Wait a moment and try again.";
  if (status >= 500) {
    // An empty 5xx usually comes from a dev/reverse proxy whose backend is down or restarting.
    return `The PromptWall backend did not answer (HTTP ${status}). Is it running?`;
  }
  return `Request failed with status ${status}`;
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  query?: Record<string, string | number | boolean | undefined | null>;
  /** Send no keys (public endpoints). */
  anonymous?: boolean;
}

async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const settings = current;
  const url = new URL(`${settings.baseUrl}${path}`, window.location.origin);
  for (const [key, value] of Object.entries(opts.query ?? {})) {
    if (value !== undefined && value !== null && value !== "") url.searchParams.set(key, String(value));
  }
  const headers: Record<string, string> = {};
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  if (settings.adminKey && !opts.anonymous) headers["X-Admin-Key"] = settings.adminKey;
  if (settings.clientKey && !opts.anonymous) headers["X-PromptWall-Key"] = settings.clientKey;

  let resp: Response;
  try {
    resp = await fetch(url, {
      method: opts.method ?? (opts.body !== undefined ? "POST" : "GET"),
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
  } catch {
    throw new ApiError(0, `Cannot reach the PromptWall backend at ${url.origin}.`);
  }
  if (resp.status === 204) return undefined as T;
  const text = await resp.text();
  let body: unknown = undefined;
  try {
    body = text ? JSON.parse(text) : undefined;
  } catch {
    body = text;
  }
  if (!resp.ok) throw new ApiError(resp.status, describeDetail(body, resp.status));
  return body as T;
}

export const api = {
  health: () => request<Health>("/health"),

  analyze: (prompt: string, policy_override?: Partial<FirewallPolicy>) =>
    request<InspectionResult>("/api/v1/analyze", { body: { prompt, policy_override } }),
  analyzeOutput: (response: string, system_prompt?: string, canary_token?: string) =>
    request<OutboundInspectionResult>("/api/v1/analyze/output", {
      body: { response, system_prompt: system_prompt || null, canary_token: canary_token || null },
    }),
  canary: (system_prompt: string) => request<CanaryResponse>("/api/v1/canary", { body: { system_prompt } }),

  getPolicy: () => request<FirewallPolicy>("/api/v1/policy"),
  putPolicy: (policy: FirewallPolicy) => request<FirewallPolicy>("/api/v1/policy", { method: "PUT", body: policy }),

  listPatterns: () => request<PatternList>("/api/v1/patterns"),
  learnPattern: (body: LearnPatternRequest) => request<PatternEntry>("/api/v1/patterns", { body }),
  reloadPatterns: () => request<{ patterns_loaded: number }>("/api/v1/patterns/reload", { method: "POST" }),
  deletePattern: (id: string) => request<void>(`/api/v1/patterns/${encodeURIComponent(id)}`, { method: "DELETE" }),

  listLogs: (query: RequestOptions["query"]) => request<LogPage>("/api/v1/logs", { query }),
  getLog: (id: number) => request<LogDetail>(`/api/v1/logs/${id}`),
  purgeLogs: (older_than_days: number) =>
    request<{ deleted: number }>("/api/v1/logs", { method: "DELETE", query: { older_than_days } }),
  stats: (hours: number) => request<Stats>("/api/v1/stats", { query: { hours } }),

  publicAnalyze: (prompt: string) => request<InspectionResult>("/api/v1/public/analyze", { body: { prompt }, anonymous: true }),
  signup: (name: string, email?: string) => request<SignupResult>("/api/v1/signup", { body: { name, email: email || null }, anonymous: true }),
  workspace: () => request<Workspace>("/api/v1/workspace"),
  updateWorkspace: (changes: { name?: string; upstream_provider?: string }) => request<Workspace>("/api/v1/workspace", { method: "PATCH", body: changes }),
  listKeys: () => request<{ items: ApiKey[]; current_key_id: string | null }>("/api/v1/keys"),
  createKey: (kind: ApiKey["kind"], label: string) => request<ApiKey & { key: string }>("/api/v1/keys", { body: { kind, label } }),
  revokeKey: (id: string) => request<{ revoked: ApiKey }>(`/api/v1/keys/${encodeURIComponent(id)}`, { method: "DELETE" }),

  evaluate: (body: {
    attacks?: EvalCase[] | null;
    benign?: EvalCase[] | null;
    include_holdout?: boolean;
    include_multilingual?: boolean;
    include_obfuscation?: boolean;
    policy_override?: Partial<FirewallPolicy> | null;
  }) => request<EvaluationReport>("/api/v1/evaluate", { body }),
};
