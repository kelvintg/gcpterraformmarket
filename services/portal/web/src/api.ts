import { useCallback, useEffect, useState } from "react";
import { auth } from "./firebase";

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public fields?: { field: string; message: string }[]) {
    super(message);
  }
}

type Listener = (e: ApiError) => void;
const listeners = new Set<Listener>();
export function onAuthProblem(fn: Listener) {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

export async function api<T = unknown>(path: string, init: RequestInit & { json?: unknown } = {}): Promise<T> {
  const user = auth().currentUser;
  const headers: Record<string, string> = { Accept: "application/json" };
  if (user) headers.Authorization = `Bearer ${await user.getIdToken()}`;
  let body = init.body;
  if (init.json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(init.json);
  }
  const res = await fetch(path, { ...init, body, headers: { ...headers, ...(init.headers as Record<string, string>) }, credentials: "same-origin" });
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}));
    const err = payload?.error ?? {};
    const e = new ApiError(res.status, err.code ?? "error", err.message ?? `Request failed (${res.status})`, err.fields);
    if (["unauthenticated", "revoked", "invalid_token", "mfa_required", "not_provisioned", "disabled"].includes(e.code)) listeners.forEach((l) => l(e));
    throw e;
  }
  return (await res.json()) as T;
}

export function useApi<T>(path: string | null, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(false);
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((t) => t + 1), []);

  useEffect(() => {
    if (!path) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    api<T>(path)
      .then((d) => !cancelled && setData(d))
      .catch((e) => !cancelled && setError(e instanceof ApiError ? e : new ApiError(0, "network", String(e))))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, tick, ...deps]);

  return { data, error, loading, reload, setData };
}

// ---------------------------------------------------------------------------
// Types shared by pages
// ---------------------------------------------------------------------------
export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface Mitre {
  tactic: string;
  technique_id: string;
  technique: string;
}

export interface Triage {
  status?: string;
  summary?: string;
  verdict?: string;
  confidence?: string;
  recommended_severity?: Severity;
  reasoning?: string;
  mitre?: Mitre[];
  recommended_actions?: string[];
  investigation_queries?: string[];
  prompt_injection_detected?: boolean;
  model?: string;
  generated_at?: string;
  error?: string;
}

export interface Alert {
  alert_id: string;
  title: string;
  description?: string;
  rule_id: string;
  rule_type: string;
  severity: Severity;
  status: string;
  assignee?: string | null;
  disposition?: string | null;
  first_seen: string;
  last_seen: string;
  count: number;
  entities?: Record<string, string[]>;
  source_types?: string[];
  case_id?: string | null;
  triage?: Triage;
  mitre?: Mitre[];
  response?: string[];
  details?: string | null;
  event_ids?: string[];
}

export interface EventRow {
  event_id: string;
  event_time: string;
  source_type: string;
  category?: string;
  action?: string;
  outcome?: string;
  severity?: Severity;
  principal_user?: string;
  src_ip?: string;
  dst_ip?: string;
  dst_port?: number;
  host?: string;
  target_resource?: string;
  message?: string;
  [k: string]: unknown;
}

export interface Case {
  case_id: string;
  title: string;
  description: string;
  severity: Severity;
  status: string;
  assignee?: string;
  alert_ids: string[];
  created_by: string;
  created_at: string;
  updated_at: string;
  report?: { markdown: string; model: string; generated_at: string; generated_by: string } | null;
}
