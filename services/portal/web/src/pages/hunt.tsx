import { FormEvent, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, ApiError, EventRow } from "../api";
import { Card, Empty, ErrorBox, fmtBytes, Markdown, Spinner } from "../components";
import { EventsTable } from "./alerts";

const SOURCES = ["", "gcp_audit", "gcp_vpc_flow", "gcp_firewall", "gcp_lb", "gcp_nat", "gcp_gke", "gcp_cloudsql", "gcp_run", "paloalto", "cisco_asa", "windows", "defender", "cef", "syslog", "unparsed"];
const CATEGORIES = ["", "authentication", "iam", "configuration", "data_access", "network", "web", "process", "threat", "alert", "policy", "system"];
const RANGES: [string, number][] = [["Last hour", 1], ["Last 24 hours", 24], ["Last 7 days", 168], ["Last 30 days", 720]];

interface SearchResult {
  rows: EventRow[];
  bytes_processed: number;
  cache_hit: boolean;
  filters?: Record<string, unknown>;
  explanation?: string;
}

export function Hunt() {
  const [params] = useSearchParams();
  const [hours, setHours] = useState(24);
  const [f, setF] = useState<Record<string, string>>({
    source_type: "",
    category: "",
    outcome: "",
    principal: params.get("principal") ?? "",
    ip: params.get("ip") ?? "",
    host: params.get("host") ?? "",
    action: "",
    text: params.get("text") ?? "",
  });
  const [question, setQuestion] = useState("");
  const [result, setResult] = useState<SearchResult | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const autoRan = useRef(false);

  async function run(e?: FormEvent) {
    e?.preventDefault();
    setBusy(true);
    setError(null);
    const end = new Date();
    const start = new Date(end.getTime() - hours * 3600_000);
    const body = Object.fromEntries(Object.entries(f).filter(([, v]) => v.trim()));
    try {
      setResult(await api<SearchResult>("/api/v1/search", { method: "POST", json: { ...body, start: start.toISOString(), end: end.toISOString(), limit: 300 } }));
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setBusy(false);
    }
  }

  async function ask(e: FormEvent) {
    e.preventDefault();
    if (!question.trim()) return;
    setBusy(true);
    setError(null);
    try {
      setResult(await api<SearchResult>("/api/v1/search/nl", { method: "POST", json: { question } }));
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (!autoRan.current && (f.principal || f.ip || f.host || f.text)) {
      autoRan.current = true;
      void run();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const field = (k: string, label: string, placeholder = "") => (
    <label>
      {label}
      <input value={f[k]} placeholder={placeholder} onChange={(e) => setF({ ...f, [k]: e.target.value })} />
    </label>
  );

  return (
    <div className="page">
      <div className="page-head">
        <h1>Threat hunting</h1>
        <span className="muted">Search normalized events in BigQuery · queries are logged and cost-capped</span>
      </div>
      <Card title="Ask in plain language (Gemini)">
        <form onSubmit={ask} className="inline-form">
          <input value={question} onChange={(e) => setQuestion(e.target.value)} placeholder="e.g. failed logins from outside Vietnam to the VPN in the last 2 days" maxLength={2000} />
          <button className="btn primary" disabled={busy}>
            Search
          </button>
        </form>
      </Card>
      <Card title="Structured search">
        <form onSubmit={run} className="form-grid four">
          <label>
            Time range
            <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
              {RANGES.map(([l, h]) => (
                <option key={h} value={h}>
                  {l}
                </option>
              ))}
            </select>
          </label>
          <label>
            Source
            <select value={f.source_type} onChange={(e) => setF({ ...f, source_type: e.target.value })}>
              {SOURCES.map((s) => (
                <option key={s} value={s}>
                  {s || "Any"}
                </option>
              ))}
            </select>
          </label>
          <label>
            Category
            <select value={f.category} onChange={(e) => setF({ ...f, category: e.target.value })}>
              {CATEGORIES.map((s) => (
                <option key={s} value={s}>
                  {s || "Any"}
                </option>
              ))}
            </select>
          </label>
          <label>
            Outcome
            <select value={f.outcome} onChange={(e) => setF({ ...f, outcome: e.target.value })}>
              <option value="">Any</option>
              <option value="success">success</option>
              <option value="failure">failure</option>
            </select>
          </label>
          {field("principal", "User / principal", "alice@corp.com")}
          {field("ip", "IP address", "203.0.113.7")}
          {field("host", "Host", "DC01")}
          {field("action", "Action contains", "SetIamPolicy")}
          <label className="span-3">
            Message contains
            <input value={f.text} onChange={(e) => setF({ ...f, text: e.target.value })} />
          </label>
          <button className="btn primary" disabled={busy}>
            Run search
          </button>
        </form>
      </Card>
      <ErrorBox error={error} />
      {busy && <Spinner label="Searching" />}
      {result && (
        <Card title={`Results (${result.rows.length})`} actions={<span className="muted small">{fmtBytes(result.bytes_processed)} scanned{result.cache_hit ? " · cached" : ""}</span>}>
          {result.explanation && (
            <div className="info">
              <Markdown text={result.explanation} />
              <code className="small">{JSON.stringify(result.filters)}</code>
            </div>
          )}
          {result.rows.length === 0 ? <Empty>No events matched.</Empty> : <EventsTable events={result.rows} />}
        </Card>
      )}
    </div>
  );
}
