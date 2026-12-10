import { FormEvent, Fragment, useEffect, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { Alert, api, ApiError, EventRow, Severity, useApi } from "../api";
import { ago, Card, Copy, Empty, EntityChips, ErrorBox, fmtTime, JsonView, KeyValue, Sev, SEVERITIES, Spinner, Status, Verdict } from "../components";
import { canEdit, useMe } from "../session";

interface AlertPage {
  items: Alert[];
  next_cursor: string | null;
}

export function Alerts() {
  const [params, setParams] = useSearchParams();
  const status = params.get("status") ?? "open";
  const severity = params.get("severity") ?? "";
  const mine = params.get("mine") === "1";
  const [items, setItems] = useState<Alert[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const me = useMe();
  const navigate = useNavigate();

  function query(c: string | null) {
    const q = new URLSearchParams({ limit: "50" });
    if (status) q.set("status", status);
    if (severity) q.set("severity", severity);
    if (mine) q.set("assignee", "me");
    if (c) q.set("cursor", c);
    return `/api/v1/alerts?${q}`;
  }

  async function load(reset: boolean) {
    setLoading(true);
    setError(null);
    try {
      const page = await api<AlertPage>(query(reset ? null : cursor));
      setItems((prev) => (reset ? page.items : [...prev, ...page.items]));
      setCursor(page.next_cursor);
    } catch (e) {
      setError(e as ApiError);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    setSelected(new Set());
    void load(true);
    const t = setInterval(() => void load(true), 60_000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status, severity, mine]);

  function set(k: string, v: string) {
    const p = new URLSearchParams(params);
    if (v) p.set(k, v);
    else p.delete(k);
    setParams(p);
  }

  async function createCase() {
    const first = items.find((a) => selected.has(a.alert_id));
    const sev = items.filter((a) => selected.has(a.alert_id)).map((a) => a.severity);
    const top = SEVERITIES.find((s) => sev.includes(s)) ?? "medium";
    const c = await api<{ case_id: string }>("/api/v1/cases", {
      method: "POST",
      json: { title: first ? first.title : "New case", severity: top, alert_ids: [...selected] },
    });
    navigate(`/cases/${c.case_id}`);
  }

  return (
    <div className="page">
      <div className="page-head">
        <h1>Alerts</h1>
        <div className="toolbar">
          <select value={status} onChange={(e) => set("status", e.target.value)} aria-label="Status">
            <option value="open">Open</option>
            <option value="new">New</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="in_progress">In progress</option>
            <option value="closed">Closed</option>
            <option value="">All</option>
          </select>
          <select value={severity} onChange={(e) => set("severity", e.target.value)} aria-label="Severity">
            <option value="">All severities</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <label className="check">
            <input type="checkbox" checked={mine} onChange={(e) => set("mine", e.target.checked ? "1" : "")} /> Assigned to me
          </label>
          {canEdit(me) && selected.size > 0 && (
            <button className="btn primary" onClick={() => void createCase()}>
              Create case from {selected.size}
            </button>
          )}
        </div>
      </div>
      <ErrorBox error={error} />
      <Card>
        {items.length === 0 && !loading ? (
          <Empty>No alerts match these filters.</Empty>
        ) : (
          <table className="table clickable">
            <thead>
              <tr>
                {canEdit(me) && <th />}
                <th>Severity</th>
                <th>Alert</th>
                <th>Entities</th>
                <th className="num">Events</th>
                <th>Last seen</th>
                <th>AI triage</th>
                <th>Status</th>
                <th>Assignee</th>
              </tr>
            </thead>
            <tbody>
              {items.map((a) => (
                <tr key={a.alert_id} onClick={() => navigate(`/alerts/${a.alert_id}`)}>
                  {canEdit(me) && (
                    <td onClick={(e) => e.stopPropagation()}>
                      <input
                        type="checkbox"
                        aria-label="Select alert"
                        checked={selected.has(a.alert_id)}
                        onChange={(e) => {
                          const s = new Set(selected);
                          if (e.target.checked) s.add(a.alert_id);
                          else s.delete(a.alert_id);
                          setSelected(s);
                        }}
                      />
                    </td>
                  )}
                  <td>
                    <Sev s={a.severity} />
                  </td>
                  <td>
                    <Link to={`/alerts/${a.alert_id}`} onClick={(e) => e.stopPropagation()} className="title-link">
                      {a.title}
                    </Link>
                    <div className="muted small">
                      {a.rule_type} · {(a.source_types || []).join(", ") || a.rule_id}
                      {a.case_id ? " · in case" : ""}
                    </div>
                  </td>
                  <td>
                    <EntityChips entities={a.entities} />
                  </td>
                  <td className="num">{a.count}</td>
                  <td title={fmtTime(a.last_seen)}>{ago(a.last_seen)}</td>
                  <td>
                    <Verdict v={a.triage?.verdict} status={a.triage?.status} />
                  </td>
                  <td>
                    <Status s={a.status} />
                  </td>
                  <td className="small">{a.assignee ?? <span className="muted">—</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {loading && <Spinner />}
        {cursor && !loading && (
          <button className="btn block" onClick={() => void load(false)}>
            Load more
          </button>
        )}
      </Card>
    </div>
  );
}

interface AlertDetailResponse {
  alert: Alert;
  events: EventRow[];
  notes: { id: string; ts: string; author: string; text: string }[];
}

const DISPOSITIONS = [
  ["true_positive", "True positive"],
  ["benign_true_positive", "Benign true positive (expected activity)"],
  ["false_positive", "False positive"],
  ["duplicate", "Duplicate"],
];

export function EventRowDetail({ ev }: { ev: EventRow }) {
  const [raw, setRaw] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  useEffect(() => {
    api<Record<string, unknown>>(`/api/v1/events/${ev.event_id}?t=${encodeURIComponent(ev.event_time)}`)
      .then(setRaw)
      .catch((e) => setError(e));
  }, [ev.event_id, ev.event_time]);
  if (error) return <ErrorBox error={error} />;
  if (!raw) return <Spinner label="Loading event" />;
  return (
    <div className="event-detail">
      <div className="grid-2">
        <div>
          <h4>Normalized labels</h4>
          <JsonView value={raw.labels ?? {}} />
        </div>
        <div>
          <h4>Raw record</h4>
          <JsonView value={raw.raw ?? {}} />
        </div>
      </div>
    </div>
  );
}

export function EventsTable({ events }: { events: EventRow[] }) {
  const [open, setOpen] = useState<string | null>(null);
  if (!events.length) return <Empty>No events available (they may have aged out of the searchable window).</Empty>;
  return (
    <table className="table clickable events">
      <thead>
        <tr>
          <th>Time (UTC)</th>
          <th>Source</th>
          <th>Action</th>
          <th>Outcome</th>
          <th>Principal</th>
          <th>Source IP</th>
          <th>Target</th>
        </tr>
      </thead>
      <tbody>
        {events.map((e) => (
          <Fragment key={e.event_id}>
            <tr onClick={() => setOpen(open === e.event_id ? null : e.event_id)} className={open === e.event_id ? "open" : ""}>
              <td className="mono small">{fmtTime(e.event_time)}</td>
              <td>{e.source_type}</td>
              <td className="wrap">{e.action ?? e.category}</td>
              <td>{e.outcome}</td>
              <td className="wrap">{e.principal_user ?? "—"}</td>
              <td className="mono">{e.src_ip ?? "—"}</td>
              <td className="wrap">{e.target_resource ?? e.host ?? e.dst_ip ?? "—"}</td>
            </tr>
            {open === e.event_id && (
              <tr className="detail-row">
                <td colSpan={7}>
                  {e.message && <p className="mono small wrap">{e.message}</p>}
                  <EventRowDetail ev={e} />
                </td>
              </tr>
            )}
          </Fragment>
        ))}
      </tbody>
    </table>
  );
}

export function AlertDetail() {
  const { id } = useParams();
  const { data, error, loading, reload } = useApi<AlertDetailResponse>(id ? `/api/v1/alerts/${id}` : null);
  const me = useMe();
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<ApiError | null>(null);
  const [disposition, setDisposition] = useState("");
  const [note, setNote] = useState("");

  useEffect(() => {
    // Gemini triage usually lands within a minute of creation.
    if (data && ["pending", "running"].includes(data.alert.triage?.status ?? "")) {
      const t = setTimeout(reload, 10_000);
      return () => clearTimeout(t);
    }
  }, [data, reload]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return loading ? <Spinner /> : null;
  const a = data.alert;
  const t = a.triage ?? {};

  async function update(fields: Record<string, unknown>) {
    setBusy(true);
    setActionError(null);
    try {
      await api(`/api/v1/alerts/${id}`, { method: "PATCH", json: fields });
      reload();
    } catch (e) {
      setActionError(e as ApiError);
    } finally {
      setBusy(false);
    }
  }

  async function addNote(e: FormEvent) {
    e.preventDefault();
    if (!note.trim()) return;
    await api(`/api/v1/alerts/${id}/notes`, { method: "POST", json: { text: note } });
    setNote("");
    reload();
  }

  async function openCase() {
    const c = await api<{ case_id: string }>("/api/v1/cases", { method: "POST", json: { title: a.title, severity: a.severity, alert_ids: [a.alert_id] } });
    navigate(`/cases/${c.case_id}`);
  }

  const edit = canEdit(me);
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="crumbs">
            <Link to="/alerts">Alerts</Link> / {a.rule_id}
          </div>
          <h1>
            <Sev s={a.severity} /> {a.title}
          </h1>
        </div>
        <div className="toolbar">
          <Status s={a.status} />
          {edit && a.status === "new" && (
            <button className="btn" disabled={busy} onClick={() => void update({ status: "acknowledged", assignee: me.email })}>
              Acknowledge &amp; assign to me
            </button>
          )}
          {edit && a.status !== "closed" && a.assignee !== me.email && a.status !== "new" && (
            <button className="btn" disabled={busy} onClick={() => void update({ assignee: me.email })}>
              Assign to me
            </button>
          )}
          {edit && !a.case_id && (
            <button className="btn" onClick={() => void openCase()}>
              Open case
            </button>
          )}
          {a.case_id && (
            <Link className="btn" to={`/cases/${a.case_id}`}>
              View case
            </Link>
          )}
          <Link className="btn ghost" to={`/assistant?alert=${a.alert_id}`}>
            Ask assistant
          </Link>
        </div>
      </div>
      <ErrorBox error={actionError} />

      <div className="grid-2-1">
        <div className="stack">
          <Card title="AI triage (Gemini)" actions={edit && <button className="btn ghost small" onClick={() => void api(`/api/v1/alerts/${id}/retriage`, { method: "POST" }).then(reload)}>Re-run</button>} className="triage">
            {t.status === "done" ? (
              <>
                <div className="triage-head">
                  <Verdict v={t.verdict} />
                  <span className="chip">confidence: {t.confidence}</span>
                  {t.recommended_severity && (
                    <span className="chip">
                      suggests <Sev s={t.recommended_severity} />
                    </span>
                  )}
                  {t.prompt_injection_detected && <span className="chip verdict-likely_malicious">Prompt injection attempt in logs</span>}
                </div>
                <p className="lead">{t.summary}</p>
                {t.reasoning && <p>{t.reasoning}</p>}
                {!!t.recommended_actions?.length && (
                  <>
                    <h4>Recommended actions</h4>
                    <ol>
                      {t.recommended_actions.map((x, i) => (
                        <li key={i}>{x}</li>
                      ))}
                    </ol>
                  </>
                )}
                {!!t.investigation_queries?.length && (
                  <>
                    <h4>Investigation queries (BigQuery)</h4>
                    {t.investigation_queries.map((q, i) => (
                      <div key={i} className="query">
                        <pre className="code">{q}</pre>
                        <Copy text={q} />
                      </div>
                    ))}
                  </>
                )}
                <p className="muted small">
                  {t.model} · {fmtTime(t.generated_at)} · AI output is advisory; verify before acting.
                </p>
              </>
            ) : t.status === "failed" ? (
              <div className="error">Triage failed: {t.error ?? "unknown error"}</div>
            ) : (
              <Spinner label="Gemini is triaging this alert" />
            )}
          </Card>

          <Card title={`Evidence (${data.events.length} of ${a.count} events)`}>
            <EventsTable events={data.events} />
          </Card>

          <Card title="Notes">
            {data.notes.length === 0 && <Empty>No notes yet.</Empty>}
            <ul className="timeline">
              {data.notes.map((n) => (
                <li key={n.id}>
                  <div className="muted small">
                    {n.author} · {fmtTime(n.ts)}
                  </div>
                  <div className="pre-wrap">{n.text}</div>
                </li>
              ))}
            </ul>
            {edit && (
              <form onSubmit={addNote} className="inline-form">
                <textarea value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add an investigation note…" rows={3} />
                <button className="btn">Add note</button>
              </form>
            )}
          </Card>
        </div>

        <div className="stack">
          <Card title="Details">
            <KeyValue
              rows={[
                ["First seen", fmtTime(a.first_seen)],
                ["Last seen", fmtTime(a.last_seen)],
                ["Events", a.count],
                ["Detection", `${a.rule_type} · ${a.rule_id}`],
                ["Sources", (a.source_types || []).join(", ") || "—"],
                ["Assignee", a.assignee ?? "—"],
                ["Disposition", a.disposition?.replace(/_/g, " ") ?? "—"],
              ]}
            />
            {a.description && <p>{a.description}</p>}
            {a.details && <p className="mono small wrap">{a.details}</p>}
          </Card>
          <Card title="Entities">
            {Object.entries(a.entities || {}).map(([k, vs]) =>
              vs?.length ? (
                <div key={k} className="entity-group">
                  <div className="muted small">{k}</div>
                  <div className="chips">
                    {vs.map((v) => (
                      <Link key={v} className={`chip entity entity-${k}`} to={`/hunt?${k === "ips" ? "ip" : k === "hosts" ? "host" : k === "users" ? "principal" : "text"}=${encodeURIComponent(v)}`}>
                        {v}
                      </Link>
                    ))}
                  </div>
                </div>
              ) : null,
            )}
          </Card>
          {!!a.mitre?.length && (
            <Card title="MITRE ATT&CK">
              <ul className="plain">
                {a.mitre.map((m) => (
                  <li key={m.technique_id}>
                    <a href={`https://attack.mitre.org/techniques/${m.technique_id.replace(".", "/")}/`} target="_blank" rel="noreferrer noopener">
                      {m.technique_id}
                    </a>{" "}
                    {m.technique} <span className="muted">({m.tactic})</span>
                  </li>
                ))}
              </ul>
            </Card>
          )}
          {!!a.response?.length && (
            <Card title="Response playbook">
              <ol>
                {a.response.map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ol>
            </Card>
          )}
          {edit && a.status !== "closed" && (
            <Card title="Close alert">
              <select value={disposition} onChange={(e) => setDisposition(e.target.value)} aria-label="Disposition">
                <option value="">Choose a disposition…</option>
                {DISPOSITIONS.map(([v, l]) => (
                  <option key={v} value={v}>
                    {l}
                  </option>
                ))}
              </select>
              <button className="btn danger block" disabled={!disposition || busy} onClick={() => void update({ status: "closed", disposition })}>
                Close alert
              </button>
            </Card>
          )}
          {edit && a.status === "closed" && (
            <button className="btn block" onClick={() => void update({ status: "in_progress" })}>
              Reopen
            </button>
          )}
          {edit && (
            <Card title="Severity">
              <select value={a.severity} onChange={(e) => void update({ severity: e.target.value as Severity })} aria-label="Severity">
                {SEVERITIES.map((s) => (
                  <option key={s}>{s}</option>
                ))}
              </select>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
