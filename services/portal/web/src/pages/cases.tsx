import { FormEvent, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, ApiError, Case, Severity, useApi } from "../api";
import { ago, Card, Empty, EntityChips, ErrorBox, fmtTime, KeyValue, Markdown, Sev, SEVERITIES, Spinner, Status } from "../components";
import { canEdit, useMe } from "../session";

const CASE_STATUSES = ["open", "investigating", "contained", "resolved", "closed"];

export function Cases() {
  const [params, setParams] = useSearchParams();
  const status = params.get("status") ?? "open";
  const { data, error, loading } = useApi<{ items: Case[] }>(`/api/v1/cases?status=${status}`);
  const me = useMe();
  const navigate = useNavigate();
  const [creating, setCreating] = useState(false);
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState<Severity>("medium");
  const [description, setDescription] = useState("");
  const [createError, setCreateError] = useState<ApiError | null>(null);

  async function create(e: FormEvent) {
    e.preventDefault();
    try {
      const c = await api<Case>("/api/v1/cases", { method: "POST", json: { title, severity, description } });
      navigate(`/cases/${c.case_id}`);
    } catch (err) {
      setCreateError(err as ApiError);
    }
  }

  return (
    <div className="page">
      <div className="page-head">
        <h1>Cases</h1>
        <div className="toolbar">
          <select value={status} onChange={(e) => setParams({ status: e.target.value })} aria-label="Status">
            <option value="open">Open (all active)</option>
            {CASE_STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
            <option value="all">All</option>
          </select>
          {canEdit(me) && (
            <button className="btn primary" onClick={() => setCreating(!creating)}>
              New case
            </button>
          )}
        </div>
      </div>
      {creating && (
        <Card title="New case">
          <form onSubmit={create} className="form-grid">
            <label>
              Title
              <input required minLength={3} maxLength={200} value={title} onChange={(e) => setTitle(e.target.value)} />
            </label>
            <label>
              Severity
              <select value={severity} onChange={(e) => setSeverity(e.target.value as Severity)}>
                {SEVERITIES.map((s) => (
                  <option key={s}>{s}</option>
                ))}
              </select>
            </label>
            <label className="span-2">
              Description
              <textarea rows={4} value={description} onChange={(e) => setDescription(e.target.value)} />
            </label>
            <ErrorBox error={createError} />
            <button className="btn primary">Create case</button>
          </form>
        </Card>
      )}
      <ErrorBox error={error} />
      <Card>
        {loading && <Spinner />}
        {data && data.items.length === 0 && <Empty>No cases.</Empty>}
        {data && data.items.length > 0 && (
          <table className="table clickable">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Case</th>
                <th>Status</th>
                <th className="num">Alerts</th>
                <th>Assignee</th>
                <th>Updated</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((c) => (
                <tr key={c.case_id} onClick={() => navigate(`/cases/${c.case_id}`)}>
                  <td>
                    <Sev s={c.severity} />
                  </td>
                  <td>
                    <Link to={`/cases/${c.case_id}`} className="title-link" onClick={(e) => e.stopPropagation()}>
                      {c.title}
                    </Link>
                    <div className="muted small">opened by {c.created_by}</div>
                  </td>
                  <td>
                    <Status s={c.status} />
                  </td>
                  <td className="num">{c.alert_ids?.length ?? 0}</td>
                  <td className="small">{c.assignee}</td>
                  <td>{ago(c.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}

interface CaseDetailResponse {
  case: Case;
  alerts: { alert_id: string; title: string; severity: Severity; status: string; first_seen: string; last_seen: string; count: number; entities?: Record<string, string[]> }[];
  comments: { id: string; ts: string; author: string; text: string; kind: string }[];
}

export function CaseDetail() {
  const { id } = useParams();
  const { data, error, loading, reload } = useApi<CaseDetailResponse>(id ? `/api/v1/cases/${id}` : null);
  const me = useMe();
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<ApiError | null>(null);
  const [linkIds, setLinkIds] = useState("");

  if (error) return <ErrorBox error={error} />;
  if (!data) return loading ? <Spinner /> : null;
  const c = data.case;
  const edit = canEdit(me);

  async function run(fn: () => Promise<unknown>) {
    setBusy(true);
    setActionError(null);
    try {
      await fn();
      reload();
    } catch (e) {
      setActionError(e as ApiError);
    } finally {
      setBusy(false);
    }
  }

  function downloadReport() {
    if (!c.report) return;
    const blob = new Blob([c.report.markdown], { type: "text/markdown" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `incident-report-${c.case_id}.md`;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="crumbs">
            <Link to="/cases">Cases</Link> / {c.case_id}
          </div>
          <h1>
            <Sev s={c.severity} /> {c.title}
          </h1>
        </div>
        <div className="toolbar">
          {edit ? (
            <select value={c.status} disabled={busy} onChange={(e) => void run(() => api(`/api/v1/cases/${id}`, { method: "PATCH", json: { status: e.target.value } }))} aria-label="Case status">
              {CASE_STATUSES.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          ) : (
            <Status s={c.status} />
          )}
          {edit && c.assignee !== me.email && (
            <button className="btn" disabled={busy} onClick={() => void run(() => api(`/api/v1/cases/${id}`, { method: "PATCH", json: { assignee: me.email } }))}>
              Assign to me
            </button>
          )}
          <Link className="btn ghost" to={`/assistant?case=${c.case_id}`}>
            Ask assistant
          </Link>
        </div>
      </div>
      <ErrorBox error={actionError} />
      <div className="grid-2-1">
        <div className="stack">
          <Card title="Summary">
            <KeyValue
              rows={[
                ["Assignee", c.assignee],
                ["Opened", `${fmtTime(c.created_at)} by ${c.created_by}`],
                ["Updated", fmtTime(c.updated_at)],
              ]}
            />
            {c.description ? <p className="pre-wrap">{c.description}</p> : <p className="muted">No description.</p>}
          </Card>
          <Card title={`Linked alerts (${data.alerts.length})`}>
            {data.alerts.length === 0 && <Empty>No alerts linked yet.</Empty>}
            {data.alerts.length > 0 && (
              <table className="table">
                <tbody>
                  {data.alerts.map((a) => (
                    <tr key={a.alert_id}>
                      <td>
                        <Sev s={a.severity} />
                      </td>
                      <td>
                        <Link to={`/alerts/${a.alert_id}`}>{a.title}</Link>
                        <div>
                          <EntityChips entities={a.entities} />
                        </div>
                      </td>
                      <td>
                        <Status s={a.status} />
                      </td>
                      <td className="num">{a.count}</td>
                      <td className="small">{fmtTime(a.first_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {edit && (
              <form
                className="inline-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  const ids = linkIds.split(/[\s,]+/).filter(Boolean);
                  if (ids.length) void run(() => api(`/api/v1/cases/${id}/alerts`, { method: "POST", json: { alert_ids: ids } }).then(() => setLinkIds("")));
                }}
              >
                <input placeholder="Link alert IDs (comma separated)" value={linkIds} onChange={(e) => setLinkIds(e.target.value)} />
                <button className="btn">Link</button>
              </form>
            )}
          </Card>
          <Card
            title="Incident report"
            actions={
              <>
                {c.report && (
                  <button className="btn ghost small" onClick={downloadReport}>
                    Download .md
                  </button>
                )}
                {edit && (
                  <button className="btn small" disabled={busy} onClick={() => void run(() => api(`/api/v1/cases/${id}/report`, { method: "POST" }))}>
                    {busy ? "Generating…" : c.report ? "Regenerate" : "Generate with Gemini"}
                  </button>
                )}
              </>
            }
          >
            {c.report ? (
              <>
                <Markdown text={c.report.markdown} />
                <p className="muted small">
                  {c.report.model} · {fmtTime(c.report.generated_at)} · requested by {c.report.generated_by}. Review before sharing.
                </p>
              </>
            ) : (
              <Empty>No report yet. Gemini drafts one from the case, its alerts and the timeline.</Empty>
            )}
          </Card>
        </div>
        <div className="stack">
          <Card title="Timeline">
            <ul className="timeline">
              {data.comments.map((m) => (
                <li key={m.id} className={m.kind === "event" ? "event" : ""}>
                  <div className="muted small">
                    {m.author} · {fmtTime(m.ts)}
                  </div>
                  <div className="pre-wrap">{m.text}</div>
                </li>
              ))}
            </ul>
            {edit && (
              <form
                className="inline-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (comment.trim()) void run(() => api(`/api/v1/cases/${id}/comments`, { method: "POST", json: { text: comment } }).then(() => setComment("")));
                }}
              >
                <textarea rows={3} placeholder="Add a finding, decision or action taken…" value={comment} onChange={(e) => setComment(e.target.value)} />
                <button className="btn">Add</button>
              </form>
            )}
          </Card>
        </div>
      </div>
    </div>
  );
}
