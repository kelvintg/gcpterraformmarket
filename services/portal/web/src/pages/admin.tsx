import { sendPasswordResetEmail } from "firebase/auth";
import { FormEvent, useMemo, useState } from "react";
import { api, ApiError, Mitre, Severity, useApi } from "../api";
import { ago, Card, Copy, Empty, ErrorBox, fmtTime, Sev, Spinner } from "../components";
import { auth, config } from "../firebase";
import { useMe } from "../session";
import { Freshness } from "./dashboard";

export function Sources() {
  const { data, error, loading } = useApi<{ sources: { source_type: string; events_24h: number; last_event: string; unparsed: number }[] }>("/api/v1/sources");
  return (
    <div className="page">
      <div className="page-head">
        <h1>Data sources</h1>
      </div>
      <ErrorBox error={error} />
      <Card title="Events received (last 24 hours)">
        {loading && <Spinner />}
        {data && data.sources.length === 0 && <Empty>No events yet.</Empty>}
        {data && data.sources.length > 0 && (
          <table className="table">
            <thead>
              <tr>
                <th>Source</th>
                <th className="num">Events</th>
                <th>Last event</th>
              </tr>
            </thead>
            <tbody>
              {data.sources.map((s) => (
                <tr key={s.source_type}>
                  <td>
                    <Freshness last={s.last_event} /> {s.source_type}
                  </td>
                  <td className="num">{s.events_24h.toLocaleString()}</td>
                  <td>
                    {fmtTime(s.last_event)} <span className="muted">({ago(s.last_event)})</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <div className="grid-3">
        <Card title="① Google Cloud logs">
          <p>An aggregated organization-level Log Router sink in your Google Cloud organization publishes Cloud Audit, VPC Flow, firewall, load balancer, GKE, Cloud SQL and Cloud NAT logs to this tenant.</p>
          <p className="muted small">Set up with the customer-log-sink Terraform module (see onboarding guide).</p>
        </Card>
        <Card title="② On-premises collector">
          <p>The SecurityOperationCenterFirst Log Collector VM receives syslog / CEF (Palo Alto, Cisco) and Windows / Active Directory events and forwards them over TLS 1.2+ using Workload Identity Federation (no keys).</p>
        </Card>
        <Card title="③ Microsoft Defender XDR">
          <p>Alerts are pulled every few minutes from the Microsoft Graph Security API with an app registration in your Entra ID tenant (federated credential, no secret).</p>
        </Card>
      </div>
    </div>
  );
}

interface RuleMeta {
  rule_id: string;
  title: string;
  description: string;
  severity: Severity;
  type: string;
  mitre: Mitre[];
  source_types?: string[];
  every_minutes?: number;
}

export function Rules() {
  const { data, error, loading } = useApi<{ rules: RuleMeta[] }>("/api/v1/rules");
  const [q, setQ] = useState("");
  const rules = useMemo(
    () => (data?.rules ?? []).filter((r) => !q || `${r.rule_id} ${r.title} ${r.description} ${r.mitre.map((m) => m.technique_id + m.tactic).join(" ")}`.toLowerCase().includes(q.toLowerCase())),
    [data, q],
  );
  return (
    <div className="page">
      <div className="page-head">
        <h1>Detection rules</h1>
        <div className="toolbar">
          <input placeholder="Filter rules, techniques…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
      </div>
      <ErrorBox error={error} />
      {loading && <Spinner />}
      <Card title={`${rules.length} active rules · streaming, correlation (BigQuery) and Vertex AI anomaly`}>
        <table className="table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Rule</th>
              <th>Type</th>
              <th>MITRE ATT&amp;CK</th>
              <th>Sources</th>
            </tr>
          </thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.rule_id}>
                <td>
                  <Sev s={r.severity} />
                </td>
                <td>
                  <strong>{r.title}</strong>
                  <div className="muted small">{r.description}</div>
                </td>
                <td>{r.type === "correlation" ? `correlation / ${r.every_minutes}m` : r.type}</td>
                <td className="small">
                  {r.mitre.map((m) => (
                    <div key={m.technique_id}>
                      {m.technique_id} <span className="muted">{m.tactic}</span>
                    </div>
                  ))}
                </td>
                <td className="small">{(r.source_types ?? []).join(", ") || "events lake"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}

interface UserRow {
  uid: string;
  email: string;
  role: string;
  disabled?: boolean;
  last_seen?: string;
  invited_by?: string;
}

export function Admin() {
  const me = useMe();
  const users = useApi<{ items: UserRow[] }>("/api/v1/admin/users");
  const audit = useApi<{ items: { id: string; ts: string; actor: string; action: string; target: string }[] }>("/api/v1/admin/audit");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("analyst");
  const [invite, setInvite] = useState<{ email: string; setup_link: string } | null>(null);
  const [err, setErr] = useState<ApiError | null>(null);
  const [mailed, setMailed] = useState(false);

  async function doInvite(e: FormEvent) {
    e.preventDefault();
    setErr(null);
    setMailed(false);
    try {
      setInvite(await api<{ email: string; setup_link: string }>("/api/v1/admin/users", { method: "POST", json: { email, role } }));
      setEmail("");
      users.reload();
    } catch (x) {
      setErr(x as ApiError);
    }
  }

  async function change(uid: string, fields: Record<string, unknown>) {
    setErr(null);
    try {
      await api(`/api/v1/admin/users/${uid}`, { method: "PATCH", json: fields });
      users.reload();
      audit.reload();
    } catch (x) {
      setErr(x as ApiError);
    }
  }

  return (
    <div className="page">
      <div className="page-head">
        <h1>Administration</h1>
        <span className="muted">
          Tenant {config().tenant} · release {config().release}
        </span>
      </div>
      <ErrorBox error={err} />
      <Card title="Invite a user">
        <form onSubmit={doInvite} className="inline-form">
          <input type="email" required placeholder="name@company.com" value={email} onChange={(e) => setEmail(e.target.value)} />
          <select value={role} onChange={(e) => setRole(e.target.value)} aria-label="Role">
            <option value="viewer">Viewer (read only)</option>
            <option value="analyst">Analyst</option>
            <option value="admin">Administrator</option>
          </select>
          <button className="btn primary">Invite</button>
        </form>
        {invite && (
          <div className="info">
            <p>
              <strong>{invite.email}</strong> can now set a password and enrol two-step verification. Send the invitation email, or share the one-time setup link over a secure channel.
            </p>
            <div className="toolbar">
              <button
                className="btn"
                onClick={() => void sendPasswordResetEmail(auth(), invite.email, { url: `${location.origin}/login` }).then(() => setMailed(true))}
              >
                {mailed ? "Email sent" : "Send invitation email"}
              </button>
              <Copy text={invite.setup_link} label="Copy setup link" />
            </div>
          </div>
        )}
      </Card>
      <Card title="Users">
        {users.loading && <Spinner />}
        <table className="table">
          <thead>
            <tr>
              <th>Email</th>
              <th>Role</th>
              <th>Status</th>
              <th>Last active</th>
            </tr>
          </thead>
          <tbody>
            {(users.data?.items ?? []).map((u) => (
              <tr key={u.uid}>
                <td>
                  {u.email} {u.uid === me.uid && <span className="chip">you</span>}
                </td>
                <td>
                  <select value={u.role} disabled={u.uid === me.uid} onChange={(e) => void change(u.uid, { role: e.target.value })} aria-label="Role">
                    <option value="viewer">viewer</option>
                    <option value="analyst">analyst</option>
                    <option value="admin">admin</option>
                  </select>
                </td>
                <td>
                  {u.uid !== me.uid && (
                    <button className={`btn small ${u.disabled ? "" : "danger"}`} onClick={() => void change(u.uid, { disabled: !u.disabled })}>
                      {u.disabled ? "Enable" : "Disable"}
                    </button>
                  )}
                  {u.disabled ? <span className="chip muted">disabled</span> : <span className="chip">active</span>}
                </td>
                <td>{ago(u.last_seen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      <Card title="Audit trail (latest 300)">
        {audit.loading && <Spinner />}
        <table className="table">
          <thead>
            <tr>
              <th>Time (UTC)</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Target</th>
            </tr>
          </thead>
          <tbody>
            {(audit.data?.items ?? []).map((a) => (
              <tr key={a.id}>
                <td className="mono small">{fmtTime(a.ts)}</td>
                <td className="small">{a.actor}</td>
                <td>{a.action}</td>
                <td className="small wrap">{a.target}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
