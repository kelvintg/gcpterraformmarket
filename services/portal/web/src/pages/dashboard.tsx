import { Link } from "react-router-dom";
import { Severity, useApi } from "../api";
import { ago, Card, Empty, ErrorBox, Sev, SEVERITIES, Spinner } from "../components";

interface Overview {
  open_by_severity: Record<Severity, number>;
  new: number;
  open_cases: number;
  alerts_24h: number;
  timeline: ({ hour: string } & Record<Severity, number>)[];
  top_rules: { rule_id: string; title: string; count: number; severity: Severity }[];
  ai_verdicts: Record<string, number>;
  sources: { source_type?: string; events_24h?: number; last_event?: string; error?: string }[];
}

export function Freshness({ last }: { last?: string }) {
  if (!last) return <span className="dot dot-grey" title="No events" />;
  const minutes = (Date.now() - new Date(last).getTime()) / 60000;
  const cls = minutes < 30 ? "green" : minutes < 180 ? "amber" : "red";
  return <span className={`dot dot-${cls}`} title={`Last event ${ago(last)}`} />;
}

function Timeline({ data }: { data: Overview["timeline"] }) {
  const max = Math.max(1, ...data.map((d) => SEVERITIES.reduce((s, k) => s + (d[k] || 0), 0)));
  const w = 720, h = 160, bw = w / data.length;
  return (
    <svg viewBox={`0 0 ${w} ${h + 22}`} className="chart" role="img" aria-label="Alerts per hour, last 24 hours">
      {data.map((d, i) => {
        let y = h;
        return (
          <g key={d.hour}>
            {[...SEVERITIES].reverse().map((k) => {
              const v = d[k] || 0;
              if (!v) return null;
              const bh = (v / max) * (h - 8);
              y -= bh;
              return (
                <rect key={k} x={i * bw + 2} y={y} width={bw - 4} height={bh} className={`bar-${k}`}>
                  <title>{`${new Date(d.hour).toISOString().slice(11, 16)} UTC · ${k}: ${v}`}</title>
                </rect>
              );
            })}
            {i % 4 === 0 && (
              <text x={i * bw + bw / 2} y={h + 16} className="axis" textAnchor="middle">
                {new Date(d.hour).toISOString().slice(11, 16)}
              </text>
            )}
          </g>
        );
      })}
    </svg>
  );
}

export function Dashboard() {
  const { data, error, loading } = useApi<Overview>("/api/v1/overview");
  if (error) return <ErrorBox error={error} />;
  if (!data) return loading ? <Spinner /> : null;
  const totalOpen = SEVERITIES.reduce((s, k) => s + (data.open_by_severity[k] || 0), 0);
  const verdictTotal = Object.values(data.ai_verdicts).reduce((a, b) => a + b, 0) || 1;

  return (
    <div className="page">
      <div className="page-head">
        <h1>Overview</h1>
        <span className="muted">Last 24 hours · UTC</span>
      </div>
      <div className="kpis">
        <Link to="/alerts?status=open" className="kpi">
          <div className="kpi-label">Open alerts</div>
          <div className="kpi-value">{totalOpen}</div>
        </Link>
        {(["critical", "high", "medium"] as Severity[]).map((s) => (
          <Link key={s} to={`/alerts?status=open&severity=${s}`} className={`kpi kpi-${s}`}>
            <div className="kpi-label">
              <Sev s={s} />
            </div>
            <div className="kpi-value">{data.open_by_severity[s] || 0}</div>
          </Link>
        ))}
        <Link to="/alerts?status=new" className="kpi">
          <div className="kpi-label">Untriaged (new)</div>
          <div className="kpi-value">{data.new}</div>
        </Link>
        <Link to="/cases" className="kpi">
          <div className="kpi-label">Open cases</div>
          <div className="kpi-value">{data.open_cases}</div>
        </Link>
      </div>

      <div className="grid-2">
        <Card title={`Alerts per hour (${data.alerts_24h})`}>
          <Timeline data={data.timeline} />
          <div className="legend">
            {SEVERITIES.map((s) => (
              <span key={s}>
                <i className={`swatch bar-${s}`} /> {s}
              </span>
            ))}
          </div>
        </Card>
        <Card title="Gemini triage verdicts (24h)">
          {Object.keys(data.ai_verdicts).length === 0 ? (
            <Empty>No alerts in the last 24 hours.</Empty>
          ) : (
            <div className="hbars">
              {Object.entries(data.ai_verdicts)
                .sort((a, b) => b[1] - a[1])
                .map(([k, v]) => (
                  <div key={k} className="hbar">
                    <span className="hbar-label">{k.replace(/_/g, " ")}</span>
                    <span className="hbar-track">
                      <span className={`hbar-fill verdict-${k}`} style={{ width: `${(v / verdictTotal) * 100}%` }} />
                    </span>
                    <span className="hbar-value">{v}</span>
                  </div>
                ))}
            </div>
          )}
        </Card>
      </div>

      <div className="grid-2">
        <Card title="Top detections (24h)">
          {data.top_rules.length === 0 ? (
            <Empty>Quiet day: no detections fired.</Empty>
          ) : (
            <table className="table">
              <tbody>
                {data.top_rules.map((r) => (
                  <tr key={r.rule_id}>
                    <td>
                      <Sev s={r.severity} />
                    </td>
                    <td>{r.title}</td>
                    <td className="num">{r.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        <Card title="Data sources (24h)" actions={<Link to="/sources">Details</Link>}>
          {data.sources.length === 0 ? (
            <Empty>No events received yet. Connect a data source (Sources page).</Empty>
          ) : data.sources[0]?.error ? (
            <div className="error">{data.sources[0].error}</div>
          ) : (
            <table className="table">
              <tbody>
                {data.sources.map((s) => (
                  <tr key={s.source_type}>
                    <td>
                      <Freshness last={s.last_event} /> {s.source_type}
                    </td>
                    <td className="num">{(s.events_24h ?? 0).toLocaleString()}</td>
                    <td className="muted">{ago(s.last_event)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
    </div>
  );
}
