import { Fragment, ReactNode, useState } from "react";
import { ApiError, Severity } from "./api";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export function Sev({ s }: { s?: string | null }) {
  const v = (s || "info") as Severity;
  return <span className={`sev sev-${v}`}>{v}</span>;
}

export function Status({ s }: { s?: string | null }) {
  return <span className={`status status-${(s || "new").replace(/_/g, "-")}`}>{(s || "new").replace(/_/g, " ")}</span>;
}

const VERDICT_LABEL: Record<string, string> = {
  likely_malicious: "Likely malicious",
  suspicious: "Suspicious",
  likely_benign: "Likely benign",
  insufficient_data: "Insufficient data",
};

export function Verdict({ v, status }: { v?: string; status?: string }) {
  if (!v) return <span className="chip muted">{status === "failed" ? "AI failed" : status === "done" ? "—" : "AI pending"}</span>;
  return <span className={`chip verdict-${v}`}>{VERDICT_LABEL[v] ?? v}</span>;
}

export function ago(iso?: string | null): string {
  if (!iso) return "—";
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return `${Math.max(s, 0)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

export function fmtTime(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

export function fmtBytes(n: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
}

export function Spinner({ label = "Loading" }: { label?: string }) {
  return (
    <div className="spinner" role="status">
      <span className="spin" /> {label}…
    </div>
  );
}

export function ErrorBox({ error }: { error: ApiError | Error | null | undefined }) {
  if (!error) return null;
  const fields = (error as ApiError).fields;
  return (
    <div className="error" role="alert">
      {error.message}
      {fields?.length ? (
        <ul>
          {fields.map((f) => (
            <li key={f.field}>
              {f.field}: {f.message}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function Card({ title, actions, children, className = "" }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <header className="card-head">
          <h2>{title}</h2>
          <div className="card-actions">{actions}</div>
        </header>
      )}
      {children}
    </section>
  );
}

export function EntityChips({ entities }: { entities?: Record<string, string[]> }) {
  if (!entities) return null;
  const items = Object.entries(entities).flatMap(([k, vs]) => (vs || []).slice(0, 3).map((v) => ({ k, v })));
  if (!items.length) return <span className="muted">—</span>;
  return (
    <span className="chips">
      {items.slice(0, 4).map(({ k, v }) => (
        <span key={k + v} className={`chip entity entity-${k}`} title={`${k}: ${v}`}>
          {v.length > 38 ? v.slice(0, 36) + "…" : v}
        </span>
      ))}
    </span>
  );
}

export function Copy({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="btn ghost small"
      onClick={() => {
        void navigator.clipboard.writeText(text).then(() => {
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        });
      }}
    >
      {done ? "Copied" : label}
    </button>
  );
}

/** Minimal, safe Markdown renderer (no HTML passthrough): headings, lists, code, bold, inline code. */
export function Markdown({ text }: { text: string }) {
  const blocks: ReactNode[] = [];
  const lines = text.replace(/\r/g, "").split("\n");
  let i = 0;
  const inline = (s: string, key: string): ReactNode[] =>
    s.split(/(`[^`]+`|\*\*[^*]+\*\*)/g).map((part, j) => {
      if (part.startsWith("`") && part.endsWith("`") && part.length > 1) return <code key={key + j}>{part.slice(1, -1)}</code>;
      if (part.startsWith("**") && part.endsWith("**") && part.length > 3) return <strong key={key + j}>{part.slice(2, -2)}</strong>;
      return <Fragment key={key + j}>{part}</Fragment>;
    });
  while (i < lines.length) {
    const line = lines[i];
    if (line.startsWith("```")) {
      const code: string[] = [];
      i++;
      while (i < lines.length && !lines[i].startsWith("```")) code.push(lines[i++]);
      i++;
      blocks.push(
        <pre key={`c${i}`} className="code">
          {code.join("\n")}
        </pre>,
      );
      continue;
    }
    const h = /^(#{1,4})\s+(.*)$/.exec(line);
    if (h) {
      const Tag = (`h${Math.min(h[1].length + 2, 6)}`) as "h3";
      blocks.push(<Tag key={`h${i}`}>{inline(h[2], `h${i}`)}</Tag>);
      i++;
      continue;
    }
    if (/^\s*([-*]|\d+\.)\s+/.test(line)) {
      const ordered = /^\s*\d+\./.test(line);
      const items: string[] = [];
      while (i < lines.length && /^\s*([-*]|\d+\.)\s+/.test(lines[i])) items.push(lines[i++].replace(/^\s*([-*]|\d+\.)\s+/, ""));
      const List = ordered ? "ol" : "ul";
      blocks.push(
        <List key={`l${i}`}>
          {items.map((it, j) => (
            <li key={j}>{inline(it, `l${i}-${j}`)}</li>
          ))}
        </List>,
      );
      continue;
    }
    if (/^\|.*\|$/.test(line.trim())) {
      const rows: string[][] = [];
      while (i < lines.length && /^\|.*\|$/.test(lines[i].trim())) {
        const cells = lines[i].trim().slice(1, -1).split("|").map((c) => c.trim());
        if (!cells.every((c) => /^:?-{2,}:?$/.test(c))) rows.push(cells);
        i++;
      }
      blocks.push(
        <table key={`t${i}`} className="md-table">
          <tbody>
            {rows.map((r, j) => (
              <tr key={j}>{r.map((c, k) => (j === 0 ? <th key={k}>{inline(c, `t${i}${j}${k}`)}</th> : <td key={k}>{inline(c, `t${i}${j}${k}`)}</td>))}</tr>
            ))}
          </tbody>
        </table>,
      );
      continue;
    }
    if (!line.trim()) {
      i++;
      continue;
    }
    const para: string[] = [];
    while (i < lines.length && lines[i].trim() && !/^(#{1,4}\s|```|\s*([-*]|\d+\.)\s|\|)/.test(lines[i])) para.push(lines[i++]);
    if (!para.length) para.push(lines[i++]);
    blocks.push(<p key={`p${i}`}>{inline(para.join(" "), `p${i}`)}</p>);
  }
  return <div className="markdown">{blocks}</div>;
}

export function KeyValue({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="kv">
      {rows.map(([k, v]) => (
        <Fragment key={k}>
          <dt>{k}</dt>
          <dd>{v ?? "—"}</dd>
        </Fragment>
      ))}
    </dl>
  );
}

export function JsonView({ value }: { value: unknown }) {
  let text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  try {
    if (typeof value === "string") text = JSON.stringify(JSON.parse(value), null, 2);
  } catch {
    /* keep raw string */
  }
  return <pre className="code json">{text}</pre>;
}
