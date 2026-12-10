import { FormEvent, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, ApiError } from "../api";
import { Card, ErrorBox, Markdown, Spinner } from "../components";

interface Turn {
  role: "user" | "model";
  text: string;
}

const STARTERS = [
  "Which of today's alerts should I look at first, and why?",
  "Explain this alert to a non-technical manager.",
  "Write a BigQuery query to find all actions by this principal in the last 7 days.",
  "What containment steps do you recommend?",
];

export function Assistant() {
  const [params] = useSearchParams();
  const alertId = params.get("alert");
  const caseId = params.get("case");
  const [history, setHistory] = useState<Turn[]>([]);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const end = useRef<HTMLDivElement>(null);

  useEffect(() => end.current?.scrollIntoView({ behavior: "smooth" }), [history, busy]);

  async function send(e?: FormEvent, text?: string) {
    e?.preventDefault();
    const q = (text ?? message).trim();
    if (!q) return;
    setBusy(true);
    setError(null);
    setMessage("");
    const prior = history.slice(-12);
    setHistory([...history, { role: "user", text: q }]);
    try {
      const r = await api<{ answer: string }>("/api/v1/assistant", { method: "POST", json: { message: q, alert_id: alertId, case_id: caseId, history: prior } });
      setHistory((h) => [...h, { role: "model", text: r.answer }]);
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="page">
      <div className="page-head">
        <h1>Analyst assistant</h1>
        <span className="muted">
          Gemini on Vertex AI · your data stays in this tenant's Google Cloud project
          {alertId && (
            <>
              {" · context: "}
              <Link to={`/alerts/${alertId}`}>alert</Link>
            </>
          )}
          {caseId && (
            <>
              {" · context: "}
              <Link to={`/cases/${caseId}`}>case</Link>
            </>
          )}
        </span>
      </div>
      <Card className="chat">
        <div className="chat-log">
          {history.length === 0 && (
            <div className="starters">
              {STARTERS.map((s) => (
                <button key={s} className="btn ghost" onClick={() => void send(undefined, s)}>
                  {s}
                </button>
              ))}
            </div>
          )}
          {history.map((t, i) => (
            <div key={i} className={`bubble ${t.role}`}>
              {t.role === "model" ? <Markdown text={t.text} /> : <div className="pre-wrap">{t.text}</div>}
            </div>
          ))}
          {busy && <Spinner label="Thinking" />}
          <div ref={end} />
        </div>
        <ErrorBox error={error} />
        <form onSubmit={send} className="inline-form">
          <textarea
            rows={2}
            value={message}
            maxLength={4000}
            placeholder="Ask about an alert, a technique, or how to investigate…"
            onChange={(e) => setMessage(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                void send();
              }
            }}
          />
          <button className="btn primary" disabled={busy}>
            Send
          </button>
        </form>
        <p className="muted small">AI answers can be wrong. Verify before acting; never paste secrets.</p>
      </Card>
    </div>
  );
}
