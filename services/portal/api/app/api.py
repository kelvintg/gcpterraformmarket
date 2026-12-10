"""REST API v1 for the SOC portal."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from pydantic import BaseModel, EmailStr, Field

from socfirst_core import gemini, rules
from socfirst_core.alerts import DISPOSITIONS, STATUSES

from . import auth, bq, store
from .auth import User
from .config import settings

router = APIRouter(prefix="/api/v1")
Severity = Literal["info", "low", "medium", "high", "critical"]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
class _RateLimiter:
    """Per-user sliding window for expensive (Gemini) endpoints, per instance."""

    def __init__(self, limit: int, window_s: int):
        self.limit, self.window = limit, window_s
        self.hits: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def check(self, key: str) -> None:
        now = time.monotonic()
        with self.lock:
            q = self.hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                raise HTTPException(429, {"code": "rate_limited", "message": "Too many AI requests, try again in a few minutes"})
            q.append(now)


ai_limiter = _RateLimiter(limit=30, window_s=300)


@lru_cache(maxsize=1)
def _gemini() -> gemini.Gemini:
    return gemini.Gemini(project=settings.project)


def portal_action_link(firebase_link: str) -> str:
    """Rewrite a Firebase email-action link to the portal's own handler (/auth/action): the browser API
    key is restricted to the portal origin, so the default firebaseapp.com page cannot use it."""
    from urllib.parse import parse_qs, quote, urlparse

    q = parse_qs(urlparse(firebase_link).query)
    mode, code = q.get("mode", ["resetPassword"])[0], q.get("oobCode", [""])[0]
    return f"{settings.origin}/auth/action?mode={quote(mode)}&oobCode={quote(code)}"


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _alert_or_404(alert_id: str) -> dict:
    alert = store.get_alert(alert_id)
    if alert is None:
        raise HTTPException(404, {"code": "not_found", "message": "Alert not found"})
    return alert


def _case_or_404(case_id: str) -> dict:
    case = store.get_case(case_id)
    if case is None:
        raise HTTPException(404, {"code": "not_found", "message": "Case not found"})
    return case


IdPath = Annotated[str, Path(pattern=r"^[A-Za-z0-9_-]{1,64}$")]


# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------
@router.get("/me")
def me(user: User = Depends(auth.any_signed_in)):
    store.upsert_user(user.uid, {"email": user.email, "role": user.role, "last_seen": store.now()})
    return {"uid": user.uid, "email": user.email, "role": user.role, "mfa": user.mfa, "mfa_required": settings.require_mfa, "tenant": settings.tenant, "customer": settings.customer_name}


# ---------------------------------------------------------------------------
# Overview and data sources
# ---------------------------------------------------------------------------
@router.get("/overview")
def overview(user: User = Depends(auth.viewer)):
    counters = store.alert_counters()
    since = store.now() - timedelta(hours=24)
    recent = store.alerts_since(since)
    hours = [(since + timedelta(hours=i)).replace(minute=0, second=0, microsecond=0) for i in range(25)]
    timeline = {h.isoformat(): {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0} for h in hours}
    top: dict[str, dict] = {}
    for a in recent:
        fs = a.get("first_seen")
        if fs:
            key = fs.replace(minute=0, second=0, microsecond=0).astimezone(timezone.utc).isoformat()
            if key in timeline:
                timeline[key][a.get("severity", "info")] += 1
        t = top.setdefault(a.get("rule_id", "?"), {"rule_id": a.get("rule_id"), "title": a.get("title"), "count": 0, "severity": a.get("severity")})
        t["count"] += 1
    verdicts: dict[str, int] = defaultdict(int)
    for a in recent:
        verdicts[(a.get("triage") or {}).get("verdict") or "pending"] += 1
    try:
        sources = bq.source_health()
    except Exception as exc:  # noqa: BLE001 - overview must render even if BigQuery is slow
        sources = [{"error": str(exc)[:200]}]
    return {
        **counters,
        "alerts_24h": len(recent),
        "timeline": [{"hour": k, **v} for k, v in timeline.items()],
        "top_rules": sorted(top.values(), key=lambda x: -x["count"])[:8],
        "ai_verdicts": dict(verdicts),
        "sources": sources,
    }


@router.get("/sources")
def sources(user: User = Depends(auth.viewer)):
    return {"sources": bq.source_health()}


@router.get("/rules")
def list_rules(user: User = Depends(auth.viewer)):
    stream = [{**r.meta(), "type": "stream", "source_types": sorted(r.source_types or []), "group_by": r.group_by, "suppress_minutes": r.suppress_minutes}
              for r in rules.load_stream_rules()]
    corr = [{**r.meta(), "type": "correlation", "every_minutes": r.every_minutes, "lookback_minutes": r.lookback_minutes, "params": r.params}
            for r in rules.load_correlation_rules()]
    return {"rules": stream + corr}


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------
@router.get("/alerts")
def alerts(
    status: str | None = Query(None, pattern=r"^(open|new|acknowledged|in_progress|closed)$"),
    severity: Severity | None = None,
    assignee: str | None = Query(None, max_length=254),
    limit: int = Query(50, ge=1, le=200),
    cursor: str | None = Query(None, pattern=r"^[A-Za-z0-9_-]{1,64}$"),
    user: User = Depends(auth.viewer),
):
    if assignee == "me":
        assignee = user.email
    return store.list_alerts(status, severity, assignee, limit, cursor)


@router.get("/alerts/{alert_id}")
def alert_detail(alert_id: IdPath, user: User = Depends(auth.viewer)):
    alert = _alert_or_404(alert_id)
    first, last = _parse_ts(alert.get("first_seen")), _parse_ts(alert.get("last_seen"))
    events = []
    if first and last:
        try:
            events = bq.events_by_ids(alert.get("event_ids") or [], first - timedelta(hours=1), last + timedelta(hours=1))
        except Exception:  # noqa: BLE001
            events = []
    return {"alert": alert, "events": events, "notes": store.list_notes(alert_id)}


class AlertUpdate(BaseModel):
    status: Literal[STATUSES] | None = None  # type: ignore[valid-type]
    assignee: str | None = Field(None, max_length=254)
    disposition: Literal[DISPOSITIONS] | None = None  # type: ignore[valid-type]
    severity: Severity | None = None


@router.patch("/alerts/{alert_id}")
def update_alert(body: AlertUpdate, alert_id: IdPath, user: User = Depends(auth.analyst)):
    current = _alert_or_404(alert_id)
    updates = body.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(400, {"code": "empty", "message": "Nothing to update"})
    if updates.get("status") == "closed" and not (updates.get("disposition") or current.get("disposition")):
        raise HTTPException(400, {"code": "disposition_required", "message": "Choose a disposition before closing"})
    if updates.get("status") == "closed":
        updates["closed_at"] = store.now()
        updates["closed_by"] = user.email
    if updates.get("status") == "acknowledged" and not current.get("acknowledged_at"):
        updates["acknowledged_at"] = store.now()
    doc = store.alert_store().update_fields(alert_id, updates, actor=user.email)
    store.audit(user.email, "alert.update", alert_id, {k: str(v) for k, v in updates.items()})
    return store.jsonable(doc)


class NoteIn(BaseModel):
    text: str = Field(min_length=1, max_length=10_000)


@router.post("/alerts/{alert_id}/notes")
def add_alert_note(body: NoteIn, alert_id: IdPath, user: User = Depends(auth.analyst)):
    _alert_or_404(alert_id)
    note = store.add_note(alert_id, body.text, user)
    store.audit(user.email, "alert.note", alert_id)
    return note


@router.post("/alerts/{alert_id}/retriage")
def retriage(alert_id: IdPath, user: User = Depends(auth.analyst)):
    alert = _alert_or_404(alert_id)
    ai_limiter.check(user.uid)
    store.db().collection("alerts").document(alert_id).update({"triage": {"status": "pending", "attempts": 0}})
    alert["alert_id"] = alert_id
    store.alert_store().publish({**alert, "triage": {"status": "pending"}}, "created", user.email).result(timeout=30)
    store.audit(user.email, "alert.retriage", alert_id)
    return {"status": "queued"}


# ---------------------------------------------------------------------------
# Events and hunting
# ---------------------------------------------------------------------------
@router.post("/search")
def search(body: bq.SearchRequest, user: User = Depends(auth.analyst)):
    result = bq.search(body)
    store.audit(user.email, "events.search", "soc_events.events", {"filters": body.model_dump(mode="json", exclude_none=True), "bytes": result["bytes_processed"]})
    return result


class HuntIn(BaseModel):
    question: str = Field(min_length=3, max_length=2000)


@router.post("/search/nl")
def natural_language_hunt(body: HuntIn, user: User = Depends(auth.analyst)):
    ai_limiter.check(user.uid)
    now = store.now()
    prompt = f"Current time (UTC): {now.isoformat()}\nAnalyst question:\n" + gemini.untrusted(body.question)
    filters = _gemini().json(gemini.HUNT_SYSTEM, prompt, gemini.HUNT_SCHEMA)
    explanation = filters.pop("explanation", "")
    clean = {k: v for k, v in filters.items() if v not in (None, "")}
    try:
        req = bq.SearchRequest(**clean)
    except Exception:  # noqa: BLE001 - fall back to a safe default window
        req = bq.SearchRequest(start=now - timedelta(hours=24), end=now, **{k: v for k, v in clean.items() if k not in ("start", "end")})
    result = bq.search(req)
    store.audit(user.email, "events.nl_search", "soc_events.events", {"question": body.question[:500]})
    return {"filters": req.model_dump(mode="json", exclude_none=True), "explanation": explanation, **result}


@router.get("/events/{event_id}")
def event(event_id: Annotated[str, Path(pattern=r"^[a-f0-9]{32}$")], t: datetime = Query(...), user: User = Depends(auth.analyst)):
    row = bq.event_detail(event_id, t if t.tzinfo else t.replace(tzinfo=timezone.utc))
    if row is None:
        raise HTTPException(404, {"code": "not_found", "message": "Event not found"})
    store.audit(user.email, "events.view", event_id)
    return row


# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------
class CaseIn(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field("", max_length=20_000)
    severity: Severity = "medium"
    assignee: str | None = Field(None, max_length=254)
    alert_ids: list[str] = Field(default_factory=list, max_length=100)


@router.get("/cases")
def cases(status: str | None = Query("open", pattern=r"^(open|investigating|contained|resolved|closed|all)$"), user: User = Depends(auth.viewer)):
    return {"items": store.list_cases(None if status == "all" else status, 200)}


@router.post("/cases")
def create_case(body: CaseIn, user: User = Depends(auth.analyst)):
    case = store.create_case(body.model_dump(), user)
    if body.alert_ids:
        case = store.link_alerts(case["case_id"], body.alert_ids, user)
    store.add_comment(case["case_id"], f"Case opened by {user.email}", user, kind="event")
    store.audit(user.email, "case.create", case["case_id"])
    return case


@router.get("/cases/{case_id}")
def case_detail(case_id: IdPath, user: User = Depends(auth.viewer)):
    case = _case_or_404(case_id)
    alerts = [a for a in (store.get_alert(i) for i in (case.get("alert_ids") or [])[:100]) if a]
    summaries = [{k: a.get(k) for k in ("alert_id", "title", "severity", "status", "first_seen", "last_seen", "count", "entities")} for a in alerts]
    return {"case": case, "alerts": summaries, "comments": store.list_comments(case_id)}


class CaseUpdate(BaseModel):
    title: str | None = Field(None, min_length=3, max_length=200)
    description: str | None = Field(None, max_length=20_000)
    status: Literal[store.CASE_STATUSES] | None = None  # type: ignore[valid-type]
    severity: Severity | None = None
    assignee: str | None = Field(None, max_length=254)


@router.patch("/cases/{case_id}")
def update_case(body: CaseUpdate, case_id: IdPath, user: User = Depends(auth.analyst)):
    _case_or_404(case_id)
    updates = body.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(400, {"code": "empty", "message": "Nothing to update"})
    case = store.update_case(case_id, updates)
    store.add_comment(case_id, "; ".join(f"{k} → {v}" for k, v in updates.items() if k != "description"), user, kind="event")
    store.audit(user.email, "case.update", case_id, {k: str(v)[:200] for k, v in updates.items()})
    return case


class CommentIn(BaseModel):
    text: str = Field(min_length=1, max_length=20_000)


@router.post("/cases/{case_id}/comments")
def comment(body: CommentIn, case_id: IdPath, user: User = Depends(auth.analyst)):
    _case_or_404(case_id)
    store.audit(user.email, "case.comment", case_id)
    return store.add_comment(case_id, body.text, user)


class LinkIn(BaseModel):
    alert_ids: list[str] = Field(min_length=1, max_length=100)


@router.post("/cases/{case_id}/alerts")
def link(body: LinkIn, case_id: IdPath, user: User = Depends(auth.analyst)):
    _case_or_404(case_id)
    case = store.link_alerts(case_id, body.alert_ids, user)
    store.add_comment(case_id, f"Linked {len(body.alert_ids)} alert(s)", user, kind="event")
    store.audit(user.email, "case.link_alerts", case_id, {"alerts": body.alert_ids})
    return case


@router.post("/cases/{case_id}/report")
def case_report(case_id: IdPath, user: User = Depends(auth.analyst)):
    ai_limiter.check(user.uid)
    case = _case_or_404(case_id)
    alerts = [a for a in (store.get_alert(i) for i in (case.get("alert_ids") or [])[:25]) if a]
    context = {
        "case": {k: case.get(k) for k in ("title", "description", "severity", "status", "assignee", "created_at", "updated_at")},
        "alerts": [{k: a.get(k) for k in ("title", "severity", "status", "disposition", "first_seen", "last_seen", "count", "entities", "mitre", "details", "triage")} for a in alerts],
        "timeline": [{k: c.get(k) for k in ("ts", "author", "text", "kind")} for c in store.list_comments(case_id)[-80:]],
        "customer": settings.customer_name,
    }
    markdown = _gemini().text(gemini.REPORT_SYSTEM, "Write the incident report for this case.\n" + gemini.untrusted(context, 120_000), reasoning=True)
    report = {"markdown": markdown, "model": _gemini().reasoning_model, "generated_at": store.now(), "generated_by": user.email}
    store.update_case(case_id, {"report": report})
    store.add_comment(case_id, "AI incident report generated", user, kind="event")
    store.audit(user.email, "case.report", case_id)
    return store.jsonable(report)


# ---------------------------------------------------------------------------
# Analyst assistant (Gemini)
# ---------------------------------------------------------------------------
class Turn(BaseModel):
    role: Literal["user", "model"]
    text: str = Field(max_length=16_000)


class AssistantIn(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    alert_id: str | None = Field(None, pattern=r"^[A-Za-z0-9_-]{1,64}$")
    case_id: str | None = Field(None, pattern=r"^[A-Za-z0-9_-]{1,64}$")
    history: list[Turn] = Field(default_factory=list, max_length=12)


@router.post("/assistant")
def assistant(body: AssistantIn, user: User = Depends(auth.analyst)):
    ai_limiter.check(user.uid)
    context: dict = {"tenant": settings.customer_name, "now_utc": store.now().isoformat()}
    if body.alert_id:
        a = _alert_or_404(body.alert_id)
        context["alert"] = {k: a.get(k) for k in ("title", "description", "severity", "status", "first_seen", "last_seen", "count", "entities", "mitre", "details", "triage", "rule_id")}
    if body.case_id:
        c = _case_or_404(body.case_id)
        context["case"] = {k: c.get(k) for k in ("title", "description", "severity", "status", "alert_ids")}
    contents = [{"role": t.role, "parts": [{"text": t.text}]} for t in body.history]
    contents.append({"role": "user", "parts": [{"text": f"Context:\n{gemini.untrusted(context, 40_000)}\n\nAnalyst question:\n{body.message}"}]})
    answer = _gemini().text(gemini.ASSISTANT_SYSTEM, contents)
    store.audit(user.email, "assistant.ask", body.alert_id or body.case_id or "-")
    return {"answer": answer, "model": _gemini().model}


# ---------------------------------------------------------------------------
# Administration: users and audit trail
# ---------------------------------------------------------------------------
class UserIn(BaseModel):
    email: EmailStr
    role: Literal["viewer", "analyst", "admin"]
    display_name: str = Field("", max_length=100)


class UserUpdate(BaseModel):
    role: Literal["viewer", "analyst", "admin"] | None = None
    disabled: bool | None = None


@router.get("/admin/users")
def users(user: User = Depends(auth.admin)):
    return {"items": store.list_users()}


@router.post("/admin/users")
def invite_user(body: UserIn, user: User = Depends(auth.admin)):
    from firebase_admin import auth as fb

    app = auth.firebase_app()
    email = body.email.lower()
    try:
        rec = fb.get_user_by_email(email, app=app)
    except fb.UserNotFoundError:
        rec = fb.create_user(email=email, email_verified=True, display_name=body.display_name or None, app=app)
    fb.set_custom_user_claims(rec.uid, {"soc_role": body.role, "soc_tenant": settings.tenant}, app=app)
    store.upsert_user(rec.uid, {"email": email, "role": body.role, "disabled": False, "display_name": body.display_name, "invited_by": user.email, "invited_at": store.now()})
    link = portal_action_link(fb.generate_password_reset_link(email, app=app))
    store.audit(user.email, "user.invite", email, {"role": body.role})
    return {"uid": rec.uid, "email": email, "role": body.role, "setup_link": link}


@router.patch("/admin/users/{uid}")
def update_user(body: UserUpdate, uid: Annotated[str, Path(pattern=r"^[A-Za-z0-9]{1,128}$")], user: User = Depends(auth.admin)):
    from firebase_admin import auth as fb

    app = auth.firebase_app()
    rec = fb.get_user(uid, app=app)
    claims = dict(rec.custom_claims or {})
    if claims.get("soc_tenant") != settings.tenant:
        raise HTTPException(404, {"code": "not_found", "message": "User not found"})
    demoting = (body.role and body.role != "admin") or body.disabled
    if demoting and claims.get("soc_role") == "admin" and store.count_admins() <= 1:
        raise HTTPException(400, {"code": "last_admin", "message": "Cannot remove the last administrator"})
    fields: dict = {}
    if body.role:
        claims["soc_role"] = body.role
        fb.set_custom_user_claims(uid, claims, app=app)
        fields["role"] = body.role
    if body.disabled is not None:
        fb.update_user(uid, disabled=body.disabled, app=app)
        fields["disabled"] = body.disabled
    if fields:
        fb.revoke_refresh_tokens(uid, app=app)  # new role / state applies on next sign-in
        store.upsert_user(uid, fields)
    store.audit(user.email, "user.update", rec.email or uid, {k: str(v) for k, v in fields.items()})
    return {"uid": uid, **fields}


@router.get("/admin/audit")
def audit_log(actor: str | None = Query(None, max_length=254), user: User = Depends(auth.admin)):
    return {"items": store.list_audit(300, actor)}
