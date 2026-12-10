"""Firestore access: alerts, cases, users and the audit trail."""
from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

from socfirst_core import log
from socfirst_core.alerts import OPEN_STATUSES, AlertStore

from .config import settings

CASE_STATUSES = ("open", "investigating", "contained", "resolved", "closed")
OPEN_CASE_STATUSES = ("open", "investigating", "contained")


def now() -> datetime:
    return datetime.now(timezone.utc)


@lru_cache(maxsize=1)
def db():
    from google.cloud import firestore

    return firestore.Client(project=settings.project)


@lru_cache(maxsize=1)
def alert_store() -> AlertStore:
    return AlertStore(project=settings.project, tenant=settings.tenant, alerts_topic=settings.alerts_topic, db=db())


def jsonable(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, dict):
        return {k: jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    return value


# ---------------------------------------------------------------------------
# Audit trail (Firestore + structured log)
# ---------------------------------------------------------------------------
def audit(actor: str, action: str, target: str, details: dict | None = None) -> None:
    entry = {"ts": now(), "actor": actor, "action": action, "target": target, "details": details or {}}
    db().collection("audit").add(entry)
    log.log_event("audit", f"{actor} {action} {target}", actor=actor, action=action, target=target)


def list_audit(limit: int = 200, actor: str | None = None) -> list[dict]:
    from google.cloud import firestore
    from google.cloud.firestore_v1.base_query import FieldFilter

    q = db().collection("audit")
    if actor:
        q = q.where(filter=FieldFilter("actor", "==", actor))
    q = q.order_by("ts", direction=firestore.Query.DESCENDING).limit(limit)
    return [jsonable({"id": d.id, **d.to_dict()}) for d in q.stream()]


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------
def list_alerts(status: str | None, severity: str | None, assignee: str | None, limit: int, cursor: str | None) -> dict:
    from google.cloud import firestore
    from google.cloud.firestore_v1.base_query import FieldFilter

    col = db().collection("alerts")
    q = col
    if assignee:
        q = q.where(filter=FieldFilter("assignee", "==", assignee))
    if status == "open":
        q = q.where(filter=FieldFilter("status", "in", list(OPEN_STATUSES)))
    elif status:
        q = q.where(filter=FieldFilter("status", "==", status))
    if severity:
        q = q.where(filter=FieldFilter("severity", "==", severity))
    q = q.order_by("last_seen", direction=firestore.Query.DESCENDING)
    if cursor:
        snap = col.document(cursor).get()
        if snap.exists:
            q = q.start_after(snap)
    docs = list(q.limit(limit + 1).stream())
    items = [_alert_summary(d.to_dict()) for d in docs[:limit]]
    return {"items": items, "next_cursor": docs[limit - 1].id if len(docs) > limit else None}


def _alert_summary(a: dict) -> dict:
    keep = ("alert_id", "title", "rule_id", "rule_type", "severity", "status", "assignee", "disposition", "first_seen", "last_seen", "count", "entities", "source_types", "case_id")
    out = {k: a.get(k) for k in keep}
    triage = a.get("triage") or {}
    out["triage"] = {k: triage.get(k) for k in ("status", "verdict", "confidence", "recommended_severity")}
    return jsonable(out)


def get_alert(alert_id: str) -> dict | None:
    snap = db().collection("alerts").document(alert_id).get()
    return jsonable(snap.to_dict()) if snap.exists else None


def list_notes(alert_id: str) -> list[dict]:
    from google.cloud import firestore

    q = db().collection("alerts").document(alert_id).collection("notes").order_by("ts", direction=firestore.Query.ASCENDING).limit(200)
    return [jsonable({"id": d.id, **d.to_dict()}) for d in q.stream()]


def add_note(alert_id: str, text: str, user) -> dict:
    from google.cloud import firestore

    ref = db().collection("alerts").document(alert_id)
    note = {"ts": now(), "author": user.email, "text": text}
    ref.collection("notes").add(note)
    ref.update({"notes_count": firestore.Increment(1), "updated_at": now()})
    return jsonable(note)


# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------
def create_case(data: dict, user) -> dict:
    ref = db().collection("cases").document()
    case = {
        "case_id": ref.id,
        "title": data["title"],
        "description": data.get("description", ""),
        "severity": data.get("severity", "medium"),
        "status": "open",
        "assignee": data.get("assignee") or user.email,
        "alert_ids": [],
        "created_by": user.email,
        "created_at": now(),
        "updated_at": now(),
        "report": None,
    }
    ref.set(case)
    return jsonable(case)


def list_cases(status: str | None, limit: int) -> list[dict]:
    from google.cloud import firestore
    from google.cloud.firestore_v1.base_query import FieldFilter

    q = db().collection("cases")
    if status == "open":
        q = q.where(filter=FieldFilter("status", "in", list(OPEN_CASE_STATUSES)))
    elif status:
        q = q.where(filter=FieldFilter("status", "==", status))
    q = q.order_by("updated_at", direction=firestore.Query.DESCENDING).limit(limit)
    out = []
    for d in q.stream():
        c = d.to_dict()
        c.pop("report", None)
        out.append(jsonable(c))
    return out


def get_case(case_id: str) -> dict | None:
    snap = db().collection("cases").document(case_id).get()
    return jsonable(snap.to_dict()) if snap.exists else None


def update_case(case_id: str, updates: dict) -> dict:
    ref = db().collection("cases").document(case_id)
    ref.update({**updates, "updated_at": now()})
    return jsonable(ref.get().to_dict())


def list_comments(case_id: str) -> list[dict]:
    from google.cloud import firestore

    q = db().collection("cases").document(case_id).collection("comments").order_by("ts", direction=firestore.Query.ASCENDING).limit(500)
    return [jsonable({"id": d.id, **d.to_dict()}) for d in q.stream()]


def add_comment(case_id: str, text: str, user, kind: str = "comment") -> dict:
    ref = db().collection("cases").document(case_id)
    comment = {"ts": now(), "author": user.email, "text": text, "kind": kind}
    ref.collection("comments").add(comment)
    ref.update({"updated_at": now()})
    return jsonable(comment)


def link_alerts(case_id: str, alert_ids: list[str], user) -> dict:
    from google.cloud import firestore

    ref = db().collection("cases").document(case_id)
    ref.update({"alert_ids": firestore.ArrayUnion(alert_ids), "updated_at": now()})
    for aid in alert_ids:
        current = get_alert(aid)
        if current is None:
            continue
        updates: dict = {"case_id": case_id}
        if current.get("status") == "new":
            updates["status"] = "in_progress"
        alert_store().update_fields(aid, updates, actor=user.email)
    return jsonable(ref.get().to_dict())


# ---------------------------------------------------------------------------
# Users (mirror of Identity Platform accounts + roles)
# ---------------------------------------------------------------------------
def upsert_user(uid: str, fields: dict) -> None:
    db().collection("users").document(uid).set({**fields, "updated_at": now()}, merge=True)


def list_users() -> list[dict]:
    return [jsonable({"uid": d.id, **d.to_dict()}) for d in db().collection("users").limit(1000).stream()]


def count_admins() -> int:
    from google.cloud.firestore_v1.base_query import FieldFilter

    q = db().collection("users").where(filter=FieldFilter("role", "==", "admin")).where(filter=FieldFilter("disabled", "==", False))
    return len(list(q.stream()))


# ---------------------------------------------------------------------------
# Overview counters
# ---------------------------------------------------------------------------
def alert_counters() -> dict:
    from google.cloud.firestore_v1.base_query import FieldFilter

    col = db().collection("alerts")
    by_sev = {}
    for sev in ("critical", "high", "medium", "low", "info"):
        agg = col.where(filter=FieldFilter("status", "in", list(OPEN_STATUSES))).where(filter=FieldFilter("severity", "==", sev)).count().get()
        by_sev[sev] = int(agg[0][0].value)
    unassigned = col.where(filter=FieldFilter("status", "==", "new")).count().get()
    open_cases = db().collection("cases").where(filter=FieldFilter("status", "in", list(OPEN_CASE_STATUSES))).count().get()
    return {"open_by_severity": by_sev, "new": int(unassigned[0][0].value), "open_cases": int(open_cases[0][0].value)}


def alerts_since(since: datetime, limit: int = 3000) -> list[dict]:
    from google.cloud.firestore_v1.base_query import FieldFilter

    q = db().collection("alerts").where(filter=FieldFilter("first_seen", ">=", since)).limit(limit)
    return [{k: v for k, v in d.to_dict().items() if k in ("first_seen", "severity", "rule_id", "title", "status", "triage", "created_at", "updated_at", "disposition")} for d in q.stream()]
