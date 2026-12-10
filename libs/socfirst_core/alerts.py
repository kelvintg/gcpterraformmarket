"""Alert store.

Firestore ``alerts/{alert_id}`` holds the live alert analysts work on. Every create / update is also
published to the ``alerts`` topic: the alerts-to-bigquery subscription keeps an append-only history
(soc_detections.alerts) and the alert-triage function picks up ``op=created`` for Gemini triage.

Alert IDs are deterministic (rule, group key, time bucket), so retries and overlapping correlation
windows update the same alert instead of creating duplicates.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Iterable

from . import log, timeutil
from .events import SEVERITY_RANK, severity_max

OPEN_STATUSES = ("new", "acknowledged", "in_progress")
STATUSES = OPEN_STATUSES + ("closed",)
DISPOSITIONS = ("true_positive", "benign_true_positive", "false_positive", "duplicate")
MAX_EVENT_IDS = 50
MAX_ENTITIES = 20
_ENTITY_FIELDS = {"users": ("principal_user", "target_user"), "ips": ("src_ip", "dst_ip", "principal_ip"), "hosts": ("host",), "resources": ("target_resource",)}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _merge_list(existing: Iterable, new: Iterable, limit: int) -> list:
    out = list(existing or [])
    for item in new:
        if item and item not in out:
            out.append(item)
            if len(out) >= limit:
                break
    return out[:limit]


def entities_from_events(evts: list[dict]) -> dict[str, list[str]]:
    ents: dict[str, list[str]] = {k: [] for k in _ENTITY_FIELDS}
    for ev in evts:
        for kind, fields in _ENTITY_FIELDS.items():
            ents[kind] = _merge_list(ents[kind], (ev.get(f) for f in fields), MAX_ENTITIES)
    return ents


def snapshot_message(doc: dict, op: str, actor: str) -> tuple[bytes, dict[str, str]]:
    """Encode an alert document for the alerts topic (row of soc_detections.alerts)."""

    def ts(v: Any) -> int | None:
        if isinstance(v, datetime):
            return timeutil.datetime_to_micros(v)
        return v if isinstance(v, int) else None

    row = {
        "alert_id": doc["alert_id"],
        "op": op,
        "updated_at": timeutil.now_micros(),
        "tenant": doc.get("tenant"),
        "rule_id": doc.get("rule_id"),
        "rule_type": doc.get("rule_type"),
        "title": doc.get("title"),
        "severity": doc.get("severity"),
        "status": doc.get("status"),
        "assignee": doc.get("assignee"),
        "disposition": doc.get("disposition"),
        "first_seen": ts(doc.get("first_seen")),
        "last_seen": ts(doc.get("last_seen")),
        "count": doc.get("count"),
        "source_types": list(doc.get("source_types") or []),
        "mitre": json.dumps(doc.get("mitre") or []),
        "entities": json.dumps(doc.get("entities") or {}),
        "triage": json.dumps(doc.get("triage") or {}, default=str),
        "actor": actor,
    }
    attrs = {"op": op, "alert_id": doc["alert_id"], "severity": doc.get("severity") or "info", "rule_type": doc.get("rule_type") or ""}
    return json.dumps({k: v for k, v in row.items() if v is not None}).encode(), attrs


class AlertStore:
    def __init__(self, project: str | None = None, tenant: str | None = None, alerts_topic: str | None = None, db=None, publisher=None):
        from google.cloud import firestore  # imported lazily: unit tests run without GCP libraries

        self.project = project or os.environ["GCP_PROJECT"]
        self.tenant = tenant or os.environ.get("TENANT", "")
        self.alerts_topic = alerts_topic or os.environ["ALERTS_TOPIC"]
        self.db = db or firestore.Client(project=self.project)
        self._firestore = firestore
        if publisher is None:
            from . import pubsub

            publisher = pubsub.publisher()
        self.publisher = publisher

    # ------------------------------------------------------------------
    def upsert(
        self,
        alert_id: str,
        meta: dict,
        rule_type: str,
        evts: list[dict],
        *,
        count: int | None = None,
        first_seen_us: int | None = None,
        last_seen_us: int | None = None,
        severity: str | None = None,
        details: str | None = None,
        extra_entities: dict | None = None,
        actor: str = "detector",
    ) -> tuple[bool, dict]:
        """Create the alert or fold new evidence into it. ``count`` given = absolute (correlation,
        max-merged); otherwise the number of events is added."""
        ref = self.db.collection("alerts").document(alert_id)
        times = [e["event_time"] for e in evts if e.get("event_time")]
        first = timeutil.micros_to_datetime(first_seen_us or (min(times) if times else timeutil.now_micros()))
        last = timeutil.micros_to_datetime(last_seen_us or (max(times) if times else timeutil.now_micros()))
        ents = entities_from_events(evts)
        for k, v in (extra_entities or {}).items():
            ents[k] = _merge_list(ents.get(k, []), v, MAX_ENTITIES)
        event_ids = [e["event_id"] for e in evts if e.get("event_id")]
        sources = sorted({e.get("source_type") for e in evts if e.get("source_type")})
        sev = severity or meta.get("severity", "medium")
        now = utcnow()

        @self._firestore.transactional
        def txn_fn(txn):
            snap = ref.get(transaction=txn)
            if not snap.exists:
                doc = {
                    "alert_id": alert_id,
                    "tenant": self.tenant,
                    "rule_id": meta["rule_id"],
                    "rule_type": rule_type,
                    "title": meta["title"],
                    "description": meta.get("description", ""),
                    "severity": sev,
                    "status": "new",
                    "disposition": None,
                    "assignee": None,
                    "case_id": None,
                    "first_seen": first,
                    "last_seen": last,
                    "created_at": now,
                    "updated_at": now,
                    "count": count if count is not None else max(len(evts), 1),
                    "event_ids": event_ids[:MAX_EVENT_IDS],
                    "entities": ents,
                    "source_types": sources,
                    "mitre": meta.get("mitre") or [],
                    "response": meta.get("response") or [],
                    "details": details,
                    "triage": {"status": "pending"},
                    "notes_count": 0,
                }
                txn.create(ref, doc)
                return True, doc
            cur = snap.to_dict()
            updates = {
                "last_seen": max(cur.get("last_seen") or last, last),
                "first_seen": min(cur.get("first_seen") or first, first),
                "updated_at": now,
                "count": max(cur.get("count") or 0, count) if count is not None else (cur.get("count") or 0) + len(evts),
                "event_ids": _merge_list(cur.get("event_ids"), event_ids, MAX_EVENT_IDS),
                "entities": {k: _merge_list((cur.get("entities") or {}).get(k), v, MAX_ENTITIES) for k, v in ents.items()},
                "source_types": sorted(set(cur.get("source_types") or []) | set(sources)),
                "severity": severity_max(cur.get("severity"), sev) if cur.get("status") != "closed" else cur.get("severity"),
            }
            if details:
                updates["details"] = details
            txn.update(ref, updates)
            cur.update(updates)
            return False, cur

        created, doc = txn_fn(self.db.transaction())
        future = self.publish(doc, "created" if created else "updated", actor)
        if created:
            # The created snapshot triggers Gemini triage: make sure it is durably published.
            future.result(timeout=60)
            log.log_event("alert_created", f"alert {alert_id} {meta['rule_id']}", rule_id=meta["rule_id"], alert_severity=sev, rule_type=rule_type, alert_id=alert_id)
        return created, doc

    # ------------------------------------------------------------------
    def publish(self, doc: dict, op: str, actor: str):
        data, attrs = snapshot_message(doc, op, actor)
        return self.publisher.publish(self.alerts_topic, data, **attrs)

    def update_fields(self, alert_id: str, updates: dict, actor: str, op: str = "updated") -> dict:
        ref = self.db.collection("alerts").document(alert_id)
        updates = {**updates, "updated_at": utcnow()}
        ref.update(updates)
        doc = ref.get().to_dict()
        self.publish(doc, op, actor).result(timeout=30)
        return doc


def severity_rank(sev: str | None) -> int:
    return SEVERITY_RANK.get(sev or "info", 0)
