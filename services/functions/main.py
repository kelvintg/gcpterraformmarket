"""SecurityOperationCenterFirst Cloud Functions (2nd gen). One source archive, six entry points:

  correlation_rules  (HTTP, Cloud Scheduler */5)   BigQuery correlation rules -> alerts
  anomaly_scoring    (HTTP, Cloud Scheduler hourly) Vertex AI anomaly model -> alerts
  defender_pull      (HTTP, Cloud Scheduler)        flow 3: Microsoft Graph Security API -> raw-logs
  alert_triage       (Pub/Sub alerts, op=created)   Gemini triage -> Firestore alert
  landing_loader     (GCS finalize, landing bucket) flow 2 bulk uploads -> raw-logs
  demo_traffic       (HTTP, Cloud Scheduler)        demo tenants only: synthetic traffic -> raw-logs

All are internal-only (ingress) and invoked with OIDC by dedicated service accounts.
"""
from __future__ import annotations

import base64
import gzip
import io
import json
import os
import time
from datetime import datetime, timedelta, timezone
from functools import lru_cache

import functions_framework

from socfirst_core import anomaly, gemini, log, rules, timeutil
from socfirst_core.alerts import AlertStore, utcnow

PROJECT = os.environ.get("GCP_PROJECT", "")
EVENTS_TABLE = os.environ.get("BQ_EVENTS_TABLE", "")
RAW_TOPIC = os.environ.get("RAW_TOPIC", "")
BQ_MAX_BYTES = int(os.environ.get("BQ_MAX_BYTES", str(50 * 1024**3)))
INGEST_DELAY = timedelta(minutes=3)  # BigQuery subscription write latency allowance
MAX_CATCH_UP = timedelta(hours=6)
logger = log.get("functions")


@lru_cache(maxsize=1)
def _db():
    from google.cloud import firestore

    return firestore.Client(project=PROJECT)


@lru_cache(maxsize=1)
def _bq():
    from google.cloud import bigquery

    return bigquery.Client(project=PROJECT)


@lru_cache(maxsize=1)
def _store():
    return AlertStore(db=_db())


@lru_cache(maxsize=1)
def _publisher():
    from socfirst_core import pubsub

    return pubsub.publisher()


def _query(sql: str, params: dict, label: str):
    from google.cloud import bigquery

    qp = []
    for name, value in params.items():
        if isinstance(value, datetime):
            qp.append(bigquery.ScalarQueryParameter(name, "TIMESTAMP", value))
        elif isinstance(value, bool):
            qp.append(bigquery.ScalarQueryParameter(name, "BOOL", value))
        elif isinstance(value, int):
            qp.append(bigquery.ScalarQueryParameter(name, "INT64", value))
        elif isinstance(value, float):
            qp.append(bigquery.ScalarQueryParameter(name, "FLOAT64", value))
        elif isinstance(value, (list, tuple)):
            qp.append(bigquery.ArrayQueryParameter(name, "STRING", list(value)))
        else:
            qp.append(bigquery.ScalarQueryParameter(name, "STRING", str(value)))
    config = bigquery.QueryJobConfig(
        query_parameters=qp,
        maximum_bytes_billed=BQ_MAX_BYTES,
        use_query_cache=False,
        labels={"socfirst": label[:63].replace(".", "_")},
    )
    return list(_bq().query(sql.replace("{events}", f"`{EVENTS_TABLE}`"), job_config=config).result(timeout=480))


def _bucket(ts: datetime, minutes: int) -> int:
    return int(ts.timestamp()) // (minutes * 60)


def _row_events(row) -> list[dict]:
    """Pseudo-events carrying the evidence IDs and entities of an aggregate result row."""
    ids = list(row.get("sample_event_ids") or [])
    first = {k: row.get(k) for k in ("principal_user", "src_ip", "host", "target_resource") if row.get(k)}
    return [{"event_id": i, **(first if n == 0 else {})} for n, i in enumerate(ids)] or [first]


# ---------------------------------------------------------------------------
# Correlation rules
# ---------------------------------------------------------------------------
@functions_framework.http
def correlation_rules(request):
    state_ref = _db().collection("state").document("correlation")
    state = state_ref.get().to_dict() or {}
    end = utcnow().replace(second=0, microsecond=0) - INGEST_DELAY
    summary = {}
    for rule in rules.load_correlation_rules():
        last = state.get(rule.id)
        if last and end - last < timedelta(minutes=rule.every_minutes) - timedelta(seconds=30):
            continue
        start = end - timedelta(minutes=rule.lookback_minutes)
        if last and last < start:  # missed runs: cover the gap, bounded
            start = max(last, end - MAX_CATCH_UP)
        try:
            rows = _query(rule.query, {"start": start, "end": end, **rule.params}, f"correlation-{rule.id}")
            created = 0
            for row in rows:
                row = dict(row.items())
                aid = rules.alert_id(rule.id, str(row["group_key"]), _bucket(row["last_seen"], rule.suppress_minutes))
                was_created, _ = _store().upsert(
                    aid, rule.meta(), "correlation", _row_events(row),
                    count=int(row.get("event_count") or 0),
                    first_seen_us=timeutil.datetime_to_micros(row["first_seen"]),
                    last_seen_us=timeutil.datetime_to_micros(row["last_seen"]),
                    details=row.get("details"),
                    actor="correlation",
                )
                created += was_created
            state[rule.id] = end
            state_ref.set({rule.id: end}, merge=True)
            summary[rule.id] = {"rows": len(rows), "created": created}
        except Exception as exc:  # noqa: BLE001 - one broken rule must not stop the others
            logger.exception("correlation rule %s failed", rule.id)
            summary[rule.id] = {"error": str(exc)[:300]}
    log.log_event("correlation_run", "correlation rules evaluated", summary=summary)
    return summary, 200


# ---------------------------------------------------------------------------
# Anomaly scoring (Vertex AI custom model)
# ---------------------------------------------------------------------------
def _vertex_session():
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    return AuthorizedSession(creds)


@functions_framework.http
def anomaly_scoring(request):
    loc = os.environ["VERTEX_LOCATION"]
    endpoint = f"projects/{PROJECT}/locations/{loc}/endpoints/{os.environ['VERTEX_ENDPOINT_ID']}"
    base = f"https://{loc}-aiplatform.googleapis.com/v1/{endpoint}"
    session = _vertex_session()
    info = session.get(base, timeout=30)
    info.raise_for_status()
    if not info.json().get("deployedModels"):
        return {"status": "no_model_deployed"}, 200

    hour_end = utcnow().replace(minute=0, second=0, microsecond=0)
    hour_start = hour_end - timedelta(hours=1)
    rows = _query(
        anomaly.FEATURE_SQL,
        {"start": hour_start, "end": hour_end, "timezone": os.environ.get("BUSINESS_TIMEZONE", "UTC"), "source_types": list(anomaly.SOURCE_TYPES)},
        "anomaly-scoring",
    )
    rows = [dict(r.items()) for r in rows]
    meta = {
        "rule_id": "anomaly-principal-behaviour",
        "title": "Anomalous behaviour by an identity",
        "description": "The Vertex AI anomaly model scored this identity's activity in the last hour as unusual compared with the tenant's baseline.",
        "severity": "medium",
        "mitre": [{"tactic": "Initial Access", "technique_id": "T1078", "technique": "Valid Accounts"}],
        "response": ["Compare the activity with the identity's normal duties and recent changes; confirm with the owner."],
    }
    flagged = 0
    for i in range(0, len(rows), 500):
        batch = rows[i : i + 500]
        resp = session.post(f"{base}:predict", json={"instances": [anomaly.vector(r) for r in batch]}, timeout=60)
        resp.raise_for_status()
        for row, pred in zip(batch, resp.json().get("predictions", [])):
            if int(pred) != -1:
                continue
            flagged += 1
            features = ", ".join(f"{f}={row[f]}" for f in anomaly.FEATURES)
            aid = rules.alert_id(meta["rule_id"], row["principal_user"], _bucket(hour_end, 1440))
            _store().upsert(
                aid, meta, "anomaly",
                [{"event_id": e, "principal_user": row["principal_user"], "src_ip": row.get("src_ip")} for e in row.get("sample_event_ids") or []],
                count=int(row["events"]),
                first_seen_us=timeutil.datetime_to_micros(row["hour"]),
                last_seen_us=timeutil.datetime_to_micros(row["hour"] + timedelta(hours=1)),
                details=f"Hour {row['hour']:%Y-%m-%d %H:00} UTC: {features}",
                actor="anomaly",
            )
    log.log_event("anomaly_run", "anomaly scoring done", scored=len(rows), flagged=flagged)
    return {"scored": len(rows), "flagged": flagged}, 200


# ---------------------------------------------------------------------------
# Flow 3: Microsoft Defender XDR via the Graph Security API
# ---------------------------------------------------------------------------
GRAPH_ALERTS = "https://graph.microsoft.com/v1.0/security/alerts_v2"


def _graph_token() -> str:
    import requests

    tenant_id = os.environ["DEFENDER_TENANT_ID"]
    data = {"client_id": os.environ["DEFENDER_CLIENT_ID"], "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"}
    if os.environ.get("DEFENDER_AUTH", "federated") == "secret":
        resp = _vertex_session().get(f"https://secretmanager.googleapis.com/v1/{os.environ['DEFENDER_SECRET']}:access", timeout=30)
        resp.raise_for_status()
        data["client_secret"] = base64.b64decode(resp.json()["payload"]["data"]).decode().strip()
    else:
        # Secretless: Entra ID trusts this function's Google service account (federated credential,
        # issuer https://accounts.google.com, subject = service account unique ID).
        import google.auth.transport.requests
        import google.oauth2.id_token

        assertion = google.oauth2.id_token.fetch_id_token(google.auth.transport.requests.Request(), "api://AzureADTokenExchange")
        data.update(client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer", client_assertion=assertion)
    resp = requests.post(f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token", data=data, timeout=30)
    if resp.status_code != 200:
        raise RuntimeError(f"Entra ID token request failed: {resp.status_code} {resp.text[:300]}")
    return resp.json()["access_token"]


@functions_framework.http
def defender_pull(request):
    import requests

    if not os.environ.get("DEFENDER_TENANT_ID") or not os.environ.get("DEFENDER_CLIENT_ID"):
        return {"status": "not_configured"}, 200
    state_ref = _db().collection("state").document("defender")
    state = state_ref.get().to_dict() or {}
    since = state.get("last_update") or (utcnow() - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        headers = {"Authorization": f"Bearer {_graph_token()}"}
        url, params = GRAPH_ALERTS, {"$filter": f"lastUpdateDateTime gt {since}", "$top": "200"}
        newest, futures, pages = since, [], 0
        while url and pages < 50:
            for attempt in range(5):
                resp = requests.get(url, headers=headers, params=params, timeout=60)
                if resp.status_code != 429:
                    break
                time.sleep(min(int(resp.headers.get("Retry-After", "10")), 60))
            resp.raise_for_status()
            body = resp.json()
            for alert in body.get("value", []):
                futures.append(_publisher().publish(RAW_TOPIC, json.dumps(alert).encode(), source="defender", content_type="json", received_at=utcnow().isoformat()))
                newest = max(newest, alert.get("lastUpdateDateTime") or newest)
            url, params, pages = body.get("@odata.nextLink"), None, pages + 1
        for f in futures:
            f.result(timeout=60)
        state_ref.set({"last_update": newest, "last_run": utcnow(), "last_count": len(futures)}, merge=True)
        log.log_event("defender_pull", "defender alerts pulled", count=len(futures))
        return {"alerts": len(futures), "since": since}, 200
    except Exception as exc:  # noqa: BLE001
        log.log_event("defender_pull_failed", str(exc)[:500], level=40)
        return {"error": str(exc)[:300]}, 500


# ---------------------------------------------------------------------------
# Gemini triage of new alerts
# ---------------------------------------------------------------------------
SAMPLE_SQL = """
SELECT event_id, event_time, source_type, source_name, category, action, outcome, severity, principal_user,
       principal_ip, user_agent, src_ip, src_port, dst_ip, dst_port, host, process, target_resource, target_user,
       cloud_project, message, TO_JSON_STRING(labels) AS labels, SUBSTR(TO_JSON_STRING(raw), 1, 3000) AS raw
FROM {events}
WHERE event_time BETWEEN @start AND @end AND event_id IN UNNEST(@ids)
ORDER BY event_time DESC
LIMIT 10
"""


def sample_events(alert: dict) -> list[dict]:
    ids = list(alert.get("event_ids") or [])[:20]
    if not ids:
        return []
    start = alert["first_seen"] - timedelta(hours=1)
    end = alert["last_seen"] + timedelta(hours=1)
    rows = _query(SAMPLE_SQL, {"start": start, "end": end, "ids": ids}, "triage-sample")
    return [{k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in dict(r.items()).items() if v is not None} for r in rows]


@lru_cache(maxsize=1)
def _gemini():
    return gemini.Gemini()


@functions_framework.cloud_event
def alert_triage(cloud_event):
    msg = cloud_event.data.get("message", {})
    attrs = msg.get("attributes") or {}
    if attrs.get("op") != "created":
        return
    alert_id = attrs.get("alert_id")
    ref = _db().collection("alerts").document(alert_id)
    snap = ref.get()
    if not snap.exists:
        return
    alert = snap.to_dict()
    triage = alert.get("triage") or {}
    if triage.get("status") == "done":
        return
    attempts = int(triage.get("attempts") or 0) + 1
    ref.update({"triage.status": "running", "triage.attempts": attempts})
    try:
        evts = sample_events(alert)
        result = _gemini().json(gemini.TRIAGE_SYSTEM, gemini.triage_prompt(alert, evts), gemini.TRIAGE_SCHEMA)
    except Exception as exc:  # noqa: BLE001
        log.log_event("triage_failed", f"triage failed for {alert_id}: {type(exc).__name__}", level=40, alert_id=alert_id, attempts=attempts)
        if attempts >= 3:
            ref.update({"triage.status": "failed", "triage.error": str(exc)[:300]})
            return
        ref.update({"triage.status": "pending"})
        raise  # Eventarc redelivers with backoff
    doc = {**result, "status": "done", "model": _gemini().model, "generated_at": utcnow(), "attempts": attempts, "events_reviewed": len(evts)}
    _store().update_fields(alert_id, {"triage": doc}, actor="gemini", op="triaged")
    log.log_event("triage_done", f"alert {alert_id} triaged", alert_id=alert_id, verdict=result.get("verdict"))


# ---------------------------------------------------------------------------
# Flow 2 bulk uploads: split collector files in the landing bucket into raw-logs messages
# ---------------------------------------------------------------------------
@functions_framework.cloud_event
def landing_loader(cloud_event):
    from google.cloud import storage

    data = cloud_event.data
    bucket_name, name = data["bucket"], data["name"]
    if name.endswith("/"):
        return
    blob = storage.Client(project=PROJECT).bucket(bucket_name).get_blob(name)
    if blob is None:  # already processed (redelivery)
        return
    meta = blob.metadata or {}
    received = (blob.time_created or datetime.now(timezone.utc)).isoformat()
    attrs = {"source": "collector-bulk", "object": name[:500], "received_at": received,
             "collector_id": meta.get("collector_id", "")[:100], "peer": meta.get("peer", "")[:100]}
    published, futures = 0, []
    with blob.open("rb") as raw:
        stream = gzip.open(raw) if name.endswith(".gz") else raw
        for line in io.TextIOWrapper(stream, encoding="utf-8", errors="replace"):
            line = line.rstrip("\r\n")
            if not line:
                continue
            futures.append(_publisher().publish(RAW_TOPIC, line.encode()[:9_000_000], **attrs))
            if len(futures) >= 2000:
                for f in futures:
                    f.result(timeout=120)
                published += len(futures)
                futures = []
    for f in futures:
        f.result(timeout=120)
    published += len(futures)
    blob.delete()
    log.log_event("landing_loaded", f"{name}: {published} records", object=name, records=published)


# ---------------------------------------------------------------------------
# Demo tenants only (var.demo.enabled): realistic synthetic traffic for every source, published to
# raw-logs in the same formats as the real producers so the whole platform runs end to end.
#   {}                       one scheduled tick: baseline activity + sometimes one attack scenario
#   {"backfill_days": 14}    history for the anomaly model (baseline only, past timestamps)
#   {"scenario": "<name>"}   one specific attack on cue (for live demos)
# ---------------------------------------------------------------------------
def _publish_all(msgs) -> int:
    pub = _publisher()
    futures = [pub.publish(RAW_TOPIC, data, **attrs) for data, attrs in msgs]
    for f in futures:
        f.result(timeout=120)
    return len(futures)


@functions_framework.http
def demo_traffic(request):
    import random
    from zoneinfo import ZoneInfo

    from socfirst_core import demo

    body = request.get_json(silent=True) or {}
    tz = ZoneInfo(os.environ.get("BUSINESS_TIMEZONE") or "UTC")
    rng = random.Random()
    now = datetime.now(timezone.utc)
    try:
        if body.get("backfill_days"):
            days = max(1, min(int(body["backfill_days"]), 28))
            total = 0
            for _hour, msgs in demo.backfill(now, days, rng, tz):
                total += _publish_all(msgs)
            log.log_event("demo_backfill", f"published {total} historical demo records ({days} days)", records=total, days=days)
            return {"published": total, "days": days}, 200

        if body.get("scenario"):
            name = str(body["scenario"])
            if name not in demo.SCENARIOS:
                return {"error": f"unknown scenario {name!r}", "scenarios": sorted(demo.SCENARIOS)}, 400
            published = _publish_all(demo.scenario(name, now, rng))
            log.log_event("demo_scenario", f"scenario {name}: {published} records", scenario=name, records=published,
                          expected_rule=demo.SCENARIO_RULES[name])
            return {"published": published, "scenario": name, "expected_rule": demo.SCENARIO_RULES[name]}, 200

        msgs, name = demo.tick(
            now, rng, tz,
            minutes=int(os.environ.get("DEMO_EVERY_MINUTES", "5")),
            attack_probability=float(os.environ.get("DEMO_ATTACK_PROBABILITY", "0.15")),
        )
        published = _publish_all(msgs)
        log.log_event("demo_tick", f"{published} demo records" + (f", scenario {name}" if name else ""), records=published, scenario=name or "")
        return {"published": published, "scenario": name}, 200
    except Exception as exc:  # noqa: BLE001
        log.log_event("demo_traffic_failed", str(exc)[:500], level=40)
        return {"error": str(exc)[:300]}, 500
