"""BigQuery access for the portal. Every query is parameterised (no string interpolation of user
input), names a time range on the partition column and is capped by maximum_bytes_billed."""
from __future__ import annotations

import ipaddress
import threading
import time
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from .config import settings

EVENT_COLUMNS = (
    "event_id, event_time, source_type, source_name, category, action, outcome, severity, principal_user, principal_ip, "
    "user_agent, target_resource, target_user, src_ip, src_port, dst_ip, dst_port, protocol, network_bytes, host, process, "
    "cloud_project, cloud_region, message"
)
MAX_RANGE = timedelta(days=31)


class SearchRequest(BaseModel):
    start: datetime
    end: datetime
    source_type: str | None = Field(None, pattern=r"^[a-z0-9_]{1,32}$")
    category: str | None = Field(None, pattern=r"^[a-z_]{1,32}$")
    outcome: Literal["success", "failure", "unknown"] | None = None
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None
    principal: str | None = Field(None, max_length=256)
    ip: str | None = Field(None, max_length=64)
    host: str | None = Field(None, max_length=256)
    action: str | None = Field(None, max_length=256)
    text: str | None = Field(None, max_length=256)
    limit: int = Field(200, ge=1, le=1000)

    @field_validator("start", "end")
    @classmethod
    def _utc(cls, v: datetime) -> datetime:
        return v.replace(tzinfo=timezone.utc) if v.tzinfo is None else v.astimezone(timezone.utc)

    @field_validator("ip")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        if v in (None, ""):
            return None
        return str(ipaddress.ip_address(v.strip()))

    @field_validator("source_type", "category", "principal", "host", "action", "text", mode="before")
    @classmethod
    def _blank(cls, v):
        return None if isinstance(v, str) and not v.strip() else v

    @model_validator(mode="after")
    def _range(self):
        if self.end <= self.start:
            raise ValueError("end must be after start")
        if self.end - self.start > MAX_RANGE:
            raise ValueError("time range is limited to 31 days")
        return self


def build_search(req: SearchRequest) -> tuple[str, list]:
    from google.cloud import bigquery

    conds = ["event_time BETWEEN @start AND @end"]
    params = [
        bigquery.ScalarQueryParameter("start", "TIMESTAMP", req.start),
        bigquery.ScalarQueryParameter("end", "TIMESTAMP", req.end),
        bigquery.ScalarQueryParameter("limit", "INT64", req.limit),
    ]
    simple = {"source_type": req.source_type, "category": req.category, "outcome": req.outcome, "severity": req.severity}
    for col, val in simple.items():
        if val:
            conds.append(f"{col} = @{col}")
            params.append(bigquery.ScalarQueryParameter(col, "STRING", val))
    if req.principal:
        conds.append("(CONTAINS_SUBSTR(IFNULL(principal_user, ''), @principal) OR CONTAINS_SUBSTR(IFNULL(target_user, ''), @principal))")
        params.append(bigquery.ScalarQueryParameter("principal", "STRING", req.principal))
    if req.ip:
        conds.append("(src_ip = @ip OR dst_ip = @ip OR principal_ip = @ip)")
        params.append(bigquery.ScalarQueryParameter("ip", "STRING", req.ip))
    for col, val in (("host", req.host), ("action", req.action)):
        if val:
            conds.append(f"CONTAINS_SUBSTR(IFNULL({col}, ''), @{col})")
            params.append(bigquery.ScalarQueryParameter(col, "STRING", val))
    if req.text:
        conds.append("CONTAINS_SUBSTR(IFNULL(message, ''), @text)")
        params.append(bigquery.ScalarQueryParameter("text", "STRING", req.text))
    sql = f"SELECT {EVENT_COLUMNS} FROM `{settings.events_table}` WHERE {' AND '.join(conds)} ORDER BY event_time DESC LIMIT @limit"
    return sql, params


@lru_cache(maxsize=1)
def client():
    from google.cloud import bigquery

    return bigquery.Client(project=settings.project)


def run(sql: str, params: list, label: str):
    from google.cloud import bigquery

    job = client().query(
        sql,
        job_config=bigquery.QueryJobConfig(query_parameters=params, maximum_bytes_billed=settings.bq_max_bytes, labels={"socfirst": label}),
    )
    rows = [_row(r) for r in job.result(timeout=90)]
    return rows, {"bytes_processed": job.total_bytes_processed or 0, "cache_hit": bool(job.cache_hit)}


def _row(r) -> dict:
    out = {}
    for k, v in r.items():
        if isinstance(v, datetime):
            v = v.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        if v is not None:
            out[k] = v
    return out


def search(req: SearchRequest) -> dict:
    sql, params = build_search(req)
    rows, stats = run(sql, params, "portal-search")
    return {"rows": rows, **stats}


def event_detail(event_id: str, around: datetime) -> dict | None:
    from google.cloud import bigquery

    sql = (
        f"SELECT {EVENT_COLUMNS}, TO_JSON_STRING(labels) AS labels, TO_JSON_STRING(raw) AS raw FROM `{settings.events_table}` "
        "WHERE event_time BETWEEN @start AND @end AND event_id = @id LIMIT 1"
    )
    params = [
        bigquery.ScalarQueryParameter("start", "TIMESTAMP", around - timedelta(days=1)),
        bigquery.ScalarQueryParameter("end", "TIMESTAMP", around + timedelta(days=1)),
        bigquery.ScalarQueryParameter("id", "STRING", event_id),
    ]
    rows, _ = run(sql, params, "portal-event")
    return rows[0] if rows else None


def events_by_ids(ids: list[str], start: datetime, end: datetime) -> list[dict]:
    from google.cloud import bigquery

    if not ids:
        return []
    sql = f"SELECT {EVENT_COLUMNS} FROM `{settings.events_table}` WHERE event_time BETWEEN @start AND @end AND event_id IN UNNEST(@ids) ORDER BY event_time DESC LIMIT 50"
    params = [
        bigquery.ScalarQueryParameter("start", "TIMESTAMP", start),
        bigquery.ScalarQueryParameter("end", "TIMESTAMP", end),
        bigquery.ArrayQueryParameter("ids", "STRING", ids[:50]),
    ]
    rows, _ = run(sql, params, "portal-alert-events")
    return rows


_cache_lock = threading.Lock()
_cache: dict[str, tuple[float, object]] = {}


def source_health() -> list[dict]:
    """Events per source over 24 hours and the latest event time (cached 5 minutes)."""
    with _cache_lock:
        hit = _cache.get("sources")
        if hit and time.monotonic() - hit[0] < 300:
            return hit[1]  # type: ignore[return-value]
    sql = (
        f"SELECT source_type, COUNT(*) AS events_24h, MAX(event_time) AS last_event, COUNTIF(source_type = 'unparsed') AS unparsed "
        f"FROM `{settings.events_table}` WHERE event_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 24 HOUR) "
        "GROUP BY source_type ORDER BY events_24h DESC"
    )
    rows, _ = run(sql, [], "portal-sources")
    with _cache_lock:
        _cache["sources"] = (time.monotonic(), rows)
    return rows
