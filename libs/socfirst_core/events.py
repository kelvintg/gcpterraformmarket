"""Normalized event model.

One normalized event == one row of ``soc_events.events`` (modules/tenant/schemas/events.json) and one
message on the ``normalized-events`` topic. JSON columns (``labels``, ``raw``) are carried as JSON
*strings*, timestamps as integer microseconds, exactly as the BigQuery subscription expects.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from typing import Any

from . import timeutil

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

FIELDS = (
    "event_id", "event_time", "ingest_time", "tenant", "source_type", "source_name", "category",
    "action", "outcome", "severity", "principal_user", "principal_ip", "user_agent", "target_resource",
    "target_user", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "network_bytes", "host",
    "process", "cloud_project", "cloud_region", "message", "labels", "raw",
)
_INT_FIELDS = {"src_port", "dst_port", "network_bytes"}
_MAX_RAW = 200_000  # bytes of raw JSON kept per event (Pub/Sub max is 10 MB; keep rows lean)
_MAX_MESSAGE = 4_000


def event_id(source_type: str, raw: bytes) -> str:
    return hashlib.sha256(source_type.encode() + b"\x00" + raw).hexdigest()[:32]


def clean_ip(value: Any) -> str | None:
    if not value or not isinstance(value, str):
        return None
    value = value.strip().strip("[]")
    if value in ("-", "::1", "127.0.0.1", "0.0.0.0", "::", "localhost"):
        return None
    if value.startswith("::ffff:"):
        value = value[7:]
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def to_int(value: Any) -> int | None:
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def clean_str(value: Any, limit: int = 1024) -> str | None:
    if value is None:
        return None
    s = str(value).strip()
    if not s or s == "-":
        return None
    return s[:limit]


def make_event(
    *,
    tenant: str,
    source_type: str,
    raw_bytes: bytes,
    raw_obj: Any,
    event_time: int | None,
    ingest_time: int | None = None,
    labels: dict | None = None,
    **fields: Any,
) -> dict:
    """Build a normalized event dict. Unknown keyword fields raise (keeps parsers honest)."""
    unknown = set(fields) - set(FIELDS)
    if unknown:
        raise ValueError(f"unknown event fields: {sorted(unknown)}")
    now = ingest_time or timeutil.now_micros()
    if not timeutil.plausible(event_time, now):
        event_time = now

    ev: dict[str, Any] = {
        "event_id": event_id(source_type, raw_bytes),
        "event_time": event_time,
        "ingest_time": now,
        "tenant": tenant,
        "source_type": source_type,
    }
    for key, value in fields.items():
        if key in _INT_FIELDS:
            value = to_int(value)
        elif key in ("src_ip", "dst_ip", "principal_ip"):
            value = clean_ip(value)
        elif key == "message":
            value = clean_str(value, _MAX_MESSAGE)
        elif key == "severity":
            value = value if value in SEVERITY_RANK else None
        elif isinstance(value, str) or value is not None:
            value = clean_str(value)
        if value is not None:
            ev[key] = value

    ev.setdefault("severity", "info")
    ev.setdefault("outcome", "unknown")
    clean_labels = {k: v for k, v in (labels or {}).items() if v not in (None, "", [], {})}
    if clean_labels:
        ev["labels"] = json.dumps(clean_labels, default=str, separators=(",", ":"))
    raw_json = json.dumps(raw_obj, default=str, separators=(",", ":")) if raw_obj is not None else None
    if raw_json is not None:
        if len(raw_json) > _MAX_RAW:
            raw_json = json.dumps({"truncated": True, "text": raw_json[:_MAX_RAW]})
        ev["raw"] = raw_json
    return ev


def unparsed(tenant: str, data: bytes, attributes: dict, error: str) -> dict:
    """Records no parser understood are kept (searchable) instead of dropped."""
    text = data.decode("utf-8", errors="replace")
    return make_event(
        tenant=tenant,
        source_type="unparsed",
        raw_bytes=data,
        raw_obj={"text": text[:_MAX_RAW], "attributes": attributes},
        event_time=timeutil.parse_any(attributes.get("received_at")),
        category="system",
        message=text,
        source_name=attributes.get("source") or attributes.get("peer"),
        labels={"parse_error": error[:300]},
    )


def to_message(ev: dict) -> tuple[bytes, dict[str, str]]:
    """Pub/Sub payload + attributes (attributes drive subscription filters)."""
    attrs = {
        "source_type": ev["source_type"],
        "category": ev.get("category") or "",
        "severity": ev.get("severity") or "info",
        "tenant": ev.get("tenant") or "",
    }
    return json.dumps(ev, separators=(",", ":")).encode(), attrs


def severity_max(a: str | None, b: str | None) -> str:
    return max(a or "info", b or "info", key=lambda s: SEVERITY_RANK.get(s, 0))
