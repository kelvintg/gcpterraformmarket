"""Dispatch a raw Pub/Sub message (data + attributes) to the right parser.

Producers and the attributes they set:
  flow 1  Log Router sink        data = LogEntry JSON, attributes {logging.googleapis.com/timestamp}
  flow 2  on-prem collector      data = one syslog line (or one JSON record), attributes
                                 {source=collector, transport, peer, received_at, collector_id, content_type}
          bulk upload            same, source=collector-bulk
  flow 3  defender-pull function data = Graph alerts_v2 JSON, attributes {source=defender}
"""
from __future__ import annotations

import json

from .. import events
from . import defender, gcp, syslog, windows


def normalize(data: bytes, attributes: dict | None, tenant: str) -> list[dict]:
    attributes = dict(attributes or {})
    source = attributes.get("source", "")

    if source == "defender":
        return [defender.parse(json.loads(data), data, tenant)]

    text = data.decode("utf-8", errors="replace").strip()
    if not text:
        return []

    if text[0] in "{[":
        try:
            obj = json.loads(text)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            if "logName" in obj and ("protoPayload" in obj or "jsonPayload" in obj or "textPayload" in obj or "resource" in obj):
                return [gcp.parse(obj, data, tenant)]
            if windows.looks_like(obj):
                return [windows.parse(obj, data, tenant, attributes)]
            if "message" in obj and isinstance(obj["message"], str):
                # JSON-wrapped syslog (e.g. Fluent Bit / rsyslog JSON output).
                return [syslog.parse(obj["message"], data, tenant, attributes, envelope=obj)]
            return [_generic_json(obj, data, tenant, attributes)]

    return [syslog.parse(text, data, tenant, attributes)]


def _generic_json(obj: dict, data: bytes, tenant: str, attributes: dict) -> dict:
    return events.make_event(
        tenant=tenant,
        source_type="json",
        raw_bytes=data,
        raw_obj=obj,
        event_time=events.timeutil.parse_any(
            obj.get("timestamp") or obj.get("@timestamp") or obj.get("time"),
            events.timeutil.parse_any(attributes.get("received_at")),
        ),
        source_name=attributes.get("peer") or attributes.get("source"),
        category="system",
        message=obj.get("msg") or obj.get("message") or json.dumps(obj)[:500],
        host=obj.get("host") if isinstance(obj.get("host"), str) else None,
    )
