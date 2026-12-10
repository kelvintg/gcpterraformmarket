"""Flow 2: syslog lines from the on-prem collector (RFC 3164 / RFC 5424, any transport).

The message body is inspected for a known payload wherever it starts (devices and relays prepend
different headers): CEF, Palo Alto Networks CSV, Cisco ASA / FTD. Anything else is kept as generic syslog.
"""
from __future__ import annotations

import re

from .. import events, timeutil
from . import cef, cisco, paloalto

_RFC5424 = re.compile(r"^(?:<(\d{1,3})>)?1 (\S+) (\S+) (\S+) (\S+) (\S+) (?:-|(?:\[.*?\])+) ?(.*)$", re.S)
_RFC3164 = re.compile(r"^(?:<(\d{1,3})>)?([A-Z][a-z]{2} [ \d]\d(?: \d{4})? \d\d:\d\d:\d\d(?:\.\d+)?):? (?:(\S+) )?(.*)$", re.S)
_TAG = re.compile(r"^([\w\-./]+)(?:\[(\d+)\])?: ?(.*)$", re.S)
_SYSLOG_SEVERITY = {0: "critical", 1: "critical", 2: "high", 3: "medium", 4: "low", 5: "info", 6: "info", 7: "info"}


def parse(line: str, data: bytes, tenant: str, attributes: dict, envelope: dict | None = None) -> dict:
    received = timeutil.parse_any(attributes.get("received_at"))
    header = _header(line)
    ctx = {
        "tenant": tenant,
        "raw_bytes": data,
        "received": received,
        "peer": attributes.get("peer"),
        "header_host": header.get("host"),
        "envelope": envelope,
    }

    if (i := line.find("CEF:")) >= 0:
        return cef.parse(line[i:], line, ctx)
    if (m := cisco.MARKER.search(line)) is not None:
        return cisco.parse(line[m.start():], line, ctx)
    if (m := paloalto.MARKER.search(line)) is not None:
        return paloalto.parse(line[m.start(1):], line, ctx)

    pri = header.get("pri")
    severity = _SYSLOG_SEVERITY.get(pri % 8, "info") if pri is not None else "info"
    return events.make_event(
        tenant=tenant,
        source_type="syslog",
        raw_bytes=data,
        raw_obj=envelope or {"line": line, "peer": attributes.get("peer")},
        event_time=header.get("time") or received,
        source_name=header.get("host") or attributes.get("peer"),
        host=header.get("host"),
        process=header.get("app"),
        category="system",
        action="log",
        severity=severity,
        message=header.get("msg", line),
        labels={"facility": pri // 8 if pri is not None else None, "transport": attributes.get("transport")},
    )


def _header(line: str) -> dict:
    out: dict = {}
    if m := _RFC5424.match(line):
        pri, ts, host, app, _procid, _msgid, msg = m.groups()
        out.update(pri=int(pri) if pri else None, time=timeutil.parse_iso(ts), host=_nil(host), app=_nil(app), msg=msg)
        return out
    if m := _RFC3164.match(line):
        pri, _ts, host, rest = m.groups()
        out.update(pri=int(pri) if pri else None, host=host, msg=rest)
        if t := _TAG.match(rest):
            out.update(app=t.group(1), msg=t.group(3))
        return out
    return {"msg": line}


def _nil(value: str | None) -> str | None:
    return None if value in (None, "-") else value
