"""Palo Alto Networks PAN-OS syslog in the default CSV format (TRAFFIC, THREAT, SYSTEM, CONFIG, ...).

Field positions follow the PAN-OS syslog field descriptions (PAN-OS 10.x / 11.x). Device-generated
times carry no time zone, so event_time is the collector receive time; device time is kept in labels.
"""
from __future__ import annotations

import csv
import re

from .. import events

MARKER = re.compile(
    r"(?:^|[\s>])(\d*,\d{4}/\d\d/\d\d \d\d:\d\d:\d\d,[^,]*,(?:TRAFFIC|THREAT|SYSTEM|CONFIG|GLOBALPROTECT|AUTHENTICATION|USERID|HIPMATCH|DECRYPTION|URL),)"
)
_DENY = ("deny", "drop", "reset-client", "reset-server", "reset-both", "block-url", "block", "sinkhole", "drop-icmp")
_SEVERITY = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}


def _f(fields: list[str], i: int) -> str | None:
    return fields[i] if i < len(fields) and fields[i] not in ("", "0.0.0.0") else None


def parse(body: str, line: str, ctx: dict) -> dict:
    f = next(csv.reader([body]))
    log_type = _f(f, 3) or ""
    subtype = _f(f, 4)
    common = dict(
        tenant=ctx["tenant"],
        source_type="paloalto",
        raw_bytes=ctx["raw_bytes"],
        raw_obj={"line": line, "fields": f},
        event_time=ctx["received"],
        source_name=ctx["header_host"] or _f(f, 2) or ctx["peer"],
    )
    labels = {"log_type": log_type, "subtype": subtype, "serial": _f(f, 2), "device_time": _f(f, 6)}

    if log_type in ("TRAFFIC", "THREAT", "URL"):
        action = (_f(f, 30) or "").lower()
        labels.update(rule=_f(f, 11), app=_f(f, 14), from_zone=_f(f, 16), to_zone=_f(f, 17), session_id=_f(f, 22))
        kwargs = dict(
            src_ip=_f(f, 7),
            dst_ip=_f(f, 8),
            principal_user=_f(f, 12),
            target_user=_f(f, 13),
            src_port=_f(f, 24),
            dst_port=_f(f, 25),
            protocol=_f(f, 29),
            action=action or None,
            outcome="failure" if action in _DENY else "success",
        )
        if log_type == "TRAFFIC":
            return events.make_event(
                category="network",
                network_bytes=_f(f, 31),
                message=f"{action} {_f(f, 14) or ''} {_f(f, 7)}:{_f(f, 24)} -> {_f(f, 8)}:{_f(f, 25)}",
                labels=labels,
                **kwargs,
                **common,
            )
        labels.update(threat_id=_f(f, 32), threat_category=_f(f, 33), direction=_f(f, 35))
        return events.make_event(
            category="threat" if log_type == "THREAT" and subtype not in ("url",) else "web",
            severity=_SEVERITY.get((_f(f, 34) or "").lower(), "info"),
            target_resource=_f(f, 31),
            message=f"{subtype or log_type} {_f(f, 32) or ''} {action}".strip(),
            labels=labels,
            **kwargs,
            **common,
        )

    if log_type == "CONFIG":
        labels.update(path=_f(f, 13))
        result = (_f(f, 12) or "").lower()
        return events.make_event(
            category="configuration",
            host=_f(f, 7),
            action=_f(f, 9),
            principal_user=_f(f, 10),
            src_ip=_f(f, 11),
            outcome="success" if result == "succeeded" else "failure" if result else "unknown",
            message=f"{_f(f, 10)} {_f(f, 9)} {_f(f, 13) or ''}".strip(),
            labels=labels,
            **common,
        )

    if log_type == "SYSTEM":
        labels.update(module=_f(f, 12), event_id=_f(f, 8))
        description = _f(f, 14) or ""
        auth_fail = "auth" in (subtype or "").lower() and "fail" in description.lower()
        return events.make_event(
            category="authentication" if (subtype or "").lower() in ("auth", "globalprotect") else "system",
            action=_f(f, 8),
            outcome="failure" if auth_fail else "unknown",
            severity=_SEVERITY.get((_f(f, 13) or "").lower(), "info"),
            message=description,
            labels=labels,
            **common,
        )

    return events.make_event(category="system", action=log_type.lower(), message=body[:1000], labels=labels, **common)
