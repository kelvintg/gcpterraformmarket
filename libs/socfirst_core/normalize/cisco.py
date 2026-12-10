"""Cisco ASA / Firepower Threat Defense syslog (%ASA-<level>-<id>: ...)."""
from __future__ import annotations

import re

from .. import events

MARKER = re.compile(r"%(?:ASA|FTD)-\d-\d{6}:")
_HEAD = re.compile(r"^%(ASA|FTD)-(\d)-(\d{6}): ?(.*)$", re.S)
_LEVEL = {0: "critical", 1: "critical", 2: "high", 3: "medium", 4: "low", 5: "info", 6: "info", 7: "info"}
_IP = r"([0-9a-fA-F:.]+)"

_PATTERNS: list[tuple[set[str], re.Pattern, dict]] = [
    ({"106001"}, re.compile(rf"Inbound (\S+) connection denied from {_IP}/(\d+) to {_IP}/(\d+)"),
     {"category": "network", "action": "deny", "outcome": "failure", "groups": ("protocol", "src_ip", "src_port", "dst_ip", "dst_port")}),
    ({"106006", "106007", "106015", "106023"}, re.compile(rf"Deny (\S+) (?:src )?(?:\S+?:)?{_IP}/(\d+) (?:dst )?(?:\S+?:)?{_IP}/(\d+)"),
     {"category": "network", "action": "deny", "outcome": "failure", "groups": ("protocol", "src_ip", "src_port", "dst_ip", "dst_port")}),
    ({"106100"}, re.compile(rf"access-list (\S+) (permitted|denied|est-allowed) (\S+) \S+?/{_IP}\((\d+)\) -> \S+?/{_IP}\((\d+)\)"),
     {"category": "network", "groups": ("acl", "verdict", "protocol", "src_ip", "src_port", "dst_ip", "dst_port")}),
    ({"302013", "302015"}, re.compile(rf"Built (inbound|outbound) (\S+) connection \d+ for \S+?:{_IP}/(\d+) .*?to \S+?:{_IP}/(\d+)"),
     {"category": "network", "action": "allow", "outcome": "success", "groups": ("direction", "protocol", "src_ip", "src_port", "dst_ip", "dst_port")}),
    ({"113004"}, re.compile(r"AAA user authentication Successful : server = +(\S+) : user = (\S+)"),
     {"category": "authentication", "action": "login", "outcome": "success", "groups": ("server", "principal_user")}),
    ({"113015"}, re.compile(rf"AAA user authentication Rejected : reason = (.*?) : server = +(\S+) : user = (\S+?)(?: : user IP = {_IP})?\s*$"),
     {"category": "authentication", "action": "login", "outcome": "failure", "groups": ("reason", "server", "principal_user", "src_ip")}),
    ({"605004", "605005"}, re.compile(rf"Login (denied|permitted) from {_IP}/(\d+) to \S+?:{_IP}/(\S+) for user \"([^\"]*)\""),
     {"category": "authentication", "action": "login", "groups": ("verdict", "src_ip", "src_port", "dst_ip", "service", "principal_user")}),
    ({"111008", "111010"}, re.compile(r"User '([^']+)'(?:, running '[^']*' from IP {_IP},)? executed (?:the )?'?(.+?)'?(?: command)?\.?$".replace("{_IP}", _IP)),
     {"category": "configuration", "action": "command", "outcome": "success", "groups": ("principal_user", "src_ip", "command")}),
    ({"733100"}, re.compile(r"\[\s*(.+?)\] drop rate-(\d+) exceeded"),
     {"category": "threat", "action": "rate_exceeded", "outcome": "failure", "groups": ("threat_object", "rate_id")}),
]


def parse(body: str, line: str, ctx: dict) -> dict:
    m = _HEAD.match(body)
    if not m:
        raise ValueError("not a Cisco ASA message")
    product, level, msg_id, text = m.groups()
    fields: dict = {"category": "system", "action": f"asa-{msg_id}", "outcome": "unknown"}
    labels: dict = {"message_id": msg_id, "product": product}

    for ids, pattern, spec in _PATTERNS:
        if msg_id not in ids:
            continue
        if pm := pattern.search(text):
            fields.update({k: v for k, v in spec.items() if k != "groups"})
            for name, value in zip(spec["groups"], pm.groups()):
                if value is None:
                    continue
                if name in ("protocol", "src_ip", "src_port", "dst_ip", "dst_port", "principal_user"):
                    fields[name] = value.lower() if name == "protocol" else value
                else:
                    labels[name] = value
            verdict = labels.get("verdict")
            if verdict:
                fields["action"] = "allow" if verdict in ("permitted", "est-allowed") else "deny"
                fields["outcome"] = "success" if fields["action"] == "allow" else "failure"
            if "command" in labels:
                fields["action"] = labels["command"][:200]
        break

    severity = _LEVEL.get(int(level), "info")
    if fields["category"] == "authentication" and fields["outcome"] == "failure":
        severity = events.severity_max(severity, "low")
    return events.make_event(
        tenant=ctx["tenant"],
        source_type="cisco_asa",
        raw_bytes=ctx["raw_bytes"],
        raw_obj={"line": line},
        event_time=ctx["received"],
        source_name=ctx["header_host"] or ctx["peer"],
        host=ctx["header_host"],
        severity=severity,
        message=text,
        labels=labels,
        **fields,
    )
