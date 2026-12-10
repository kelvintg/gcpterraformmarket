"""ArcSight Common Event Format (CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension)."""
from __future__ import annotations

import re

from .. import events, timeutil

_EXT = re.compile(r"(\w+(?:\.\w+)*)=((?:\\=|[^=])*?)(?=\s+\w+(?:\.\w+)*=|\s*$)")
_UNESCAPE = re.compile(r"\\([=\\|nr])")


def _unescape(value: str) -> str:
    return _UNESCAPE.sub(lambda m: {"n": "\n", "r": "\r"}.get(m.group(1), m.group(1)), value)


def split_header(cef: str) -> tuple[list[str], str]:
    parts, buf, i = [], [], 0
    while i < len(cef) and len(parts) < 7:
        ch = cef[i]
        if ch == "\\" and i + 1 < len(cef):
            buf.append(cef[i + 1])
            i += 2
            continue
        if ch == "|":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    return parts, cef[i:]


def severity(value: str) -> str:
    v = (value or "").strip().lower()
    if v.isdigit():
        n = int(v)
        return "critical" if n >= 9 else "high" if n >= 7 else "medium" if n >= 4 else "low" if n >= 1 else "info"
    return {"unknown": "info", "low": "low", "medium": "medium", "high": "high", "very-high": "critical", "very high": "critical"}.get(v, "info")


def parse(cef: str, line: str, ctx: dict) -> dict:
    header, ext_text = split_header(cef)
    if len(header) < 7:
        raise ValueError("malformed CEF header")
    _version, vendor, product, dev_version, sig_id, name, sev = header
    ext = {k: _unescape(v.strip()) for k, v in _EXT.findall(ext_text)}

    vendor_l = vendor.lower()
    if "palo alto" in vendor_l:
        source_type = "paloalto"
    elif "cisco" in vendor_l:
        source_type = "cisco_asa"
    elif "microsoft" in vendor_l:
        source_type = "windows"
    else:
        source_type = "cef"

    act = (ext.get("act") or "").lower()
    denied = any(w in act for w in ("deny", "drop", "block", "reset", "reject"))
    cat = (ext.get("cat") or ext.get("deviceEventCategory") or "").lower()
    category = "threat" if any(w in cat for w in ("threat", "virus", "spyware", "vulnerability", "malware", "intrusion")) else (
        "authentication" if any(w in (name + cat).lower() for w in ("logon", "login", "authentication")) else "network"
    )
    return events.make_event(
        tenant=ctx["tenant"],
        source_type=source_type,
        raw_bytes=ctx["raw_bytes"],
        raw_obj={"line": line, "cef": {"vendor": vendor, "product": product, "version": dev_version, "signature_id": sig_id, "name": name, "severity": sev}, "extension": ext},
        event_time=timeutil.parse_any(ext.get("rt"), ctx["received"]),
        source_name=ext.get("dvchost") or ctx["header_host"] or ctx["peer"],
        host=ext.get("dhost") or ext.get("shost") or ext.get("dvchost"),
        category=category,
        action=ext.get("act") or name,
        outcome="failure" if denied else ("success" if act else "unknown"),
        severity=severity(sev),
        principal_user=ext.get("suser") or ext.get("duser"),
        target_user=ext.get("duser") if ext.get("suser") else None,
        src_ip=ext.get("src") or ext.get("c6a2"),
        src_port=ext.get("spt"),
        dst_ip=ext.get("dst") or ext.get("c6a3"),
        dst_port=ext.get("dpt"),
        protocol=(ext.get("proto") or "").lower() or None,
        network_bytes=ext.get("out") or ext.get("bytesOut"),
        target_resource=ext.get("request") or ext.get("fname"),
        process=ext.get("sproc") or ext.get("dproc"),
        message=f"{name} {ext.get('msg', '')}".strip(),
        labels={"vendor": vendor, "product": product, "signature_id": sig_id, "cef_category": ext.get("cat")},
    )
