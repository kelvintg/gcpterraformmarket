"""Flow 1: Google Cloud LogEntry records exported by the customer's Log Router sink.

Covers Cloud Audit (activity, data access, system event, policy; includes IAM, GKE/k8s.io, Cloud SQL
admin), VPC Flow, firewall rules, Cloud NAT, load balancer request logs (with Cloud Armor verdicts),
Cloud SQL database logs, GKE container logs and Cloud Run logs.
"""
from __future__ import annotations

import re
from urllib.parse import unquote

from .. import events, timeutil

_SEVERITY = {
    "DEFAULT": "info", "DEBUG": "info", "INFO": "info", "NOTICE": "info",
    "WARNING": "low", "ERROR": "medium", "CRITICAL": "high", "ALERT": "high", "EMERGENCY": "critical",
}
_PROTO = {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 58: "icmpv6", 132: "sctp"}
_PG_AUTH_FAIL = re.compile(r'(?:password authentication failed|authentication failed) for user "([^"]+)"', re.I)
_MYSQL_AUTH_FAIL = re.compile(r"Access denied for user '([^']*)'@'([^']*)'", re.I)


def parse(entry: dict, data: bytes, tenant: str) -> dict:
    log_name = entry.get("logName", "")
    log_id = unquote(log_name.split("/logs/", 1)[1]) if "/logs/" in log_name else log_name
    resource = entry.get("resource") or {}
    rtype = resource.get("type", "")
    rlabels = resource.get("labels") or {}
    project = rlabels.get("project_id") or _project_from_log_name(log_name)
    region = rlabels.get("location") or rlabels.get("region") or rlabels.get("zone")
    ts = timeutil.parse_any(entry.get("timestamp")) or timeutil.parse_any(entry.get("receiveTimestamp"))

    base = dict(
        tenant=tenant,
        raw_bytes=data,
        raw_obj=entry,
        event_time=ts,
        source_name=log_id,
        cloud_project=project,
        cloud_region=region,
        severity=_SEVERITY.get(entry.get("severity", "DEFAULT"), "info"),
    )

    if log_id.startswith("cloudaudit.googleapis.com/"):
        return _audit(entry, log_id, rtype, base)
    if log_id == "compute.googleapis.com/vpc_flows":
        return _flow(entry, "gcp_vpc_flow", base)
    if log_id == "compute.googleapis.com/nat_flows" or rtype == "nat_gateway":
        return _flow(entry, "gcp_nat", base)
    if log_id == "compute.googleapis.com/firewall":
        return _firewall(entry, base)
    if entry.get("httpRequest") and (log_id == "requests" or rtype in ("http_load_balancer", "l7_lb_rule")):
        return _load_balancer(entry, rlabels, base)
    if rtype == "cloudsql_database":
        return _cloudsql(entry, rlabels, base)
    if rtype.startswith("k8s_"):
        return _text_log(entry, "gcp_gke", base, host=rlabels.get("cluster_name"), process=rlabels.get("container_name"))
    if rtype in ("cloud_run_revision", "cloud_run_job"):
        return _text_log(entry, "gcp_run", base, host=rlabels.get("service_name") or rlabels.get("job_name"))
    return _text_log(entry, "gcp_log", base, host=None)


def _project_from_log_name(log_name: str) -> str | None:
    if log_name.startswith("projects/"):
        return log_name.split("/")[1]
    return None


def _audit(entry: dict, log_id: str, rtype: str, base: dict) -> dict:
    pp = entry.get("protoPayload") or {}
    auth = pp.get("authenticationInfo") or {}
    rm = pp.get("requestMetadata") or {}
    status = pp.get("status") or {}
    method = pp.get("methodName", "") or ""
    service = pp.get("serviceName", "") or ""
    log_type = log_id.split("/", 1)[1]
    code = status.get("code", 0) or 0
    principal = auth.get("principalEmail") or auth.get("principalSubject")

    if log_type == "policy":
        category = "policy"
    elif service == "login.googleapis.com":
        category = "authentication"
    elif (
        "SetIamPolicy" in method
        or service in ("iam.googleapis.com", "iamcredentials.googleapis.com", "sts.googleapis.com", "cloudidentity.googleapis.com")
        or ".iam." in method.lower()
    ):
        category = "iam"
    elif log_type == "data_access":
        category = "data_access"
    else:
        category = "configuration"

    severity = base.pop("severity")
    if log_type == "policy" or code == 7:  # PERMISSION_DENIED
        severity = events.severity_max(severity, "low")

    added, removed = _binding_deltas(pp)
    delegation = [d.get("firstPartyPrincipal", {}).get("principalEmail") or d.get("thirdPartyPrincipal") for d in auth.get("serviceAccountDelegationInfo") or []]

    labels = {
        "service": service,
        "log_type": log_type,
        "resource_type": rtype,
        "method_short": method.rsplit(".", 1)[-1] if method else None,
        "status_code": code,
        "status_message": (status.get("message") or "")[:300],
        "iam_bindings_added": added,
        "iam_bindings_removed": removed,
        "delegation_chain": [d for d in delegation if d],
        "caller_network": (rm.get("requestAttributes") or {}).get("reason") or rm.get("callerNetwork"),
        "insert_id": entry.get("insertId"),
    }
    resource_name = pp.get("resourceName")
    return events.make_event(
        source_type="gcp_audit",
        category=category,
        action=method,
        outcome="failure" if code else "success",
        severity=severity,
        principal_user=principal,
        principal_ip=rm.get("callerIp"),
        src_ip=rm.get("callerIp"),
        user_agent=rm.get("callerSuppliedUserAgent"),
        target_resource=resource_name,
        target_user=_target_user(pp, added),
        message=f"{principal or 'unknown'} {method} {resource_name or ''}".strip(),
        labels=labels,
        **base,
    )


def _binding_deltas(pp: dict) -> tuple[list[str], list[str]]:
    """IAM policy changes as "role|member" strings (Resource Manager, Storage, BigQuery and others)."""
    deltas = []
    service_data = pp.get("serviceData") or {}
    deltas += ((service_data.get("policyDelta") or {}).get("bindingDeltas")) or []
    metadata = pp.get("metadata") or {}
    for key in ("datasetChange", "tableChange"):
        deltas += ((metadata.get(key) or {}).get("bindingDeltas")) or []
    deltas += ((metadata.get("policyDelta") or {}).get("bindingDeltas")) or []
    added = [f"{d.get('role')}|{d.get('member')}" for d in deltas if d.get("action") == "ADD"]
    removed = [f"{d.get('role')}|{d.get('member')}" for d in deltas if d.get("action") == "REMOVE"]
    return added, removed


def _target_user(pp: dict, added: list[str]) -> str | None:
    if added:
        return added[0].split("|", 1)[1]
    req = pp.get("request") or {}
    for key in ("serviceAccountId", "name", "email"):
        val = req.get(key)
        if isinstance(val, str) and "@" in val:
            return val
    return None


def _flow(entry: dict, source_type: str, base: dict) -> dict:
    jp = entry.get("jsonPayload") or {}
    conn = jp.get("connection") or {}
    src_inst = jp.get("src_instance") or {}
    dst_inst = jp.get("dest_instance") or {}
    ts = timeutil.parse_any(jp.get("start_time")) or base.pop("event_time")
    base["event_time"] = ts
    base.pop("severity", None)
    proto = conn.get("protocol")
    labels = {
        "reporter": jp.get("reporter"),
        "packets": events.to_int(jp.get("packets_sent")),
        "src_vpc": (jp.get("src_vpc") or {}).get("vpc_name"),
        "dst_vpc": (jp.get("dest_vpc") or {}).get("vpc_name"),
        "src_country": (jp.get("src_location") or {}).get("country"),
        "dst_country": (jp.get("dest_location") or {}).get("country"),
        "src_vm": src_inst.get("vm_name"),
        "dst_vm": dst_inst.get("vm_name"),
        "nat_ip": (jp.get("connection") or {}).get("nat_ip") if source_type == "gcp_nat" else None,
        "allocation_status": jp.get("allocation_status"),
    }
    return events.make_event(
        source_type=source_type,
        category="network",
        action="flow",
        src_ip=conn.get("src_ip"),
        src_port=conn.get("src_port"),
        dst_ip=conn.get("dest_ip"),
        dst_port=conn.get("dest_port"),
        protocol=_PROTO.get(proto, str(proto) if proto is not None else None),
        network_bytes=jp.get("bytes_sent"),
        host=src_inst.get("vm_name") or dst_inst.get("vm_name"),
        labels=labels,
        **base,
    )


def _firewall(entry: dict, base: dict) -> dict:
    jp = entry.get("jsonPayload") or {}
    conn = jp.get("connection") or {}
    disposition = (jp.get("disposition") or "").upper()
    rule = jp.get("rule_details") or {}
    instance = jp.get("instance") or {}
    proto = conn.get("protocol")
    return events.make_event(
        source_type="gcp_firewall",
        category="network",
        action="deny" if disposition == "DENIED" else "allow",
        outcome="failure" if disposition == "DENIED" else "success",
        src_ip=conn.get("src_ip"),
        src_port=conn.get("src_port"),
        dst_ip=conn.get("dest_ip"),
        dst_port=conn.get("dest_port"),
        protocol=_PROTO.get(proto, str(proto) if proto is not None else None),
        host=instance.get("vm_name"),
        target_resource=rule.get("reference"),
        labels={"rule_direction": rule.get("direction"), "rule_priority": rule.get("priority"), "disposition": disposition},
        **base,
    )


def _load_balancer(entry: dict, rlabels: dict, base: dict) -> dict:
    req = entry.get("httpRequest") or {}
    jp = entry.get("jsonPayload") or {}
    armor = jp.get("enforcedSecurityPolicy") or {}
    status = events.to_int(req.get("status")) or 0
    severity = base.pop("severity")
    if (armor.get("outcome") or "").upper() == "DENY":
        severity = events.severity_max(severity, "low")
    return events.make_event(
        source_type="gcp_lb",
        category="web",
        action=req.get("requestMethod"),
        outcome="failure" if status >= 400 or status == 0 else "success",
        severity=severity,
        src_ip=req.get("remoteIp"),
        principal_ip=req.get("remoteIp"),
        user_agent=req.get("userAgent"),
        target_resource=req.get("requestUrl"),
        network_bytes=req.get("responseSize"),
        message=f"{req.get('requestMethod', '')} {req.get('requestUrl', '')} {status}",
        labels={
            "status": status,
            "armor_policy": armor.get("name"),
            "armor_outcome": armor.get("outcome"),
            "armor_priority": armor.get("priority"),
            "armor_preconfigured_rules": armor.get("preconfiguredExprIds"),
            "backend": rlabels.get("backend_service_name"),
            "status_details": jp.get("statusDetails"),
            "latency": req.get("latency"),
        },
        **base,
    )


def _cloudsql(entry: dict, rlabels: dict, base: dict) -> dict:
    text = entry.get("textPayload") or (entry.get("jsonPayload") or {}).get("message") or ""
    user = ip = None
    category, outcome, action = "system", "unknown", "log"
    if m := _PG_AUTH_FAIL.search(text):
        user, category, outcome, action = m.group(1), "authentication", "failure", "login"
    elif m := _MYSQL_AUTH_FAIL.search(text):
        user, ip, category, outcome, action = m.group(1), m.group(2), "authentication", "failure", "login"
    return events.make_event(
        source_type="gcp_cloudsql",
        category=category,
        action=action,
        outcome=outcome,
        principal_user=user,
        src_ip=ip,
        host=rlabels.get("database_id"),
        message=text,
        **base,
    )


def _text_log(entry: dict, source_type: str, base: dict, host: str | None, process: str | None = None) -> dict:
    jp = entry.get("jsonPayload") or {}
    message = entry.get("textPayload") or jp.get("message") or jp.get("msg") or ""
    if not message and jp:
        message = str(jp)[:1000]
    return events.make_event(
        source_type=source_type,
        category="system",
        action="log",
        host=host,
        process=process,
        message=message,
        **base,
    )
