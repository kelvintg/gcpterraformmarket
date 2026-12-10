"""Flow 2: Windows Security / System events forwarded as JSON (Winlogbeat, NXLog or Windows Event
Forwarding relays), including Active Directory domain controllers."""
from __future__ import annotations

from .. import events, timeutil

# event id -> (category, action, default outcome, severity)
_EVENTS: dict[int, tuple[str, str, str, str]] = {
    4624: ("authentication", "logon", "success", "info"),
    4625: ("authentication", "logon", "failure", "low"),
    4634: ("authentication", "logoff", "success", "info"),
    4648: ("authentication", "explicit_credential_logon", "success", "info"),
    4672: ("authentication", "special_privileges_assigned", "success", "info"),
    4688: ("process", "process_created", "success", "info"),
    4697: ("configuration", "service_installed", "success", "medium"),
    7045: ("configuration", "service_installed", "success", "medium"),
    4698: ("configuration", "scheduled_task_created", "success", "medium"),
    4702: ("configuration", "scheduled_task_updated", "success", "low"),
    4719: ("policy", "audit_policy_changed", "success", "high"),
    4720: ("iam", "user_created", "success", "low"),
    4722: ("iam", "user_enabled", "success", "low"),
    4723: ("iam", "password_change_attempt", "success", "info"),
    4724: ("iam", "password_reset", "success", "low"),
    4725: ("iam", "user_disabled", "success", "low"),
    4726: ("iam", "user_deleted", "success", "low"),
    4728: ("iam", "member_added_to_group", "success", "medium"),
    4732: ("iam", "member_added_to_group", "success", "medium"),
    4756: ("iam", "member_added_to_group", "success", "medium"),
    4729: ("iam", "member_removed_from_group", "success", "low"),
    4733: ("iam", "member_removed_from_group", "success", "low"),
    4757: ("iam", "member_removed_from_group", "success", "low"),
    4738: ("iam", "user_changed", "success", "info"),
    4740: ("authentication", "account_locked_out", "failure", "medium"),
    4767: ("iam", "account_unlocked", "success", "low"),
    4768: ("authentication", "kerberos_tgt_requested", "success", "info"),
    4769: ("authentication", "kerberos_service_ticket_requested", "success", "info"),
    4771: ("authentication", "kerberos_preauth_failed", "failure", "low"),
    4776: ("authentication", "ntlm_validation", "success", "info"),
    4663: ("data_access", "object_accessed", "success", "info"),
    5140: ("data_access", "network_share_accessed", "success", "info"),
    1102: ("policy", "audit_log_cleared", "success", "high"),
    104: ("policy", "event_log_cleared", "success", "high"),
}
_OK_STATUS = ("0x0", "0", "", None)


def looks_like(obj: dict) -> bool:
    return "winlog" in obj or ("EventID" in obj and ("Channel" in obj or "Hostname" in obj or "Computer" in obj))


def parse(obj: dict, data: bytes, tenant: str, attributes: dict) -> dict:
    received = timeutil.parse_any(attributes.get("received_at"))
    if "winlog" in obj:
        wl = obj.get("winlog") or {}
        eid = events.to_int(wl.get("event_id") or (obj.get("event") or {}).get("code")) or 0
        d = dict(wl.get("event_data") or {})
        host = wl.get("computer_name") or (obj.get("host") or {}).get("name")
        channel = wl.get("channel")
        ts = timeutil.parse_any(obj.get("@timestamp"), received)
        message = obj.get("message")
    else:
        eid = events.to_int(obj.get("EventID")) or 0
        d = obj
        host = obj.get("Hostname") or obj.get("Computer")
        channel = obj.get("Channel")
        ts = timeutil.parse_any(obj.get("EventTime") or obj.get("TimeCreated"), received)
        message = obj.get("Message")

    category, action, outcome, severity = _EVENTS.get(eid, ("system", f"event_{eid}", "unknown", "info"))
    status = str(d.get("Status") or d.get("Status".lower()) or "").lower()
    if eid in (4768, 4776) and status not in _OK_STATUS:
        outcome, severity = "failure", "low"

    actor = _user(d.get("SubjectDomainName"), d.get("SubjectUserName"))
    target = _user(d.get("TargetDomainName"), d.get("TargetUserName"))
    if category == "authentication":
        principal, target_user, target_resource = target or actor, None, d.get("ServiceName") or d.get("WorkstationName")
    elif action.startswith("member_"):
        principal, target_user, target_resource = actor, d.get("MemberName") or d.get("MemberSid"), target
    else:
        principal, target_user, target_resource = actor, target, d.get("ObjectName") or d.get("ShareName") or d.get("TaskName") or d.get("ServiceName")

    return events.make_event(
        tenant=tenant,
        source_type="windows",
        raw_bytes=data,
        raw_obj=obj,
        event_time=ts,
        source_name=host or attributes.get("peer"),
        host=host,
        category=category,
        action=action,
        outcome=outcome,
        severity=severity,
        principal_user=principal,
        target_user=target_user,
        target_resource=target_resource,
        src_ip=d.get("IpAddress") or d.get("ClientAddress"),
        src_port=d.get("IpPort"),
        process=d.get("NewProcessName") or d.get("ProcessName") or d.get("ImagePath"),
        message=d.get("CommandLine") or message or f"Windows event {eid}",
        labels={
            "event_id": eid,
            "channel": channel,
            "logon_type": d.get("LogonType"),
            "status": d.get("Status"),
            "sub_status": d.get("SubStatus"),
            "failure_reason": d.get("FailureReason"),
            "parent_process": d.get("ParentProcessName"),
            "command_line": d.get("CommandLine"),
            "auth_package": d.get("AuthenticationPackageName"),
            "privileges": d.get("PrivilegeList"),
        },
    )


def _user(domain, name) -> str | None:
    """DOMAIN\\user for domain accounts; machine accounts (name$) and built-ins stay bare."""
    if not name or name == "-":
        return None
    if domain and domain not in ("-", "NT AUTHORITY") and not name.endswith("$"):
        return f"{domain}\\{name}"
    return name
