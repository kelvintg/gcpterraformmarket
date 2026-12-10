"""Flow 3: Microsoft Defender XDR alerts from the Microsoft Graph Security API (alerts_v2)."""
from __future__ import annotations

from .. import events, timeutil

_SEVERITY = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "unknown": "info"}


def parse(alert: dict, data: bytes, tenant: str) -> dict:
    users, hosts, ips, files = [], [], [], []
    for ev in alert.get("evidence") or []:
        kind = (ev.get("@odata.type") or "").rsplit(".", 1)[-1]
        if kind == "userEvidence":
            acct = ev.get("userAccount") or {}
            users.append(acct.get("userPrincipalName") or acct.get("accountName"))
        elif kind == "deviceEvidence":
            hosts.append(ev.get("deviceDnsName"))
            for ip in ev.get("ipInterfaces") or []:
                ips.append(ip)
        elif kind == "ipEvidence":
            ips.append(ev.get("ipAddress"))
        elif kind in ("fileEvidence", "processEvidence"):
            details = ev.get("fileDetails") or (ev.get("imageFile") or {})
            files.append(details.get("fileName"))
    users = [u for u in users if u]
    hosts = [h for h in hosts if h]
    ips = [i for i in ips if events.clean_ip(i)]
    status = alert.get("status")
    return events.make_event(
        tenant=tenant,
        source_type="defender",
        raw_bytes=data,
        raw_obj=alert,
        event_time=timeutil.parse_any(alert.get("createdDateTime") or alert.get("lastUpdateDateTime")),
        source_name=alert.get("serviceSource") or "microsoftDefender",
        category="alert",
        action=alert.get("title"),
        outcome="unknown",
        severity=_SEVERITY.get((alert.get("severity") or "").lower(), "info"),
        principal_user=users[0] if users else None,
        host=hosts[0] if hosts else None,
        src_ip=ips[0] if ips else None,
        target_resource=files[0] if files else None,
        message=(alert.get("description") or alert.get("title") or "")[:2000],
        labels={
            "alert_id": alert.get("id"),
            "incident_id": alert.get("incidentId"),
            "status": status,
            "classification": alert.get("classification"),
            "determination": alert.get("determination"),
            "service_source": alert.get("serviceSource"),
            "detection_source": alert.get("detectionSource"),
            "alert_category": alert.get("category"),
            "mitre_techniques": alert.get("mitreTechniques"),
            "users": users[:10],
            "hosts": hosts[:10],
            "ips": ips[:10],
            "alert_url": alert.get("alertWebUrl"),
            "last_update": alert.get("lastUpdateDateTime"),
        },
    )
