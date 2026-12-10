"""Demo traffic for showcase tenants: realistic raw records for every supported source, published to
raw-logs exactly as the real producers would (flow 1 Log Router sink, flow 2 collector, flow 3
Defender pull), so every downstream service runs for real: normalizer, streaming detector,
correlation rules, Gemini triage, anomaly scoring and the analyst portal.

Everything is clearly synthetic: identities use the reserved .example domain, public addresses come
from the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 (RFC 5737), and every
message carries the attribute demo=true.

  baseline(...)   normal business activity (no rule fires on it)
  scenario(...)   one attack that trips a specific streaming or correlation rule
  tick(...)       what the scheduled demo-traffic function publishes every few minutes
  backfill(...)   past days of baseline so the anomaly model has history to train on
"""
from __future__ import annotations

import json
import math
import random
import uuid
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

Message = tuple[bytes, dict]

DOMAIN = "acme-demo.example"
NETBIOS = "ACME"
PROJECTS = ["acme-prod-app", "acme-data-lake", "acme-shared-net"]
EMPLOYEES = [
    "linh.nguyen", "minh.tran", "anh.le", "huy.pham", "thao.vo", "quang.do", "mai.bui",
    "duc.hoang", "trang.ngo", "khoa.dang", "ha.vu", "son.ly",
]
SERVICE_ACCOUNTS = [f"{n}@acme-prod-app.iam.gserviceaccount.com" for n in ("ci-deployer", "etl-runner", "app-backend")]
HOSTS = [f"ACME-WS-{i:03d}" for i in range(1, 25)] + ["ACME-DC01", "ACME-FS01", "ACME-SQL01"]
WEB_HOST = f"https://shop.{DOMAIN}"
FIREWALL, VPN = "pa-fw01", "asa-vpn01"
COLLECTOR_PEER = "10.20.0.5"

# Benign activity only: nothing here may match a streaming rule (tests enforce this).
_AUDIT_BENIGN = [
    ("storage.googleapis.com", "storage.objects.get", "data_access", "projects/_/buckets/acme-reports/objects/q{n}/summary.csv"),
    ("storage.googleapis.com", "storage.objects.list", "data_access", "projects/_/buckets/acme-reports"),
    ("bigquery.googleapis.com", "google.cloud.bigquery.v2.JobService.InsertJob", "data_access", "projects/acme-data-lake/jobs/job_{h}"),
    ("compute.googleapis.com", "v1.compute.instances.list", "data_access", "projects/acme-prod-app/zones/asia-east2-a/instances"),
    ("run.googleapis.com", "google.cloud.run.v2.Services.GetService", "data_access", "projects/acme-prod-app/locations/asia-east2/services/web"),
    ("compute.googleapis.com", "v1.compute.instances.start", "activity", "projects/acme-prod-app/zones/asia-east2-a/instances/batch-{n}"),
    ("run.googleapis.com", "google.cloud.run.v2.Services.UpdateService", "activity", "projects/acme-prod-app/locations/asia-east2/services/web"),
]
_WEB_PATHS = ["/", "/products", "/products/{n}", "/cart", "/api/v1/catalog?page={n}", "/static/app.{h}.js", "/login"]
_PROCESSES = [r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE",
              r"C:\Windows\explorer.exe", r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE"]
_UA = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
       "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
       "google-cloud-sdk gcloud/517.0.0", "Terraform/1.9.8 terraform-provider-google/8.12.0"]


# ---------------------------------------------------------------------------
# Record builders (one per producer format)
# ---------------------------------------------------------------------------
def _iso(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _collector_attrs(ts: datetime) -> dict:
    return {"source": "collector", "transport": "demo", "peer": COLLECTOR_PEER, "received_at": _iso(ts),
            "collector_id": "demo-generator", "demo": "true"}


def _sink(entry: dict, ts: datetime) -> Message:
    return json.dumps(entry).encode(), {"logging.googleapis.com/timestamp": _iso(ts), "demo": "true"}


def audit(ts: datetime, principal: str, service: str, method: str, resource: str, *, ip: str, log: str = "activity",
          code: int = 0, project: str = PROJECTS[0], request: dict | None = None, service_data: dict | None = None) -> Message:
    pp = {
        "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
        "serviceName": service,
        "methodName": method,
        "resourceName": resource,
        "authenticationInfo": {"principalEmail": principal},
        "requestMetadata": {"callerIp": ip, "callerSuppliedUserAgent": random.choice(_UA)},
        "status": {"code": code, "message": "PERMISSION_DENIED" if code == 7 else ""} if code else {},
    }
    if request:
        pp["request"] = request
    if service_data:
        pp["serviceData"] = service_data
    entry = {
        "logName": f"projects/{project}/logs/cloudaudit.googleapis.com%2F{log}",
        "timestamp": _iso(ts),
        "receiveTimestamp": _iso(ts + timedelta(seconds=2)),
        "insertId": uuid.uuid4().hex[:16],
        "severity": "ERROR" if code else ("NOTICE" if log == "activity" else "INFO"),
        "resource": {"type": "audited_resource", "labels": {"project_id": project, "service": service}},
        "protoPayload": pp,
    }
    return _sink(entry, ts)


def vpc_flow(ts: datetime, src: str, dst: str, sport: int, dport: int, sent: int, vm: str, project: str = PROJECTS[2]) -> Message:
    entry = {
        "logName": f"projects/{project}/logs/compute.googleapis.com%2Fvpc_flows",
        "timestamp": _iso(ts),
        "insertId": uuid.uuid4().hex[:16],
        "resource": {"type": "gce_subnetwork", "labels": {"project_id": project, "location": "asia-east2", "subnetwork_name": "prod"}},
        "jsonPayload": {
            "connection": {"src_ip": src, "dest_ip": dst, "src_port": sport, "dest_port": dport, "protocol": 6},
            "bytes_sent": str(sent), "packets_sent": str(max(1, sent // 1200)), "reporter": "SRC",
            "start_time": _iso(ts - timedelta(seconds=5)), "end_time": _iso(ts),
            "src_instance": {"vm_name": vm, "project_id": project}, "src_vpc": {"vpc_name": "acme-prod"},
        },
    }
    return _sink(entry, ts)


def lb_request(ts: datetime, ip: str, method: str, url: str, status: int, *, deny_rule: str | None = None) -> Message:
    jp: dict = {"@type": "type.googleapis.com/google.cloud.loadbalancing.type.LoadBalancerLogEntry", "statusDetails": "response_sent_by_backend"}
    if deny_rule:
        jp["enforcedSecurityPolicy"] = {"name": "acme-edge", "outcome": "DENY", "priority": 1000, "preconfiguredExprIds": [deny_rule]}
        jp["statusDetails"] = "denied_by_security_policy"
    entry = {
        "logName": f"projects/{PROJECTS[0]}/logs/requests",
        "timestamp": _iso(ts),
        "insertId": uuid.uuid4().hex[:16],
        "resource": {"type": "http_load_balancer", "labels": {"project_id": PROJECTS[0], "backend_service_name": "web-backend", "forwarding_rule_name": "shop-https"}},
        "httpRequest": {"requestMethod": method, "requestUrl": url, "status": status, "remoteIp": ip,
                        "userAgent": random.choice(_UA[:2]) if not deny_rule else "sqlmap/1.8.11#stable (https://sqlmap.org)",
                        "responseSize": str(random.randint(300, 90_000) if status < 400 else 140), "latency": f"{random.uniform(0.01, 0.4):.3f}s"},
        "jsonPayload": jp,
    }
    return _sink(entry, ts)


def windows(ts: datetime, eid: int, host: str, data: dict, channel: str = "Security") -> Message:
    obj = {"@timestamp": _iso(ts), "winlog": {"event_id": eid, "channel": channel, "computer_name": f"{host.lower()}.{DOMAIN}", "event_data": data}}
    return json.dumps(obj).encode(), _collector_attrs(ts)


def _syslog_time(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%b %d %H:%M:%S")


def pa_traffic(ts: datetime, src: str, dst: str, sport: int, dport: int, *, app: str, action: str, sent: int, user: str = "") -> Message:
    dev = ts.strftime("%Y/%m/%d %H:%M:%S")
    fields = ["1", dev, "013201004321", "TRAFFIC", "end", "2561", dev, src, dst, "", "", "allow-outbound" if action == "allow" else "deny-inbound",
              user, "", app, "vsys1", "trust" if src.startswith("10.") else "untrust", "untrust" if src.startswith("10.") else "trust",
              "ethernet1/2", "ethernet1/1", "Log-Forwarding", "", str(random.randint(10_000, 999_999)), "1", str(sport), str(dport),
              "0", "0", "0x19", "tcp", action, str(sent)]
    return f"<14>{_syslog_time(ts)} {FIREWALL} {','.join(fields)}".encode(), _collector_attrs(ts)


def pa_threat(ts: datetime, src: str, dst: str, *, threat: str, category: str, severity: str, url: str = "") -> Message:
    dev = ts.strftime("%Y/%m/%d %H:%M:%S")
    fields = ["1", dev, "013201004321", "THREAT", "vulnerability", "2561", dev, src, dst, "", "", "allow-web", "", "", "web-browsing", "vsys1",
              "untrust", "dmz", "ethernet1/1", "ethernet1/3", "Log-Forwarding", "", str(random.randint(10_000, 999_999)), "1",
              str(random.randint(30_000, 60_000)), "443", "0", "0", "0x0", "tcp", "reset-both", f'"{url}"', threat, category, severity,
              "client-to-server"]
    return f"<14>{_syslog_time(ts)} {FIREWALL} {','.join(fields)}".encode(), _collector_attrs(ts)


def asa(ts: datetime, level: int, msg_id: str, text: str) -> Message:
    return f"<166>{_syslog_time(ts)} {VPN} : %ASA-{level}-{msg_id}: {text}".encode(), _collector_attrs(ts)


def defender_alert(ts: datetime, *, title: str, severity: str, user: str, device: str, ip: str, category: str,
                   techniques: list[str], description: str, file: str | None = None) -> Message:
    evidence = [
        {"@odata.type": "#microsoft.graph.security.userEvidence", "userAccount": {"userPrincipalName": user, "accountName": user.split("@")[0]}},
        {"@odata.type": "#microsoft.graph.security.deviceEvidence", "deviceDnsName": device, "ipInterfaces": [ip]},
    ]
    if file:
        evidence.append({"@odata.type": "#microsoft.graph.security.fileEvidence", "fileDetails": {"fileName": file}})
    alert = {
        "id": f"da{uuid.uuid4().hex[:30]}", "incidentId": str(random.randint(1000, 9999)), "title": title, "description": description,
        "severity": severity, "status": "new", "category": category, "serviceSource": "microsoftDefenderForEndpoint",
        "detectionSource": "antivirus" if file else "microsoftDefenderForEndpoint", "mitreTechniques": techniques,
        "createdDateTime": _iso(ts), "lastUpdateDateTime": _iso(ts), "evidence": evidence,
        "alertWebUrl": f"https://security.microsoft.com/alerts/demo-{uuid.uuid4().hex[:8]}",
    }
    return json.dumps(alert).encode(), {"source": "defender", "demo": "true"}


# ---------------------------------------------------------------------------
# Baseline: a normal working day for ~12 employees, 3 service accounts and a public web shop
# ---------------------------------------------------------------------------
def _internal_ip(rng: random.Random) -> str:
    return f"10.20.{rng.randint(1, 6)}.{rng.randint(10, 250)}"


def _activity_factor(ts: datetime, tz: ZoneInfo) -> float:
    local = ts.astimezone(tz)
    if local.weekday() >= 5:
        return 0.1
    hour = local.hour
    return 1.0 if 8 <= hour < 18 else 0.25 if 7 <= hour < 21 else 0.04


def _spread(rng: random.Random, end: datetime, minutes: int) -> datetime:
    return end - timedelta(seconds=rng.uniform(0, minutes * 60))


def baseline(end: datetime, minutes: int, rng: random.Random, tz: ZoneInfo) -> list[Message]:
    """Normal activity in the window (end - minutes, end]."""
    f = _activity_factor(end, tz)
    scale = minutes / 5
    out: list[Message] = []

    def n(base: float) -> int:
        return _poisson(rng, base * f * scale)

    for _ in range(n(10)):  # Google Cloud audit (people and CI)
        human = rng.random() < 0.6
        principal = f"{rng.choice(EMPLOYEES)}@{DOMAIN}" if human else rng.choice(SERVICE_ACCOUNTS)
        service, method, log, resource = rng.choice(_AUDIT_BENIGN)
        resource = resource.format(n=rng.randint(1, 4), h=uuid.uuid4().hex[:8])
        code = 7 if human and rng.random() < 0.03 else 0
        ip = f"203.0.113.{rng.randint(10, 40)}" if human else "35.235.240.12"
        out.append(audit(_spread(rng, end, minutes), principal, service, method, resource, ip=ip, log=log, code=code,
                         project=rng.choice(PROJECTS)))

    for _ in range(n(14)):  # Windows / AD
        ts = _spread(rng, end, minutes)
        user, host = rng.choice(EMPLOYEES), rng.choice(HOSTS[:24])
        roll = rng.random()
        if roll < 0.45:
            out.append(windows(ts, 4624, "ACME-DC01", {"TargetUserName": user, "TargetDomainName": NETBIOS, "LogonType": rng.choice(["2", "3", "10"]),
                                                       "IpAddress": _internal_ip(rng), "WorkstationName": host, "AuthenticationPackageName": "Kerberos"}))
        elif roll < 0.60:
            out.append(windows(ts, 4634, host, {"TargetUserName": user, "TargetDomainName": NETBIOS, "LogonType": "3"}))
        elif roll < 0.85:
            out.append(windows(ts, 4688, host, {"SubjectUserName": user, "SubjectDomainName": NETBIOS, "NewProcessName": rng.choice(_PROCESSES),
                                                "ParentProcessName": r"C:\Windows\explorer.exe"}))
        elif roll < 0.97:
            out.append(windows(ts, 4768, "ACME-DC01", {"TargetUserName": user, "TargetDomainName": NETBIOS, "IpAddress": _internal_ip(rng), "Status": "0x0"}))
        else:  # the occasional mistyped password
            out.append(windows(ts, 4625, "ACME-DC01", {"TargetUserName": user, "TargetDomainName": NETBIOS, "LogonType": "2", "IpAddress": _internal_ip(rng),
                                                       "Status": "0xc000006d", "SubStatus": "0xc000006a", "FailureReason": "%%2313"}))

    for _ in range(n(12)):  # Palo Alto NGFW: outbound browsing and SaaS
        dst = f"198.51.100.{rng.randint(1, 120)}"
        user = f"{NETBIOS.lower()}\\{rng.choice(EMPLOYEES)}"
        out.append(pa_traffic(_spread(rng, end, minutes), _internal_ip(rng), dst, rng.randint(40_000, 65_000), rng.choice([443, 443, 443, 80, 53]),
                              app=rng.choice(["ssl", "web-browsing", "google-base", "ms-office365", "dns"]), action="allow",
                              sent=rng.randint(800, 4_000_000), user=user))
    for _ in range(n(1.5)):  # background internet noise blocked at the edge (a few ports, never a scan)
        out.append(pa_traffic(_spread(rng, end, minutes), f"192.0.2.{rng.randint(1, 254)}", "10.20.1.10", rng.randint(40_000, 65_000),
                              rng.choice([22, 23, 445, 3389]), app="incomplete", action="deny", sent=0))

    for _ in range(n(2)):  # Cisco ASA remote-access VPN
        user = rng.choice(EMPLOYEES)
        out.append(asa(_spread(rng, end, minutes), 6, "113004", f"AAA user authentication Successful : server =  10.20.0.20 : user = {user}"))

    for _ in range(n(9)):  # web shop behind Cloud Load Balancing
        path = rng.choice(_WEB_PATHS).format(n=rng.randint(1, 400), h=uuid.uuid4().hex[:8])
        out.append(lb_request(_spread(rng, end, minutes), f"198.51.100.{rng.randint(130, 250)}", "GET", WEB_HOST + path,
                              rng.choice([200] * 18 + [304, 404])))

    for _ in range(n(3)):  # VPC Flow: app tier to managed services
        out.append(vpc_flow(_spread(rng, end, minutes), f"10.20.10.{rng.randint(2, 30)}", f"10.20.20.{rng.randint(2, 10)}",
                            rng.randint(30_000, 60_000), rng.choice([5432, 6379, 443]), rng.randint(2_000, 400_000), f"app-{rng.randint(1, 6)}"))
    return out


def _poisson(rng: random.Random, lam: float) -> int:
    """Knuth's method; lam is small here (tens at most)."""
    if lam <= 0:
        return 0
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


# ---------------------------------------------------------------------------
# Attack scenarios: each trips one specific detection (rule id in SCENARIO_RULES)
# ---------------------------------------------------------------------------
def _sc_brute_force(end: datetime, rng: random.Random) -> list[Message]:
    attacker, victim = f"203.0.113.{rng.randint(60, 90)}", "administrator"
    out = [windows(end - timedelta(seconds=300 - i * 7), 4625, "ACME-DC01",
                   {"TargetUserName": victim if i % 5 else rng.choice(["admin", "backup", "svc_sql"]), "TargetDomainName": NETBIOS, "LogonType": "10",
                    "IpAddress": attacker, "Status": "0xc000006d", "SubStatus": "0xc000006a", "WorkstationName": "kali"})
           for i in range(40)]
    out.append(windows(end - timedelta(seconds=5), 4624, "ACME-DC01", {"TargetUserName": victim, "TargetDomainName": NETBIOS, "LogonType": "10",
                                                                        "IpAddress": attacker, "WorkstationName": "kali", "AuthenticationPackageName": "NTLM"}))
    return out


def _sc_password_spray(end: datetime, rng: random.Random) -> list[Message]:
    attacker = f"198.51.100.{rng.randint(10, 60)}"
    return [asa(end - timedelta(seconds=240 - i * 15), 6, "113015",
                f"AAA user authentication Rejected : reason = AAA failure : server = 10.20.0.20 : user = {user} : user IP = {attacker}")
            for i, user in enumerate(EMPLOYEES + ["ceo", "it.helpdesk"])]


def _sc_port_scan(end: datetime, rng: random.Random) -> list[Message]:
    scanner, target = f"192.0.2.{rng.randint(100, 200)}", "10.20.1.10"
    ports = rng.sample(range(1, 10_000), 130)
    return [pa_traffic(end - timedelta(seconds=180 - i), scanner, target, 51_234, p, app="incomplete", action="deny", sent=0)
            for i, p in enumerate(ports)]


def _sc_permission_denied(end: datetime, rng: random.Random) -> list[Message]:
    who, ip = f"contractor.tmp@{DOMAIN}", f"203.0.113.{rng.randint(200, 250)}"
    probes = [("iam.googleapis.com", "google.iam.admin.v1.ListServiceAccounts", "projects/{p}"),
              ("storage.googleapis.com", "storage.buckets.list", "projects/_"),
              ("secretmanager.googleapis.com", "google.cloud.secretmanager.v1.SecretManagerService.ListSecrets", "projects/{p}"),
              ("compute.googleapis.com", "v1.compute.firewalls.list", "projects/{p}/global/firewalls"),
              ("cloudkms.googleapis.com", "ListKeyRings", "projects/{p}/locations/global")]
    out = []
    for i in range(36):
        service, method, res = probes[i % len(probes)]
        p = PROJECTS[i % 3]
        out.append(audit(end - timedelta(seconds=300 - i * 8), who, service, method, res.format(p=p), ip=ip, code=7, project=p))
    return out


def _sc_mass_deletion(end: datetime, rng: random.Random) -> list[Message]:
    who, ip = f"son.ly@{DOMAIN}", f"203.0.113.{rng.randint(91, 120)}"
    out = []
    for i in range(30):
        if i % 3 == 0:
            m, svc, res = "v1.compute.instances.delete", "compute.googleapis.com", f"projects/acme-prod-app/zones/asia-east2-a/instances/web-{i:02d}"
        elif i % 3 == 1:
            m, svc, res = "storage.buckets.delete", "storage.googleapis.com", f"projects/_/buckets/acme-backup-{i:02d}"
        else:
            m, svc, res = "google.cloud.bigquery.v2.TableService.DeleteTable", "bigquery.googleapis.com", f"projects/acme-data-lake/datasets/finance/tables/t{i:02d}"
        out.append(audit(end - timedelta(seconds=290 - i * 9), who, svc, m, res, ip=ip, project=res.split("/")[1] if res.startswith("projects/acme") else PROJECTS[0]))
    return out


def _sc_web_attack(end: datetime, rng: random.Random) -> list[Message]:
    attacker = f"203.0.113.{rng.randint(130, 170)}"
    payloads = ["/products?id=1%27%20OR%20%271%27=%271", "/login?user=admin%27--", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
                "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users", "/api/v1/catalog?sort=(SELECT%20SLEEP(5))"]
    return [lb_request(end - timedelta(seconds=240 - i * 2), attacker, "GET", WEB_HOST + payloads[i % len(payloads)], 403,
                       deny_rule="owasp-crs-v030301-id942100-sqli" if i % 5 != 2 else "owasp-crs-v030301-id941100-xss")
            for i in range(120)]


def _sc_exfiltration(end: datetime, rng: random.Random) -> list[Message]:
    src, dst = "10.20.5.23", f"198.51.100.{rng.randint(200, 230)}"
    return [pa_traffic(end - timedelta(seconds=280 - i * 20), src, dst, rng.randint(40_000, 65_000), 443, app="ssl", action="allow",
                       sent=rng.randint(480, 560) * 1024 * 1024, user=f"{NETBIOS.lower()}\\trang.ngo")
            for i in range(12)]


def _sc_sa_key(end: datetime, rng: random.Random) -> list[Message]:
    sa = "app-backend@acme-prod-app.iam.gserviceaccount.com"
    return [audit(end - timedelta(seconds=30), f"quang.do@{DOMAIN}", "iam.googleapis.com", "google.iam.admin.v1.CreateServiceAccountKey",
                  f"projects/-/serviceAccounts/{sa}", ip=f"203.0.113.{rng.randint(41, 59)}", request={"name": f"projects/-/serviceAccounts/{sa}"})]


def _sc_audit_log_cleared(end: datetime, rng: random.Random) -> list[Message]:
    return [windows(end - timedelta(seconds=20), 1102, "ACME-FS01", {"SubjectUserName": "huy.pham", "SubjectDomainName": NETBIOS})]


def _sc_pa_threat(end: datetime, rng: random.Random) -> list[Message]:
    return [pa_threat(end - timedelta(seconds=15), f"203.0.113.{rng.randint(171, 199)}", "10.20.30.15",
                      threat="Apache Log4j Remote Code Execution Vulnerability(91991)", category="code-execution", severity="critical",
                      url="shop.acme-demo.example/api/v1/catalog")]


def _sc_defender(end: datetime, rng: random.Random) -> list[Message]:
    host = f"acme-ws-{rng.randint(1, 24):03d}.{DOMAIN}"
    return [defender_alert(end - timedelta(seconds=10), title="Credential dumping activity observed (LSASS memory access)", severity="high",
                           user=f"mai.bui@{DOMAIN}", device=host, ip=_internal_ip(rng), category="CredentialAccess",
                           techniques=["T1003.001"], file="procdump64.exe",
                           description="A process accessed LSASS memory in a way consistent with credential dumping tools.")]


SCENARIOS = {
    "brute_force": _sc_brute_force,
    "password_spray": _sc_password_spray,
    "port_scan": _sc_port_scan,
    "permission_denied": _sc_permission_denied,
    "mass_deletion": _sc_mass_deletion,
    "web_attack": _sc_web_attack,
    "exfiltration": _sc_exfiltration,
    "sa_key_created": _sc_sa_key,
    "audit_log_cleared": _sc_audit_log_cleared,
    "pa_threat": _sc_pa_threat,
    "defender_alert": _sc_defender,
}

# Detection each scenario is built to trip (streaming rule ids and correlation rule ids).
SCENARIO_RULES = {
    "brute_force": "brute-force-authentication",
    "password_spray": "password-spray",
    "port_scan": "port-scan",
    "permission_denied": "gcp-permission-denied-burst",
    "mass_deletion": "gcp-mass-deletion",
    "web_attack": "web-attack-burst",
    "exfiltration": "data-exfiltration-volume",
    "sa_key_created": "gcp-sa-key-created",
    "audit_log_cleared": "win-audit-log-cleared",
    "pa_threat": "paloalto-threat-high",
    "defender_alert": "defender-alert",
}


def scenario(name: str, end: datetime, rng: random.Random) -> list[Message]:
    return SCENARIOS[name](end, rng)


def tick(end: datetime, rng: random.Random, tz: ZoneInfo, *, minutes: int = 5, attack_probability: float = 0.15) -> tuple[list[Message], str | None]:
    """One scheduled run: baseline for the last `minutes`, plus at most one attack scenario."""
    msgs = baseline(end, minutes, rng, tz)
    name = rng.choice(sorted(SCENARIOS)) if rng.random() < attack_probability else None
    if name:
        msgs += scenario(name, end, rng)
    return msgs, name


def backfill(end: datetime, days: int, rng: random.Random, tz: ZoneInfo, *, sample_minutes: int = 20):
    """Baseline history for the last `days` (one sampled window per hour), oldest first. Yields
    (hour, messages) so callers can publish in chunks. No attacks: history is the 'normal' the
    anomaly model learns."""
    start = (end - timedelta(days=days)).replace(minute=0, second=0, microsecond=0)
    hour = start
    while hour < end - timedelta(hours=1):
        yield hour, baseline(hour + timedelta(minutes=sample_minutes), sample_minutes, rng, tz)
        hour += timedelta(hours=1)
