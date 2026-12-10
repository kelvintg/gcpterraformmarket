"""Parser tests with realistic records for every supported source."""
import json

from socfirst_core import rules
from socfirst_core.normalize import normalize

TENANT = "acme"
RECEIVED = {"source": "collector", "transport": "udp", "peer": "10.0.0.9", "received_at": "2026-11-28T10:00:00.123Z"}


def one(data, attrs=None):
    evs = normalize(data if isinstance(data, bytes) else json.dumps(data).encode() if not isinstance(data, str) else data.encode(), attrs or {}, TENANT)
    assert len(evs) == 1
    return evs[0]


def labels(ev):
    return json.loads(ev.get("labels", "{}"))


def test_gcp_audit_set_iam_policy_owner():
    entry = {
        "logName": "projects/prod-1/logs/cloudaudit.googleapis.com%2Factivity",
        "timestamp": "2026-11-28T09:59:58.123456789Z",
        "severity": "NOTICE",
        "insertId": "abc",
        "resource": {"type": "project", "labels": {"project_id": "prod-1"}},
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "serviceName": "cloudresourcemanager.googleapis.com",
            "methodName": "SetIamPolicy",
            "resourceName": "projects/prod-1",
            "authenticationInfo": {"principalEmail": "mallory@example.com"},
            "requestMetadata": {"callerIp": "203.0.113.7", "callerSuppliedUserAgent": "gcloud"},
            "serviceData": {"policyDelta": {"bindingDeltas": [{"action": "ADD", "role": "roles/owner", "member": "user:eve@evil.com"}]}},
        },
    }
    ev = one(entry)
    assert ev["source_type"] == "gcp_audit"
    assert ev["category"] == "iam"
    assert ev["principal_user"] == "mallory@example.com"
    assert ev["src_ip"] == "203.0.113.7"
    assert ev["target_user"] == "user:eve@evil.com"
    assert ev["cloud_project"] == "prod-1"
    assert ev["event_time"] == 1795859998123456
    assert labels(ev)["iam_bindings_added"] == ["roles/owner|user:eve@evil.com"]
    rs = rules.RuleSet(rules.load_stream_rules())
    _, matched = rs.evaluate(ev)
    assert "gcp-iam-primitive-role-granted" in [r.id for r in matched]


def test_gcp_audit_permission_denied():
    entry = {
        "logName": "projects/prod-1/logs/cloudaudit.googleapis.com%2Fdata_access",
        "timestamp": "2026-11-28T09:59:58Z",
        "resource": {"type": "gcs_bucket", "labels": {"project_id": "prod-1", "bucket_name": "b"}},
        "protoPayload": {
            "serviceName": "storage.googleapis.com",
            "methodName": "storage.objects.get",
            "resourceName": "projects/_/buckets/b/objects/x",
            "status": {"code": 7, "message": "PERMISSION_DENIED"},
            "authenticationInfo": {"principalEmail": "svc@prod-1.iam.gserviceaccount.com"},
            "requestMetadata": {"callerIp": "10.2.3.4"},
        },
    }
    ev = one(entry)
    assert ev["category"] == "data_access"
    assert ev["outcome"] == "failure"
    assert ev["severity"] == "low"
    assert labels(ev)["status_code"] == 7


def test_gcp_vpc_flow():
    entry = {
        "logName": "projects/prod-1/logs/compute.googleapis.com%2Fvpc_flows",
        "timestamp": "2026-11-28T10:00:05Z",
        "resource": {"type": "gce_subnetwork", "labels": {"project_id": "prod-1", "location": "asia-east2-a"}},
        "jsonPayload": {
            "connection": {"src_ip": "10.0.0.5", "src_port": 51515, "dest_ip": "198.51.100.9", "dest_port": 443, "protocol": 6},
            "bytes_sent": "123456",
            "packets_sent": "100",
            "start_time": "2026-11-28T10:00:00.5Z",
            "src_instance": {"vm_name": "web-1"},
            "reporter": "SRC",
        },
    }
    ev = one(entry)
    assert ev["source_type"] == "gcp_vpc_flow"
    assert (ev["src_ip"], ev["dst_ip"], ev["dst_port"], ev["protocol"], ev["network_bytes"]) == ("10.0.0.5", "198.51.100.9", 443, "tcp", 123456)
    assert ev["host"] == "web-1"
    assert ev["event_time"] == 1795860000500000


def test_gcp_lb_armor_deny():
    entry = {
        "logName": "projects/prod-1/logs/requests",
        "timestamp": "2026-11-28T10:00:05Z",
        "resource": {"type": "http_load_balancer", "labels": {"project_id": "prod-1", "backend_service_name": "web"}},
        "httpRequest": {"requestMethod": "GET", "requestUrl": "https://shop.example.com/?id=1' OR 1=1", "status": 403, "remoteIp": "198.51.100.1", "userAgent": "sqlmap"},
        "jsonPayload": {"enforcedSecurityPolicy": {"name": "armor", "outcome": "DENY", "priority": 1000, "preconfiguredExprIds": ["owasp-crs-v030301-id942100-sqli"]}},
    }
    ev = one(entry)
    assert ev["source_type"] == "gcp_lb"
    assert ev["outcome"] == "failure"
    assert labels(ev)["armor_outcome"] == "DENY"


def test_cloudsql_auth_failure():
    entry = {
        "logName": "projects/prod-1/logs/cloudsql.googleapis.com%2Fpostgres.log",
        "timestamp": "2026-11-28T10:00:05Z",
        "resource": {"type": "cloudsql_database", "labels": {"project_id": "prod-1", "database_id": "prod-1:db"}},
        "textPayload": '2026-11-28 10:00:05 UTC:10.0.0.4(5432):admin@postgres:[123]:FATAL:  password authentication failed for user "admin"',
    }
    ev = one(entry)
    assert (ev["source_type"], ev["category"], ev["outcome"], ev["principal_user"]) == ("gcp_cloudsql", "authentication", "failure", "admin")


def test_paloalto_threat_csv():
    line = ('<14>Nov 28 10:00:00 PA-3220 1,2026/11/28 10:00:00,012801012345,THREAT,vulnerability,2561,2026/11/28 10:00:00,'
            '198.51.100.20,10.0.0.5,0.0.0.0,0.0.0.0,inbound-web,,,web-browsing,vsys1,untrust,trust,ethernet1/1,ethernet1/2,'
            'Log-Fwd,,12345,1,51515,443,0,0,0x0,tcp,reset-both,"/index.php?x=1",Apache Struts RCE(33520),code-execution,critical,client-to-server')
    ev = one(line, RECEIVED)
    assert ev["source_type"] == "paloalto"
    assert ev["category"] == "threat"
    assert ev["severity"] == "critical"
    assert (ev["src_ip"], ev["dst_ip"], ev["dst_port"], ev["action"], ev["outcome"]) == ("198.51.100.20", "10.0.0.5", 443, "reset-both", "failure")
    assert ev["source_name"] == "PA-3220"
    assert labels(ev)["threat_id"] == "Apache Struts RCE(33520)"


def test_paloalto_traffic_csv():
    line = ('1,2026/11/28 10:00:00,012801012345,TRAFFIC,end,2561,2026/11/28 10:00:00,10.0.0.5,8.8.8.8,0.0.0.0,0.0.0.0,'
            'allow-dns,corp\\alice,,dns,vsys1,trust,untrust,ethernet1/2,ethernet1/1,Log-Fwd,,999,1,53000,53,0,0,0x0,udp,allow,512,256,256')
    ev = one(line, RECEIVED)
    assert (ev["category"], ev["action"], ev["network_bytes"], ev["principal_user"]) == ("network", "allow", 512, "corp\\alice")


def test_cisco_asa_deny_and_auth():
    ev = one("<164>Nov 28 2026 10:00:00: %ASA-4-106023: Deny tcp src outside:203.0.113.5/51515 dst inside:10.0.0.5/22 by access-group \"outside_in\" [0x0, 0x0]", RECEIVED)
    assert (ev["source_type"], ev["action"], ev["src_ip"], ev["dst_port"], ev["outcome"]) == ("cisco_asa", "deny", "203.0.113.5", 22, "failure")
    ev = one("<166>Nov 28 10:00:00 asa01 : %ASA-6-113015: AAA user authentication Rejected : reason = AAA failure : server = 10.1.1.1 : user = admin : user IP = 198.51.100.7", RECEIVED)
    assert (ev["category"], ev["outcome"], ev["principal_user"], ev["src_ip"]) == ("authentication", "failure", "admin", "198.51.100.7")
    ev = one("<166>Nov 28 10:00:00 asa01 : %ASA-5-111008: User 'admin' executed the 'write memory' command.", RECEIVED)
    assert (ev["category"], ev["principal_user"], ev["action"]) == ("configuration", "admin", "write memory")


def test_cef():
    line = "<13>Nov 28 10:00:00 ips01 CEF:0|Acme|IPS|5.1|1001|SQL injection attempt|9|src=198.51.100.3 dst=10.0.0.8 spt=4444 dpt=80 act=blocked rt=1795860000000 msg=union select"
    ev = one(line, RECEIVED)
    assert (ev["source_type"], ev["severity"], ev["src_ip"], ev["dst_port"], ev["outcome"]) == ("cef", "critical", "198.51.100.3", 80, "failure")
    assert ev["event_time"] == 1795860000000000


def test_windows_winlogbeat_failed_logon():
    rec = {
        "@timestamp": "2026-11-28T10:00:00.000Z",
        "winlog": {"event_id": 4625, "channel": "Security", "computer_name": "DC01.corp.local",
                   "event_data": {"TargetUserName": "bob", "TargetDomainName": "CORP", "IpAddress": "10.0.0.66", "IpPort": "50123", "LogonType": "3", "Status": "0xc000006d"}},
    }
    ev = one(rec, RECEIVED)
    assert (ev["source_type"], ev["category"], ev["outcome"], ev["principal_user"], ev["src_ip"], ev["host"]) == (
        "windows", "authentication", "failure", "CORP\\bob", "10.0.0.66", "DC01.corp.local")


def test_windows_nxlog_group_add_matches_rule():
    rec = {"EventTime": "2026-11-28T10:00:00Z", "Hostname": "DC01", "EventID": 4728, "Channel": "Security",
           "SubjectUserName": "admin", "SubjectDomainName": "CORP", "TargetUserName": "Domain Admins", "TargetDomainName": "CORP", "MemberName": "CN=eve,OU=Users"}
    ev = one(rec, RECEIVED)
    assert (ev["action"], ev["principal_user"], ev["target_resource"], ev["target_user"]) == ("member_added_to_group", "CORP\\admin", "CORP\\Domain Admins", "CN=eve,OU=Users")
    _, matched = rules.RuleSet(rules.load_stream_rules()).evaluate(ev)
    assert "win-privileged-group-change" in [r.id for r in matched]


def test_defender_alert():
    alert = {
        "id": "da637", "title": "Suspicious PowerShell command line", "severity": "high", "status": "new",
        "createdDateTime": "2026-11-28T09:00:00Z", "serviceSource": "microsoftDefenderForEndpoint",
        "evidence": [
            {"@odata.type": "#microsoft.graph.security.deviceEvidence", "deviceDnsName": "ws-17.corp.local"},
            {"@odata.type": "#microsoft.graph.security.userEvidence", "userAccount": {"userPrincipalName": "bob@corp.com"}},
            {"@odata.type": "#microsoft.graph.security.ipEvidence", "ipAddress": "203.0.113.50"},
        ],
    }
    ev = one(alert, {"source": "defender"})
    assert (ev["source_type"], ev["severity"], ev["host"], ev["principal_user"], ev["src_ip"]) == ("defender", "high", "ws-17.corp.local", "bob@corp.com", "203.0.113.50")


def test_generic_syslog_and_unparsable_json():
    ev = one("<34>1 2026-11-28T10:00:00Z host1 sshd 123 - - Failed password for root from 1.2.3.4", RECEIVED)
    assert (ev["source_type"], ev["host"], ev["process"], ev["severity"]) == ("syslog", "host1", "sshd", "high")
    ev = one('{"foo": "bar"}', RECEIVED)
    assert ev["source_type"] == "json"


def test_event_shape_matches_bigquery_schema():
    schema_path = __import__("pathlib").Path(__file__).resolve().parents[2] / "modules/tenant/schemas/events.json"
    columns = {c["name"]: c for c in json.loads(schema_path.read_text())}
    ev = one("<14>Nov 28 10:00:00 PA-3220 1,2026/11/28 10:00:00,0128,TRAFFIC,end,2561,2026/11/28 10:00:00,10.0.0.5,8.8.8.8,,,r,,,dns,vsys1,t,u,e1,e2,L,,9,1,53000,53,0,0,0x0,udp,allow,512", RECEIVED)
    assert set(ev) <= set(columns)
    for name, col in columns.items():
        if col["mode"] == "REQUIRED":
            assert name in ev
    assert isinstance(ev["event_time"], int) and isinstance(ev["ingest_time"], int)
    json.loads(ev["raw"])  # JSON columns travel as JSON strings
