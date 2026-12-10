#!/usr/bin/env bash
# End-to-end smoke test of one tenant: publishes a handful of clearly labelled synthetic records
# (one per source type) to raw-logs, then waits until they are normalized into BigQuery and the
# expected streaming alerts exist in Firestore. Synthetic principals use the reserved .invalid domain.
# Usage: scripts/smoke-test.sh <tenant>
. "$(dirname "$0")/lib.sh"
TENANT="${1:?usage: $0 <tenant>}"
load_platform
OUT="$(tenant_output "$TENANT")"
P="$(json_get "$OUT" "d['project_id']")"
TABLE="$(json_get "$OUT" "d['bq_events_table']")"
TOKEN="$(provisioner_token)"
RUN="smoke$(date -u +%s)"
NOW="$(date -u +%Y-%m-%dT%H:%M:%S.000Z)"
# Alerts are matched from 2 minutes earlier: the workstation clock may run ahead of Google's.
SINCE="$(date -u -d '-2 minutes' +%Y-%m-%dT%H:%M:%S.000Z 2>/dev/null || date -u -v-2M +%Y-%m-%dT%H:%M:%S.000Z)"
TOPIC_URL="https://pubsub.googleapis.com/v1/projects/${P}/topics/raw-logs:publish"

b64() { printf '%s' "$1" | base64 | tr -d '\n'; }
publish() { # publish <data> <attributes-json>
  curl -fsS -X POST "$TOPIC_URL" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d "{\"messages\":[{\"data\":\"$(b64 "$1")\",\"attributes\":$2}]}" >/dev/null
}
COLL="{\"source\":\"collector\",\"transport\":\"smoke\",\"peer\":\"192.0.2.10\",\"received_at\":\"$NOW\",\"collector_id\":\"$RUN\"}"

echo ">> Publishing synthetic records ($RUN)"
publish "{\"logName\":\"projects/socfirst-smoke/logs/cloudaudit.googleapis.com%2Factivity\",\"timestamp\":\"$NOW\",\"insertId\":\"$RUN\",\"resource\":{\"type\":\"project\",\"labels\":{\"project_id\":\"socfirst-smoke\"}},\"protoPayload\":{\"serviceName\":\"iam.googleapis.com\",\"methodName\":\"google.iam.admin.v1.CreateServiceAccountKey\",\"resourceName\":\"projects/-/serviceAccounts/$RUN@socfirst-smoke.iam.gserviceaccount.com\",\"authenticationInfo\":{\"principalEmail\":\"$RUN@socfirst.invalid\"},\"requestMetadata\":{\"callerIp\":\"192.0.2.10\"}}}" '{}'
publish "<14>$(date -u '+%b %d %H:%M:%S') smoke-fw 1,$(date -u +%Y/%m/%d\ %H:%M:%S),SMOKE001,THREAT,vulnerability,2561,$(date -u +%Y/%m/%d\ %H:%M:%S),192.0.2.20,198.51.100.30,,,smoke,,,web-browsing,vsys1,untrust,trust,e1,e2,L,,1,1,40000,443,0,0,0x0,tcp,reset-both,\"/smoke\",SOCFirst smoke test($RUN),code-execution,critical,client-to-server" "$COLL"
publish "<166>$(date -u '+%b %d %H:%M:%S') smoke-asa : %ASA-6-113015: AAA user authentication Rejected : reason = AAA failure : server = 192.0.2.1 : user = $RUN : user IP = 192.0.2.30" "$COLL"
publish "{\"@timestamp\":\"$NOW\",\"winlog\":{\"event_id\":1102,\"channel\":\"Security\",\"computer_name\":\"$RUN-dc.socfirst.invalid\",\"event_data\":{\"SubjectUserName\":\"$RUN\",\"SubjectDomainName\":\"SMOKE\"}}}" "$COLL"
publish "{\"id\":\"$RUN\",\"title\":\"SOCFirst smoke test alert\",\"severity\":\"medium\",\"status\":\"new\",\"createdDateTime\":\"$NOW\",\"lastUpdateDateTime\":\"$NOW\",\"serviceSource\":\"smokeTest\",\"evidence\":[]}" '{"source":"defender"}'

echo ">> Waiting for the records in BigQuery (up to 5 minutes)"
for i in $(seq 1 30); do
  N="$(curl -fsS -X POST "https://bigquery.googleapis.com/bigquery/v2/projects/${P}/queries" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json"       -d "{\"useLegacySql\":false,\"timeoutMs\":30000,\"query\":\"SELECT COUNT(*) FROM \`$TABLE\` WHERE event_time > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) AND CONTAINS_SUBSTR(TO_JSON_STRING(raw), '$RUN')\"}"       | json_get "$(cat)" "d['rows'][0]['f'][0]['v']")"
  [[ "${N:-0}" -ge 5 ]] && break
  sleep 10
done
echo "   events in BigQuery: ${N:-0}/5"

echo ">> Waiting for streaming alerts in Firestore"
FS="https://firestore.googleapis.com/v1/projects/${P}/databases/(default)/documents:runQuery"
Q="{\"structuredQuery\":{\"from\":[{\"collectionId\":\"alerts\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"created_at\"},\"op\":\"GREATER_THAN\",\"value\":{\"timestampValue\":\"$SINCE\"}}},\"limit\":50}}"
for i in $(seq 1 18); do
  RULES="$(curl -fsS -X POST "$FS" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d "$Q" | json_get "$(cat)" "' '.join(sorted({r['document']['fields']['rule_id']['stringValue'] for r in d if 'document' in r}))")"
  [[ $(wc -w <<<"$RULES") -ge 4 ]] && break
  sleep 10
done
echo "   alerts created by rules: ${RULES:-none}"

PASS=1
[[ "${N:-0}" -ge 5 ]] || PASS=0
for r in gcp-sa-key-created paloalto-threat-high win-audit-log-cleared defender-alert; do
  grep -qw "$r" <<<"$RULES" || { echo "   missing alert for $r"; PASS=0; }
done
[[ $PASS -eq 1 ]] && echo "RESULT: smoke test PASSED ($RUN). Close the smoke-test alerts in the portal (disposition: benign true positive)." || { echo "RESULT: smoke test FAILED ($RUN)"; exit 1; }
