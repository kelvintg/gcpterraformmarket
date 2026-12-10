#!/usr/bin/env bash
# Is every service of a demo tenant working? Read-only: reports ingestion, detections, Gemini triage,
# the anomaly model and the demo generator, and ends with PASS or what is missing.
# Usage: scripts/demo-status.sh <tenant>
. "$(dirname "$0")/lib.sh"
TENANT="${1:?usage: $0 <tenant>}"
load_platform
OUT="$(tenant_output "$TENANT")"
P="$(json_get "$OUT" "d['project_id']")"
R="$(json_get "$OUT" "d['region']")"
EVENTS="$(json_get "$OUT" "d['bq_events_table']")"
VLOC="$(json_get "$OUT" "d['vertex_location']")"
EP="$(json_get "$OUT" "d['vertex_endpoint_id']")"
PORTAL="$(json_get "$OUT" "d['portal_url']")"
TOKEN="$(provisioner_token)"
[[ -n "$TOKEN" ]] || die "cannot impersonate $PROVISIONER_SA"
AUTH=(-H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json")
FAIL=0

if python3 -c '' 2>/dev/null; then PY=(python3); else PY=(py -3); fi
bq() { # bq '<sql>' -> rows as "v1|v2" lines
  local body
  body="$("${PY[@]}" -c 'import json,sys; print(json.dumps({"query": sys.argv[1], "useLegacySql": False, "timeoutMs": 60000, "location": sys.argv[2]}))' "$1" "$R")"
  curl -fsS -X POST "https://bigquery.googleapis.com/bigquery/v2/projects/${P}/queries" "${AUTH[@]}" -d "$body" \
    | json_get "$(cat)" "'\n'.join('|'.join(str(c.get('v')) for c in r['f']) for r in d.get('rows', []))"
}
ok()   { printf '  PASS  %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; FAIL=1; }

echo "== $TENANT ($P, $R)   portal: $PORTAL"

echo "-- Ingestion: events in the last hour by source"
ROWS="$(bq "SELECT source_type, COUNT(*) FROM \`$EVENTS\` WHERE event_time > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) GROUP BY 1 ORDER BY 2 DESC")"
echo "$ROWS" | sed 's/^/     /'
N_SRC="$(grep -c '|' <<<"$ROWS" || true)"
[[ "$N_SRC" -ge 6 ]] && ok "$N_SRC source types flowing" || bad "only $N_SRC source types in the last hour (expect 7: is demo-traffic running?)"

echo "-- History for the anomaly model (last 28 days)"
DAYS="$(bq "SELECT COUNT(DISTINCT DATE(event_time)) FROM \`$EVENTS\` WHERE event_time > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 28 DAY)")"
[[ "${DAYS:-0}" -ge 7 ]] && ok "$DAYS days of history" || bad "${DAYS:-0} days of history (need 7: run the demo-backfill job)"

echo "-- Detections and Gemini triage (alerts created in the last 24 hours)"
SINCE="$(date -u -d '-24 hours' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-24H +%Y-%m-%dT%H:%M:%SZ)"
Q="{\"structuredQuery\":{\"from\":[{\"collectionId\":\"alerts\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"created_at\"},\"op\":\"GREATER_THAN\",\"value\":{\"timestampValue\":\"$SINCE\"}}},\"limit\":500}}"
ALERTS="$(curl -fsS -X POST "https://firestore.googleapis.com/v1/projects/${P}/databases/(default)/documents:runQuery" "${AUTH[@]}" -d "$Q")"
json_get "$ALERTS" "'\n'.join(sorted('     %-34s triage=%s %s' % (k[0], k[1], c) for k, c in __import__('collections').Counter((x['document']['fields'].get('rule_id', {}).get('stringValue', '?'), x['document']['fields'].get('triage', {}).get('mapValue', {}).get('fields', {}).get('status', {}).get('stringValue', 'none')) for x in d if 'document' in x).items()))"
TOTAL="$(json_get "$ALERTS" "sum(1 for x in d if 'document' in x)")"
DONE="$(json_get "$ALERTS" "sum(1 for x in d if 'document' in x and x['document']['fields'].get('triage', {}).get('mapValue', {}).get('fields', {}).get('status', {}).get('stringValue') == 'done')")"
FAILED="$(json_get "$ALERTS" "sum(1 for x in d if 'document' in x and x['document']['fields'].get('triage', {}).get('mapValue', {}).get('fields', {}).get('status', {}).get('stringValue') == 'failed')")"
[[ "${TOTAL:-0}" -gt 0 ]] && ok "$TOTAL alerts in 24h" || bad "no alerts in 24h"
[[ "${DONE:-0}" -gt 0 ]] && ok "Gemini triaged $DONE of $TOTAL" || bad "no alert triaged by Gemini yet"
[[ "${FAILED:-0}" -eq 0 ]] || bad "$FAILED triage failures (see alert-triage logs)"

echo "-- Anomaly model (Vertex AI endpoint $EP in $VLOC)"
DEPLOYED="$(curl -fsS "https://${VLOC}-aiplatform.googleapis.com/v1/projects/${P}/locations/${VLOC}/endpoints/${EP}" "${AUTH[@]}" \
  | json_get "$(cat)" "', '.join(m.get('displayName', m['id']) for m in d.get('deployedModels', []))")"
[[ -n "$DEPLOYED" ]] && ok "deployed: $DEPLOYED" || bad "no model deployed (run ml-trainer after the backfill)"

echo "-- Demo generator (last 30 minutes)"
TICKS="$(gcloud logging read 'jsonPayload.event="demo_tick"' --project "$P" --freshness=30m --limit=20 \
  --format='value(timestamp,jsonPayload.records,jsonPayload.scenario)' --impersonate-service-account="$PROVISIONER_SA" 2>/dev/null)"
echo "$TICKS" | head -6 | sed 's/^/     /'
[[ -n "$TICKS" ]] && ok "$(wc -l <<<"$TICKS") runs" || bad "no demo_tick runs in 30 minutes"

echo
[[ $FAIL -eq 0 ]] && echo "RESULT: every service is working" || { echo "RESULT: see FAIL lines above"; exit 1; }
