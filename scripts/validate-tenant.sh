#!/usr/bin/env bash
# Post-provisioning checks for a SecurityOperationCenterFirst tenant. Exit code 0 only if every check passes.
# Usage: scripts/validate-tenant.sh <tenant>
. "$(dirname "$0")/lib.sh"
set +e
TENANT="${1:?usage: $0 <tenant>}"
load_platform
IMP="--impersonate-service-account=$PROVISIONER_SA"
OUT="$(tenant_output "$TENANT")"
g() { json_get "$OUT" "$1"; }
P="$(g "d['project_id']")"; R="$(g "d['region']")"; K="$(g "d['kms_key_id']")"; HOST="$(g "d['portal_hostname']")"
FAIL=0
check() { if [[ "$3" == "$2" ]]; then printf 'PASS  %-40s %s\n' "$1" "$3"; else printf 'FAIL  %-40s expected [%s] got [%s]\n' "$1" "$2" "$3"; FAIL=1; fi; }
check_set() { if [[ -n "$2" ]]; then printf 'PASS  %-40s %s\n' "$1" "$2"; else printf 'FAIL  %-40s expected a value\n' "$1"; FAIL=1; fi; }
gc() { gcloud "$@" "$IMP" --project "$P" 2>/dev/null; }
TOKEN="$(provisioner_token)"
rest() { curl -fsS -H "Authorization: Bearer $TOKEN" "$1" 2>/dev/null; }

echo "== Project and billing ($P)"
check "Project state"            "ACTIVE" "$(gc projects describe "$P" --format='value(lifecycleState)')"
check "Project folder"           "$TENANTS_FOLDER_ID" "$(gc projects describe "$P" --format='value(parent.id)')"
check "Billing enabled"          "True" "$(gc billing projects describe "$P" --format='value(billingEnabled)')"

echo "== Ingestion"
for t in raw-logs normalized-events alerts dead-letter; do
  check "Topic $t CMEK" "$K" "$(gc pubsub topics describe "$t" --format='value(kmsKeyName)')"
done
check "Archive subscription -> GCS" "$(g "d['raw_archive_bucket']")" "$(gc pubsub subscriptions describe raw-archive --format='value(cloudStorageConfig.bucket)')"
check "Events subscription -> BigQuery" "ACTIVE" "$(gc pubsub subscriptions describe events-to-bigquery --format='value(state)')"
check "Alerts subscription -> BigQuery" "ACTIVE" "$(gc pubsub subscriptions describe alerts-to-bigquery --format='value(state)')"
check "Archive bucket public access"   "enforced" "$(gc storage buckets describe "gs://$(g "d['raw_archive_bucket']")" --format='value(public_access_prevention)')"
check "Archive bucket CMEK"            "$K" "$(gc storage buckets describe "gs://$(g "d['raw_archive_bucket']")" --format='value(default_kms_key)')"

echo "== Backend"
for w in pipeline-normalizer pipeline-detector; do
  check "Worker pool $w ready" "CONDITION_SUCCEEDED" "$(rest "https://run.googleapis.com/v2/projects/$P/locations/$R/workerPools/$w" | json_get "$(cat)" "d['terminalCondition']['state']")"
done
for f in correlation-rules anomaly-scoring defender-pull alert-triage landing-loader; do
  check "Function $f" "ACTIVE" "$(gc functions describe "$f" --gen2 --region "$R" --format='value(state)')"
done
check "Scheduler correlation-rules" "ENABLED" "$(gc scheduler jobs describe correlation-rules --location "$R" --format='value(state)')"

echo "== Storage"
check "Firestore native" "FIRESTORE_NATIVE" "$(gc firestore databases describe --database='(default)' --format='value(type)')"
check "Firestore PITR"   "POINT_IN_TIME_RECOVERY_ENABLED" "$(gc firestore databases describe --database='(default)' --format='value(pointInTimeRecoveryEnablement)')"
check "BigQuery events table partitioned" "event_time" "$(rest "https://bigquery.googleapis.com/bigquery/v2/projects/$P/datasets/soc_events/tables/events" | json_get "$(cat)" "d['timePartitioning']['field']")"
check "BigQuery events table CMEK" "$K" "$(rest "https://bigquery.googleapis.com/bigquery/v2/projects/$P/datasets/soc_events/tables/events" | json_get "$(cat)" "d['encryptionConfiguration']['kmsKeyName'].split('/cryptoKeyVersions')[0]")"

echo "== AI/ML (Google models only)"
gemini() {
  local loc host; loc="$(g "d['gemini']['location']")"
  case "$loc" in global) host="aiplatform.googleapis.com" ;; us|eu) host="aiplatform.${loc}.rep.googleapis.com" ;; *) host="${loc}-aiplatform.googleapis.com" ;; esac
  curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    "https://${host}/v1/projects/${P}/locations/${loc}/publishers/google/models/$1:generateContent" \
    -d '{"contents":[{"role":"user","parts":[{"text":"Reply with OK"}]}],"generationConfig":{"maxOutputTokens":512}}'
}
check "Gemini $(g "d['gemini']['model']")"           "200" "$(gemini "$(g "d['gemini']['model']")")"
check "Gemini $(g "d['gemini']['reasoning_model']")" "200" "$(gemini "$(g "d['gemini']['reasoning_model']")")"
check_set "Vertex AI endpoint" "$(gc ai endpoints describe "$(g "d['vertex_endpoint_id']")" --region "$(g "d['vertex_location']")" --format='value(displayName)')"

echo "== Frontend and edge security"
check "TLS certificate"              "ACTIVE" "$(gc compute ssl-certificates describe "$(g "d['ssl_certificate']")" --global --format='value(managed.status)')"
check "Cloud Armor attached"         "$(g "d['armor_policy']")" "$(gc compute backend-services describe "$(g "d['backend_service']")" --global --format='value(securityPolicy.basename())')"
check "Portal /healthz via LB"       "200" "$(curl -s -o /dev/null -w '%{http_code}' "https://$HOST/healthz")"
check "Portal web app"               "200" "$(curl -s -o /dev/null -w '%{http_code}' "https://$HOST/")"
check "HTTP redirects to HTTPS"      "301" "$(curl -s -o /dev/null -w '%{http_code}' "http://$HOST/")"
check "API rejects anonymous calls"  "401" "$(curl -s -o /dev/null -w '%{http_code}' "https://$HOST/api/v1/alerts")"
check "WAF blocks SQL injection"     "403" "$(curl -s -o /dev/null -w '%{http_code}' "https://$HOST/login?id=1%27%20OR%20%271%27=%271")"
check "CSP header present"           "yes" "$(curl -sI "https://$HOST/" | grep -qi '^content-security-policy:.*frame-ancestors' && echo yes)"
check "Cloud Run has no public URL"  "True" "$(rest "https://run.googleapis.com/v2/projects/$P/locations/$R/services/soc-portal" | json_get "$(cat)" "d.get('defaultUriDisabled', False)")"

echo
if [[ $FAIL -eq 0 ]]; then echo "RESULT: tenant $TENANT PASSED all checks"; else echo "RESULT: tenant $TENANT FAILED - see FAIL lines"; fi
exit $FAIL
