#!/usr/bin/env bash
# Bring a demo tenant up so every service runs end to end. Steps are idempotent: rerun any time,
# or start from a later step. Each step that changes infrastructure shows its plan and asks first.
#
# Usage: scripts/demo-up.sh <tenant> <release> [first-step]
#   1 bootstrap  platform IAM and budget follow tenants/platform.env (billing account)
#   2 release    build and publish <release> (images + functions archive), skipped if it exists
#   3 apply      apply the tenant: release_version = <release> and demo = { enabled = true } in its tfvars
#   4 backfill   publish 14 days of synthetic history (Cloud Scheduler job demo-backfill)
#   5 train      wait for 7+ days of history in BigQuery, then run ml-trainer (deploys the anomaly model)
#   6 status     scripts/demo-status.sh
. "$(dirname "$0")/lib.sh"
TENANT="${1:?usage: $0 <tenant> <release> [first-step]}"
RELEASE="${2:?usage: $0 <tenant> <release> [first-step]}"
FROM="${3:-1}"
load_platform
TFVARS="$ROOT/tenants/$TENANT/terraform.tfvars"
[[ -f "$TFVARS" ]] || die "tenants/$TENANT not found"
grep -Eq "^release_version *= *\"$RELEASE\"" "$TFVARS" || die "set release_version = \"$RELEASE\" in $TFVARS first"
grep -Eq "^ *enabled *= *true" <(sed -n '/^demo = {/,/^}/p' "$TFVARS") || die "set demo = { enabled = true } in $TFVARS first"

confirm() { read -r -p "$1 [y/N] " a; [[ "$a" =~ ^[Yy]$ ]] || die "stopped by user"; }
step() { [[ "$1" -ge "$FROM" ]]; }

if step 1; then
  echo "== 1/6 bootstrap"
  ( cd "$ROOT/bootstrap" && terraform init -input=false -upgrade=false >/dev/null && terraform plan -input=false -out=boot.tfplan )
  confirm "Apply this bootstrap plan?"
  ( cd "$ROOT/bootstrap" && terraform apply -input=false boot.tfplan && rm -f boot.tfplan )
fi

if step 2; then
  echo "== 2/6 release $RELEASE"
  if gcloud storage ls "gs://${RELEASE_BUCKET}/functions/soc-functions/${RELEASE}.zip" >/dev/null 2>&1; then
    echo "   release $RELEASE already published, skipping"
  else
    confirm "Build and publish release $RELEASE with Cloud Build?"
    bash "$ROOT/scripts/build-release.sh" "$RELEASE"
  fi
fi

if step 3; then
  echo "== 3/6 apply tenant $TENANT"
  bash "$ROOT/scripts/tenant-apply.sh" "$TENANT" plan
  confirm "Apply this plan to $TENANT?"
  bash "$ROOT/scripts/tenant-apply.sh" "$TENANT" apply
fi

OUT="$(tenant_output "$TENANT")"
P="$(json_get "$OUT" "d['project_id']")"
R="$(json_get "$OUT" "d['region']")"
EVENTS="$(json_get "$OUT" "d['bq_events_table']")"

if step 4; then
  echo "== 4/6 backfill 14 days of history (takes 2-4 minutes)"
  gcloud scheduler jobs run demo-backfill --location="$R" --project="$P" --impersonate-service-account="$PROVISIONER_SA"
fi

if step 5; then
  echo "== 5/6 anomaly model"
  TOKEN="$(provisioner_token)"
  for i in $(seq 1 30); do
    DAYS="$(curl -fsS -X POST "https://bigquery.googleapis.com/bigquery/v2/projects/${P}/queries" \
      -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
      -d "{\"useLegacySql\":false,\"location\":\"$R\",\"query\":\"SELECT COUNT(DISTINCT DATE(event_time)) FROM \`$EVENTS\` WHERE event_time > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 28 DAY)\"}" \
      | json_get "$(cat)" "d['rows'][0]['f'][0]['v']")"
    echo "   days of history in BigQuery: ${DAYS:-0}"
    [[ "${DAYS:-0}" -ge 7 ]] && break
    sleep 20
  done
  [[ "${DAYS:-0}" -ge 7 ]] || die "history not in BigQuery yet; rerun: $0 $TENANT $RELEASE 5"
  echo "   training and deploying (Vertex AI deployment takes 15-25 minutes)"
  gcloud run jobs execute ml-trainer --region="$R" --project="$P" --wait --impersonate-service-account="$PROVISIONER_SA"
fi

if step 6; then
  echo "== 6/6 status (alerts and Gemini triage appear within ~10 minutes of the first attack scenario)"
  bash "$ROOT/scripts/demo-status.sh" "$TENANT" || true
fi
