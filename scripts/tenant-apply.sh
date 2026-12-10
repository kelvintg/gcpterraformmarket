#!/usr/bin/env bash
# Plan or apply one tenant locally as the provisioner service account (the same identity CI uses).
# Usage: scripts/tenant-apply.sh <tenant> plan|apply
. "$(dirname "$0")/lib.sh"
TENANT="${1:?usage: $0 <tenant> plan|apply}"
ACTION="${2:-plan}"
use_provisioner
cd "$ROOT/tenants/$TENANT" || die "tenants/$TENANT not found"

terraform init -input=false -upgrade=false
case "$ACTION" in
  plan)  terraform plan -input=false -out=tenant.tfplan ;;
  apply)
    [[ -f tenant.tfplan ]] || terraform plan -input=false -out=tenant.tfplan
    terraform apply -input=false tenant.tfplan
    rm -f tenant.tfplan
    terraform output -json tenant > "/tmp/${TENANT}-outputs.json" 2>/dev/null || true
    gcloud storage cp "/tmp/${TENANT}-outputs.json" "gs://${RECORDS_BUCKET}/${TENANT}/$(date -u +%Y%m%dT%H%M%SZ)-outputs.json" \
      --impersonate-service-account="$PROVISIONER_SA" >/dev/null 2>&1 || true
    terraform output -json tenant | json_get "$(cat)" "'Portal: ' + d['portal_url']"
    ;;
  *) die "action must be plan or apply" ;;
esac
