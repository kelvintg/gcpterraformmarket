#!/usr/bin/env bash
# One-time seed for the SecurityOperationCenterFirst platform. Run once, as an Organization Admin
# with Billing Account User on the platform billing account, BEFORE `terraform apply` in bootstrap/.
#
# Creates only what Terraform itself needs to start:
#   - the automation project (Terraform quota project and CI identity home)
#   - the Terraform state bucket (versioned, uniform access, public access prevention)
# Then writes bootstrap/seed.auto.tfvars and bootstrap/backend.tf so Terraform adopts both.
#
# Usage: ORG_ID=866591887865 BILLING_ACCOUNT=01F47C-B4DB00-D36DED REGION=asia-east2 bootstrap/seed.sh
set -euo pipefail

ORG_ID="${ORG_ID:?set ORG_ID}"
BILLING_ACCOUNT="${BILLING_ACCOUNT:?set BILLING_ACCOUNT}"
REGION="${REGION:-asia-east2}"
PREFIX="${PREFIX:-socf}"
HERE="$(cd "$(dirname "$0")" && pwd)"
SEED_VARS="$HERE/seed.auto.tfvars"

# The random suffix keeps globally unique project/bucket names stable across re-runs: it is
# persisted before anything is created, so an interrupted run resumes with the same names.
if [[ -f "$SEED_VARS" ]]; then
  SUFFIX="$(grep -E '^suffix' "$SEED_VARS" | cut -d'"' -f2)"
else
  SUFFIX="${SUFFIX:-$(od -An -N2 -tx1 /dev/urandom | tr -d ' \n')}"
fi
AUTOMATION="${PREFIX}-automation-${SUFFIX}"
STATE_BUCKET="${PREFIX}-tfstate-${SUFFIX}"

write_seed_vars() {
  cat > "$SEED_VARS" <<EOF
# Written by bootstrap/seed.sh - do not edit by hand.
org_id             = "$ORG_ID"
billing_account    = "$BILLING_ACCOUNT"
region             = "$REGION"
prefix             = "$PREFIX"
suffix             = "$SUFFIX"
automation_project = "$AUTOMATION"
state_bucket       = "$STATE_BUCKET"
EOF
}
write_seed_vars

echo ">> Automation project: $AUTOMATION   State bucket: gs://$STATE_BUCKET   Region: $REGION"

if ! gcloud projects describe "$AUTOMATION" >/dev/null 2>&1; then
  gcloud projects create "$AUTOMATION" --organization="$ORG_ID" --name="SOCFirst automation" \
    --labels=product=securityoperationcenterfirst,managed-by=terraform,env=platform
fi
gcloud billing projects link "$AUTOMATION" --billing-account="$BILLING_ACCOUNT" >/dev/null

# APIs Terraform calls with the automation project as quota project (client-based APIs),
# plus what the CI identity needs to run there.
# (The Service Usage API accepts at most 20 services per call.)
gcloud services enable --project="$AUTOMATION" \
  cloudresourcemanager.googleapis.com cloudbilling.googleapis.com billingbudgets.googleapis.com \
  serviceusage.googleapis.com iam.googleapis.com iamcredentials.googleapis.com sts.googleapis.com \
  orgpolicy.googleapis.com storage.googleapis.com cloudbuild.googleapis.com logging.googleapis.com \
  monitoring.googleapis.com firebase.googleapis.com identitytoolkit.googleapis.com apikeys.googleapis.com
gcloud services enable --project="$AUTOMATION" \
  firebaserules.googleapis.com cloudkms.googleapis.com secretmanager.googleapis.com pubsub.googleapis.com \
  bigquery.googleapis.com run.googleapis.com cloudfunctions.googleapis.com eventarc.googleapis.com \
  cloudscheduler.googleapis.com aiplatform.googleapis.com firestore.googleapis.com compute.googleapis.com \
  artifactregistry.googleapis.com dns.googleapis.com

if ! gcloud storage buckets describe "gs://$STATE_BUCKET" >/dev/null 2>&1; then
  gcloud storage buckets create "gs://$STATE_BUCKET" --project="$AUTOMATION" --location="$REGION" \
    --uniform-bucket-level-access --public-access-prevention
fi
gcloud storage buckets update "gs://$STATE_BUCKET" --versioning >/dev/null

# Local Terraform runs bill client-based API quota to the automation project.
gcloud auth application-default set-quota-project "$AUTOMATION"

write_seed_vars

cat > "$HERE/backend.tf" <<EOF
# Written by bootstrap/seed.sh.
terraform {
  backend "gcs" {
    bucket = "$STATE_BUCKET"
    prefix = "bootstrap"
  }
}
EOF

echo ">> Seed complete. Next: cd bootstrap && terraform init && terraform apply"
