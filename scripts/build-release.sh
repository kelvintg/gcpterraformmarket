#!/usr/bin/env bash
# Build and publish a platform release (images + functions archive) with Cloud Build in the shared project.
# Usage: scripts/build-release.sh <release>     e.g. 2026.11.3
. "$(dirname "$0")/lib.sh"
load_platform

RELEASE="${1:?usage: $0 <release>}"
[[ "$RELEASE" =~ ^[0-9]{4}\.[0-9]{1,2}\.[0-9]+$ ]] || die "release must look like 2026.11.3"

for LOC in $REGISTRY_LOCATIONS; do
  REGISTRY="${LOC}-docker.pkg.dev/${SHARED_PROJECT}/${REGISTRY_REPO}"
  echo ">> Building release $RELEASE -> $REGISTRY"
  gcloud builds submit "$ROOT" \
    --project="$SHARED_PROJECT" \
    --config="$ROOT/cloudbuild/release-build.yaml" \
    --service-account="projects/${SHARED_PROJECT}/serviceAccounts/${RELEASE_BUILDER_SA}" \
    --substitutions="_RELEASE=${RELEASE},_REGISTRY=${REGISTRY},_RELEASE_BUCKET=${RELEASE_BUCKET}"
  # The functions archive is region-independent: build it once.
  break
done
echo ">> Release $RELEASE published. Roll out: set release_version = \"$RELEASE\" in tenants/<name>/terraform.tfvars and apply."
