#!/usr/bin/env bash
# Create the Terraform configuration for a new SecurityOperationCenterFirst tenant.
# Usage: scripts/new-tenant.sh <tenant-name> "<Customer display name>" <marketplace-order-id|direct> <region> <release>
. "$(dirname "$0")/lib.sh"
load_platform

[[ $# -eq 5 ]] || die "usage: $0 <tenant-name> \"<Customer display name>\" <order-id|direct> <region> <release>"
TENANT="$1"; DISPLAY_NAME="$2"; ORDER_ID="$3"; REGION="$4"; RELEASE="$5"
TEMPLATE="$ROOT/tenants/_template"
DEST="$ROOT/tenants/$TENANT"

[[ "$TENANT" =~ ^[a-z][a-z0-9-]{1,14}[a-z0-9]$ ]] || die "tenant name must be 3-16 chars: lowercase letters, digits, hyphens; start with a letter"
[[ "$REGION" =~ ^[a-z]+(-[a-z]+)+[0-9]+$ ]] || die "region '$REGION' is not a Google Cloud region name"
[[ "$ORDER_ID" =~ ^[a-z0-9_-]{1,63}$ ]] || die "order ID must be 1-63 lowercase letters, digits, hyphens or underscores"
[[ "$DISPLAY_NAME" =~ ^[A-Za-z0-9\ .,\&\(\)\'-]{2,80}$ ]] || die "display name contains unsupported characters"
[[ "$RELEASE" =~ ^[0-9]{4}\.[0-9]{1,2}\.[0-9]+$ ]] || die "release must look like 2026.11.3"
[[ -e "$DEST" ]] && die "$DEST already exists"

if command -v gcloud >/dev/null 2>&1; then
  # Only conclusive when the listing works (it needs a project with the Run API enabled).
  REGIONS="$(gcloud run regions list --project "$AUTOMATION_PROJECT" --format='value(locationId)' 2>/dev/null || true)"
  if [[ -n "$REGIONS" ]] && ! grep -qx "$REGION" <<<"$REGIONS"; then
    die "Cloud Run is not available in $REGION"
  fi
fi

escape() { printf '%s' "$1" | sed -e 's/[\/&]/\\&/g'; }
mkdir -p "$DEST"
for f in main.tf backend.tf terraform.tfvars; do
  sed -e "s/__TENANT__/$(escape "$TENANT")/g" \
      -e "s/__DISPLAY_NAME__/$(escape "$DISPLAY_NAME")/g" \
      -e "s/__ORDER_ID__/$(escape "$ORDER_ID")/g" \
      -e "s/__REGION__/$(escape "$REGION")/g" \
      -e "s/__RELEASE__/$(escape "$RELEASE")/g" \
      -e "s/__BILLING_ACCOUNT__/$(escape "$BILLING_ACCOUNT")/g" \
      -e "s/__TENANTS_FOLDER_ID__/$(escape "$TENANTS_FOLDER_ID")/g" \
      -e "s/__SHARED_PROJECT__/$(escape "$SHARED_PROJECT")/g" \
      -e "s/__RELEASE_BUCKET__/$(escape "$RELEASE_BUCKET")/g" \
      -e "s/__STATE_BUCKET__/$(escape "$STATE_BUCKET")/g" \
      "$TEMPLATE/$f" > "$DEST/$f"
done

cat <<EOF
Created tenants/$TENANT
  Project ID : customer-${TENANT}-prod (set project_id in terraform.tfvars if that ID is taken)
  Region     : $REGION
  Release    : $RELEASE
Next:
  1. Review tenants/$TENANT/terraform.tfvars (alert_emails, budget, business_timezone, data sources)
  2. scripts/tenant-apply.sh $TENANT plan    then    scripts/tenant-apply.sh $TENANT apply
  3. scripts/create-portal-admin.sh $TENANT <admin-email>
  4. scripts/validate-tenant.sh $TENANT
EOF
