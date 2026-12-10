#!/usr/bin/env bash
# Point Identity Platform email action links (password reset / invitation, email verification) at the
# portal's own handler https://<portal>/auth/action. The Terraform provider does not expose this
# setting; the call is idempotent and runs after every tenant apply.
# Usage: scripts/configure-auth-email.sh <tenant>
. "$(dirname "$0")/lib.sh"
TENANT="${1:?usage: $0 <tenant>}"
OUT="$(tenant_output "$TENANT")"
P="$(json_get "$OUT" "d['project_id']")"
HOST="$(json_get "$OUT" "d['portal_hostname']")"
TOKEN="$(provisioner_token)"

curl -fsS -X PATCH \
  "https://identitytoolkit.googleapis.com/admin/v2/projects/${P}/config?updateMask=notification.sendEmail.callbackUri" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -H "X-Goog-User-Project: $P" \
  -d "{\"notification\":{\"sendEmail\":{\"callbackUri\":\"https://${HOST}/auth/action\"}}}" >/dev/null
echo ">> Email action links for $TENANT now open https://${HOST}/auth/action"
