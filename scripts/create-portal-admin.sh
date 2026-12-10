#!/usr/bin/env bash
# Create (or promote) the first SOC portal administrator of a tenant and print a one-time setup link.
# The admin opens the link, sets a password, signs in and enrols an authenticator app (TOTP).
# Further users are invited from the portal (Admin page).
# Usage: scripts/create-portal-admin.sh <tenant> <email>
. "$(dirname "$0")/lib.sh"
TENANT="${1:?usage: $0 <tenant> <email>}"
EMAIL="$(printf '%s' "${2:?usage: $0 <tenant> <email>}" | tr '[:upper:]' '[:lower:]')"
[[ "$EMAIL" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[a-z]{2,}$ ]] || die "invalid email"

OUT="$(tenant_output "$TENANT")"
PROJECT="$(json_get "$OUT" "d['project_id']")"
HOST="$(json_get "$OUT" "d['portal_hostname']")"
TOKEN="$(provisioner_token)"
API="https://identitytoolkit.googleapis.com/v1/projects/${PROJECT}"
call() { curl -fsS -X POST "$API/$1" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d "$2"; }

UID_="$(call "accounts:lookup" "{\"email\":[\"$EMAIL\"]}" | json_get "$(cat)" "d.get('users',[{}])[0].get('localId','')")"
if [[ -z "$UID_" ]]; then
  UID_="$(call "accounts" "{\"email\":\"$EMAIL\",\"emailVerified\":true}" | json_get "$(cat)" "d['localId']")"
  echo ">> Created user $EMAIL ($UID_)"
fi
CLAIMS="{\\\"soc_role\\\":\\\"admin\\\",\\\"soc_tenant\\\":\\\"$TENANT\\\"}"
call "accounts:update" "{\"localId\":\"$UID_\",\"customAttributes\":\"$CLAIMS\"}" >/dev/null
echo ">> $EMAIL is a portal administrator of tenant $TENANT"

FBLINK="$(call "accounts:sendOobCode" "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"$EMAIL\",\"returnOobLink\":true}" | json_get "$(cat)" "d['oobLink']")"
# Use the portal's own action page (the browser key only works on the portal origin).
CODE="$(sed -n 's/.*[?&]oobCode=\([^&]*\).*/\1/p' <<<"$FBLINK")"
LINK="https://$HOST/auth/action?mode=resetPassword&oobCode=$CODE"
cat <<EOF

One-time setup link for $EMAIL (valid ~1 hour, share only with that person):
$LINK

Then sign in at https://$HOST and enrol an authenticator app when prompted.
EOF
