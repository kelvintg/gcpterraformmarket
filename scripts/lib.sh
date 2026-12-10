#!/usr/bin/env bash
# Shared helpers for the scripts in this folder. Source it: . "$(dirname "$0")/lib.sh"
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLATFORM_ENV="$ROOT/tenants/platform.env"

die() { echo "ERROR: $*" >&2; exit 1; }

# Git Bash on Windows: "python3" is usually the Microsoft Store alias, which breaks gcloud and bq.
# Point the Cloud SDK at its bundled interpreter when nothing else is configured.
if [[ -z "${CLOUDSDK_PYTHON:-}" && "$(uname -s)" == MINGW* ]]; then
  for _py in "/c/Program Files (x86)/Google/Cloud SDK/google-cloud-sdk/platform/bundledpython/python.exe" \
             "/c/Program Files/Google/Cloud SDK/google-cloud-sdk/platform/bundledpython/python.exe" \
             "$HOME/AppData/Local/Google/Cloud SDK/google-cloud-sdk/platform/bundledpython/python.exe"; do
    [[ -x "$_py" ]] && { export CLOUDSDK_PYTHON="$_py"; break; }
  done
fi

load_platform() {
  [[ -f "$PLATFORM_ENV" ]] || die "tenants/platform.env missing: run scripts/platform-env.sh after the bootstrap apply"
  # shellcheck disable=SC1090
  . "$PLATFORM_ENV"
}

# Terraform and gcloud calls on tenants run as the provisioner service account (no personal rights).
use_provisioner() {
  load_platform
  export GOOGLE_IMPERSONATE_SERVICE_ACCOUNT="$PROVISIONER_SA"
}

provisioner_token() {
  load_platform
  gcloud auth print-access-token --impersonate-service-account="$PROVISIONER_SA" 2>/dev/null
}

tenant_output() { # tenant_output <tenant>  -> JSON of the "tenant" output
  local t="$1"
  ( cd "$ROOT/tenants/$t" && terraform output -json tenant )
}

# The JSON goes through stdin, not argv: API responses (e.g. Firestore alerts with Gemini triage text)
# easily exceed the command-line length limit, which is only ~32 KB on Windows.
if python3 -c '' 2>/dev/null; then _JSON_PY=(python3); else _JSON_PY=(py -3); fi
json_get() { # json_get '<json>' '<python expression on d>'
  printf '%s' "$1" | "${_JSON_PY[@]}" -c "import json,sys; d=json.load(sys.stdin); print($2)"
}
