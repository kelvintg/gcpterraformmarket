#!/usr/bin/env bash
# Fire demo attack scenarios on cue (for live demos): builds the records with libs/socfirst_core/demo.py
# and publishes them to the tenant's raw-logs topic as the provisioner. Alerts appear in the portal
# within seconds (streaming rules) or at the next 5-minute run (correlation rules), and each new alert
# is triaged by Gemini about a minute later. Demo tenants only.
# Usage: scripts/demo-attack.sh <tenant> [scenario ...|all]      (no scenario = list them)
. "$(dirname "$0")/lib.sh"
TENANT="${1:?usage: $0 <tenant> [scenario ...|all]}"
shift
load_platform
if python3 -c '' 2>/dev/null; then PY=(python3); else PY=(py -3); fi
LIBS="$ROOT/libs"

if [[ $# -eq 0 ]]; then
  "${PY[@]}" -c "import sys; sys.path.insert(0, sys.argv[1]); from socfirst_core import demo; print('\n'.join(f'{k:<18} -> {v}' for k, v in sorted(demo.SCENARIO_RULES.items())))" "$LIBS"
  exit 0
fi

OUT="$(tenant_output "$TENANT")"
P="$(json_get "$OUT" "d['project_id']")"
grep -Eq "^ *enabled *= *true" <(sed -n '/^demo = {/,/^}/p' "$ROOT/tenants/$TENANT/terraform.tfvars") || die "$TENANT is not a demo tenant"
TOKEN="$(provisioner_token)"
[[ -n "$TOKEN" ]] || die "cannot impersonate $PROVISIONER_SA"

TOKEN="$TOKEN" "${PY[@]}" - "$LIBS" "$P" "$@" <<'PY'
import base64, json, os, random, sys, urllib.request
from datetime import datetime, timezone
sys.path.insert(0, sys.argv[1])
from socfirst_core import demo

project, names = sys.argv[2], sys.argv[3:]
if names == ["all"]:
    names = sorted(demo.SCENARIOS)
unknown = [n for n in names if n not in demo.SCENARIOS]
if unknown:
    sys.exit(f"unknown scenario(s): {', '.join(unknown)}; run without a scenario to list them")

url = f"https://pubsub.googleapis.com/v1/projects/{project}/topics/raw-logs:publish"
headers = {"Authorization": f"Bearer {os.environ['TOKEN']}", "Content-Type": "application/json"}
rng, now = random.Random(), datetime.now(timezone.utc)
for name in names:
    msgs = demo.scenario(name, now, rng)
    for i in range(0, len(msgs), 500):
        batch = [{"data": base64.b64encode(data).decode(), "attributes": attrs} for data, attrs in msgs[i:i + 500]]
        req = urllib.request.Request(url, data=json.dumps({"messages": batch}).encode(), headers=headers, method="POST")
        urllib.request.urlopen(req, timeout=60).read()
    print(f"{name:<18} {len(msgs):>4} records -> expect alert {demo.SCENARIO_RULES[name]}")
PY
