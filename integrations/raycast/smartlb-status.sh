#!/usr/bin/env bash
# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title SmartLB Status
# @raycast.mode inline
# @raycast.refreshTime 10s
#
# Optional parameters:
# @raycast.packageName SmartLB
# @raycast.description Show active links, Call Shield state, and aggregate speed

set -euo pipefail

SMARTLBCTL="${SMARTLBCTL:-$(command -v smartlbctl || echo "$HOME/.local/share/smartlb/bin/smartlbctl")}"
if [ ! -x "$SMARTLBCTL" ]; then
  echo "smartlbctl not found"
  exit 0
fi

json_out="$("$SMARTLBCTL" status --json 2>/dev/null || true)"
if [ -z "$json_out" ]; then
  echo "SmartLB daemon offline"
  exit 0
fi

/usr/bin/python3 -c '
import json, sys
s = json.load(sys.stdin)
ifaces = s.get("ifaces", [])
healthy = [i for i in ifaces if i.get("eligible") and not i.get("quarantined")]
down = sum(float(i.get("down_mbps") or 0) for i in ifaces)
cs = "CS ON" if s.get("call_shield", {}).get("active") else "CS auto"
best_rpm = max((int(i.get("rpm") or 0) for i in healthy), default=0)
print(f"{len(healthy)} links · {down:.1f} Mbps · {best_rpm} RPM · {cs}")
' <<<"$json_out"
