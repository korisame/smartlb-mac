#!/usr/bin/env bash
# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Set Current Wi-Fi Profile
# @raycast.mode compact
#
# Optional parameters:
# @raycast.packageName SmartLB
# @raycast.description Apply home, office, travel, or roaming preset to the active Wi-Fi SSID
# @raycast.argument1 { "type": "dropdown", "placeholder": "Preset", "data": [{"title": "Home", "value": "home"}, {"title": "Office", "value": "office"}, {"title": "Travel", "value": "travel"}, {"title": "Roaming", "value": "roaming"}] }

set -euo pipefail

SMARTLBCTL="${SMARTLBCTL:-$(command -v smartlbctl || echo "$HOME/.local/share/smartlb/bin/smartlbctl")}"
preset="${1:?Missing preset}"

ssid="$(
  "$SMARTLBCTL" status --json | /usr/bin/python3 -c '
import json, sys
s = json.load(sys.stdin)
print(s.get("ssid") or "")
'
)"
if [ -z "$ssid" ]; then
  echo "Not currently associated with a Wi-Fi SSID"
  exit 1
fi

"$SMARTLBCTL" profiles set "$ssid" --preset "$preset"
