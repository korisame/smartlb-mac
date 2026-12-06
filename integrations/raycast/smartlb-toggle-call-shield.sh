#!/usr/bin/env bash
# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Toggle Call Shield
# @raycast.mode compact
#
# Optional parameters:
# @raycast.packageName SmartLB
# @raycast.description Set SmartLB Call Shield mode (auto, on, or off)
# @raycast.argument1 { "type": "dropdown", "placeholder": "Mode", "data": [{"title": "Auto (Mic & App Detect)", "value": "auto"}, {"title": "Force On", "value": "on"}, {"title": "Off", "value": "off"}] }

set -euo pipefail

SMARTLBCTL="${SMARTLBCTL:-$(command -v smartlbctl || echo "$HOME/.local/share/smartlb/bin/smartlbctl")}"
mode="${1:-auto}"
"$SMARTLBCTL" call-shield "$mode"
