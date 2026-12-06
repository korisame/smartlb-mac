#!/usr/bin/env bash
# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Run SmartLB Aggregate Speedtest
# @raycast.mode fullOutput
#
# Optional parameters:
# @raycast.packageName SmartLB
# @raycast.description Benchmark each link individually and combined via local HTTPS streams

set -euo pipefail

SMARTLBCTL="${SMARTLBCTL:-$(command -v smartlbctl || echo "$HOME/.local/share/smartlb/bin/smartlbctl")}"
"$SMARTLBCTL" speedtest --markdown
