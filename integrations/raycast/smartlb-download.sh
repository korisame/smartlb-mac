#!/usr/bin/env bash
# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Download with SmartLB
# @raycast.mode compact
#
# Optional parameters:
# @raycast.packageName SmartLB
# @raycast.description Start a resumable parallel multi-link download in ~/Downloads
# @raycast.argument1 { "type": "text", "placeholder": "https://example.com/file.iso" }
# @raycast.argument2 { "type": "text", "placeholder": "Optional SHA-256", "optional": true }

set -euo pipefail

SMARTLB_DL="${SMARTLB_DL:-$(command -v smartlb-dl || echo "$HOME/.local/share/smartlb/bin/smartlb-dl")}"
url="${1:?Missing URL}"
sha="${2:-}"
clean_url="${url%%#*}"
fname="$(basename "${clean_url%%\?*}")"
[ -n "$fname" ] || fname="download.bin"
out="$HOME/Downloads/$fname"

args=("$url" --out "$out" --resumable --detach)
if [ -n "$sha" ]; then
  args+=(--sha256 "$sha")
fi

job_id="$("$SMARTLB_DL" -- "${args[@]}")"
echo "Queued job $job_id -> $out"
