#!/bin/bash
set -euo pipefail
task_root="$(cd "$(dirname "$0")/.." && pwd)"
task_directory="$(mktemp -d -t smartlb-portal-fixtures)"
task_binary="$task_directory/portal-tests"
trap 'rm -rf "$task_directory"' EXIT
swiftc -parse-as-library "$task_root/menubar/PortalFormScript.swift" "$task_root/tests/portal-form-tests.swift" -framework AppKit -framework WebKit -o "$task_binary"
"$task_binary"
