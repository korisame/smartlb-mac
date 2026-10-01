#!/bin/bash
set -euo pipefail
task_root="$(cd "$(dirname "$0")/.." && pwd)"
task_directory="$(mktemp -d -t smartlb-portal-coordinator)"
trap 'rm -rf "$task_directory"' EXIT
cd "$task_root"
go build -o "$task_directory/fixture-helper" ./tests/portalfixturehelper
swiftc -parse-as-library menubar/PortalAutoLogin.swift menubar/PortalFormScript.swift tests/portal-coordinator-tests.swift -framework AppKit -framework WebKit -framework Network -o "$task_directory/coordinator-tests"
"$task_directory/coordinator-tests" "$task_directory/fixture-helper" "$task_directory"
