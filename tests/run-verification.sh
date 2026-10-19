#!/bin/bash
# Runs without changing host network configuration or launching the menu app UI.
set -euo pipefail
task_root="$(cd "$(dirname "$0")/.." && pwd)"
task_build="$(mktemp -d -t smartlb-verification)"
trap 'rm -rf "$task_build"' EXIT
cd "$task_root"
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
cargo clippy --manifest-path rust/Cargo.toml --locked --all-targets -- -D warnings
cargo test --manifest-path rust/Cargo.toml --locked --all-targets
go test ./...
go test -race ./...
go vet ./...
go build ./cmd/...
swiftc -O menubar/*.swift -o "$task_build/SmartLB"
"$task_build/SmartLB" --self-test-network-decision
"$task_build/SmartLB" --self-test-login
"$task_build/SmartLB" --self-test-downloads
"$task_build/SmartLB" --self-test-heartbeat
"$task_build/SmartLB" --self-test-monitor-activity
bash tests/run-portal-coordinator-tests.sh
bash tests/run-portal-form-tests.sh
printf '%s\n' 'SmartLB verification: PASS (host network unchanged)'
