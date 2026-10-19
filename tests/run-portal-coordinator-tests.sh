#!/bin/sh
# Compatibility entry point; coordinator and authenticated SOCKS fixture are Rust.
set -eu
cd "$(dirname "$0")/.."
exec cargo run --manifest-path rust/Cargo.toml --locked --features native-ui --bin smartlb-ui -- --self-test-portal-coordinator
