#!/bin/sh
# Compatibility entry point; fixture implementation is native Rust/WebKit.
set -eu
cd "$(dirname "$0")/.."
exec cargo run --manifest-path rust/Cargo.toml --locked --features native-ui --bin smartlb-ui -- --self-test-portal-forms
