#!/bin/sh
# Compatibility entry point; the implementation and all verification are Rust.
set -eu
cd "$(dirname "$0")/.."
exec make verify
