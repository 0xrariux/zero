#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
cd "$(dirname "$0")/.."
cargo build --locked --release
case "${1:-all}" in
    all) python3 -B tests/replacement.py ;;
    *[!a-zA-Z0-9_]*) echo "Expected a service name" >&2; exit 2 ;;
    *) python3 -B "tests/service_$1.py" ;;
esac
