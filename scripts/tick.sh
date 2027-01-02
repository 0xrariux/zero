#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
cd "$(dirname "$0")/.."
cargo build --locked --release --bin zero
case "${1:-demo}" in
    audit)
        if test "$#" -eq 1; then
            dir=$(mktemp -d target/audit-tick.XXXXXXXX)/build
            target/release/zero system build systems/tick_alert.json "$dir" > /dev/null
        else
            dir=$2
        fi
        echo "Reopening $dir/image.elf" >&2
        target/release/zero system audit systems/tick_alert.json "$dir"
        ;;
    demo|test|custom) python3 -B tests/tick_alert.py "${1:-demo}" ;;
    *) echo "Use demo, audit [BUILD_DIR], test or custom" >&2; exit 2 ;;
esac
