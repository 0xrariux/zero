#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
cd "$(dirname "$0")/.."
if test "${1:-}" = audit; then
    test "$#" -eq 2 || { echo "Use audit BOOT_DIRECTORY" >&2; exit 2; }
    exec python3 -B tools/system/receipt.py "$2"
fi
cargo build --locked --release --bin zero
python3 -B tools/system/lab.py "$@"
