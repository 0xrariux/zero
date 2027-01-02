#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
export LC_ALL=C
if [ "$#" -ne 1 ] || [ "${#1}" -ne 16 ]; then
    echo "Usage: sh scripts/copy.sh <8 bytes in lowercase hex>" >&2
    exit 1
fi
case $1 in
    *[!0-9a-f]*) echo "Expected lowercase hexadecimal digits" >&2; exit 1 ;;
esac
cargo build --locked --release --bin zero

# The source starts at 8. The grant starts at 32, so offset 56 selects [88,96).
pad=a5a5a5a5a5a5a5a5
block=$pad$pad$pad$pad
prefix=$pad$1$block$block$pad
before=$prefix$pad$block

try_copy() {
    width=$1 present=$2 expected=$3 bytes=$4 label=$5
    row=$(printf '%s\n' "$before 8 8 32 $width $present 56 8" |
        target/release/zero compose transfer copy_checked -- examples/regions/copy_checked.zero)
    if [ "$row" != "$expected $prefix$bytes$block" ]; then
        echo "Unexpected status or arena for $label" >&2
        exit 1
    fi
    # Show the eight destination bytes from the checked interpreter output.
    arena=${row#* }
    suffix=${arena#"$prefix"}
    printf '%-8s  %s  %s\n' "$label" "${row%% *}" "${suffix%"$block"}"
}

try_copy 64 1 1 "$1" '64 bytes'
try_copy 63 1 0 "$pad" '63 bytes'
try_copy 0  1 0 "$pad" '0 bytes'
try_copy 64 0 0 "$pad" 'absent'
