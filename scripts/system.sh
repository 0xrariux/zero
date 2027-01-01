#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Build exactly once per run and exercise the same file with variable inputs.
set -eu
test "$(uname -sm)" = "Darwin arm64" || { echo "Use an Apple silicon Mac" >&2; exit 1; }
cargo build --locked --release --bin zero
export ZERO="$PWD/target/release/zero"
W=$(mktemp -d "target/system.XXXXXXXX")
echo "Evidence in $W"
sh examples/boot/build.sh "$W/image"
python3 -B examples/boot/run.py "$W/image" "$W/boots" eight
python3 -B tests/fixtures/boot/faults.py "$W/image" "$W/faults" "$ZERO"
echo "All linked instructions originate in Zero sources"
echo "Eight boots produced full serial lines and normal terminal states"
echo "Three scalar functions certified and eight result triples checked"
echo "The audit assumes the loader, AArch64, memory and PL011 behave as specified"
