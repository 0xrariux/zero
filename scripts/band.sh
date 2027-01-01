#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
cargo build --locked --release --bin zero
Z=target/release/zero
W=$(mktemp -d "target/band.XXXXXXXX")
echo "Evidence in $W"
shasum -a 256 "$Z" > "$W/tool.sha256"
src=examples/regions/write_band.zero
sh scripts/audit-views.sh "$W/bare" "$src"
"$Z" compose emit macos "$W/obj" "$src" > "$W/objects.json"
rustc --edition 2024 -Dwarnings -O tests/fixtures/band.rs -Clink-arg="$W/obj/write_band.o" -o "$W/driver"
"$Z" compose audit macos "$W/obj" "$W/driver" "$src" > "$W/native.json"
python3 -B tests/band.py "$W" "$src"
shasum -a 256 -c "$W/tool.sha256"
