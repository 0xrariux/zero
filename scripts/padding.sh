#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
cargo build --locked --release --bin zero
Z=target/release/zero
W=$(mktemp -d "target/padding.XXXXXXXX")
echo "Evidence in $W"
shasum -a 256 "$Z" > "$W/tool.sha256"
set -- examples/views/check_span.zero examples/rules/range_fits.zero
"$Z" inspect "$1" > "$W/layout.json"
sh scripts/audit-views.sh "$W/bare" "$@"
"$Z" compose emit macos "$W/obj" "$@" > "$W/emission.json"
rustc --edition 2024 -Dwarnings -O tests/fixtures/span.rs -Clink-arg="$W/obj/check_span.o" \
    -Clink-arg="$W/obj/range_fits.o" -o "$W/driver"
"$Z" compose audit macos "$W/obj" "$W/driver" "$@" > "$W/driver.json"
python3 -B tests/padding.py "$W" "$@"
shasum -a 256 -c "$W/tool.sha256"
