#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Link any closed graph for inspection, with no target runtime or entry point.
set -eu
W=$1
shift
mkdir "$W"
Z=target/release/zero
host=$(rustc -vV | sed -n 's/^host: //p')
lld="$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld"
"$Z" rule-hash > "$W/rules.sha256"
"$Z" compose check "$@" > "$W/typed.json"
"$Z" compose emit bare "$W/obj" "$@" > "$W/emission.json"
"$Z" compose audit-objects bare "$W/obj" "$@" > "$W/objects.json"
"$lld" -flavor gnu -m aarch64elf -T examples/views/library.ld --entry=0 \
    --no-undefined --fatal-warnings --no-relax --build-id=none -Map="$W/image.map" \
    "$W"/obj/*.o -o "$W/image.elf"
chmod 644 "$W/image.elf"
"$Z" compose audit bare "$W/obj" "$W/image.elf" "$@" > "$W/audit.json"
echo "Verified closed ELF graph in $W"
