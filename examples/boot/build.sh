#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Build one ELF. Both the verifier and the evidence collector run on the host.
set -eu
Z=${ZERO:-"$PWD/target/release/zero"}
LLD="$(rustc --print sysroot)/lib/rustlib/aarch64-apple-darwin/bin/rust-lld"
S=examples/rules
B=examples/boot
mkdir "$1"
W=$(cd "$1" && pwd)
set -- "$B/start.zero" "$S/range_fits.zero" "$S/tile_changed.zero" "$S/sample_event.zero"
mkdir "$W/sources"
cp "$@" "$S/range_fits.json" "$S/tile_changed.json" "$W/sources/"
cp "$B/virt.ld" "$W/"
"$Z" --version
"$Z" rule-hash > "$W/rules.sha256"
"$Z" boot check "$@" > "$W/check.json"
"$Z" boot emit "$W/obj" "$@" > "$W/emit.json"
"$Z" boot audit-objects "$W/obj" "$@" > "$W/objects.json"
(
    cd "$W"
    mkdir repeated
    for name in _start range_fits tile_changed sample_event; do
        xcrun llvm-objdump -dhtr "obj/$name.o" > "obj/$name.dump"
        xcrun clang -target aarch64-none-elf -c "obj/$name.s" -o "repeated/$name.o"
        cmp "obj/$name.o" "repeated/$name.o"
    done
    "$LLD" -flavor gnu -m aarch64elf -T virt.ld --no-undefined --fatal-warnings --no-relax --build-id=none \
        -Map=image.map obj/_start.o obj/range_fits.o obj/tile_changed.o obj/sample_event.o -o image.elf
    chmod 644 image.elf
    xcrun llvm-objdump -dhpt image.elf > image.dump
)
"$Z" boot audit "$W/obj" "$W/image.elf" "$@" > "$W/audit.json"
python3 -B "$B/evidence.py" "$W" "$Z"
