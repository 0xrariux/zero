#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
cargo build --locked --release --bin zero
Z=target/release/zero
W=$(mktemp -d "target/messages.XXXXXXXX")
echo "Evidence in $W"
V=examples/views
set -- "$V/start.zero" "$V/check_message.zero" examples/rules/range_fits.zero
"$Z" boot check "$@" > "$W/check.json"
"$Z" boot emit "$W/obj" "$@" > "$W/emit.json"
"$Z" boot audit-objects "$W/obj" "$@" > "$W/objects.json"
host=$(rustc -vV | sed -n 's/^host: //p')
lld="$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld"
(
    cd "$W"
    for name in _start check_message range_fits; do
        xcrun clang -target aarch64-none-elf -c "obj/$name.s" -o "$name.o"
        cmp "obj/$name.o" "$name.o"
        xcrun llvm-objdump -dhtr "$name.o" > "$name.dump"
    done
    "$lld" -flavor gnu -m aarch64elf -T ../../examples/views/virt.ld \
        --no-undefined --fatal-warnings --no-relax --build-id=none -Map=image.map \
        _start.o check_message.o range_fits.o -o image.elf
    chmod 644 image.elf
    xcrun llvm-objdump -dhpt image.elf > image.dump
)
"$Z" boot audit "$W/obj" "$W/image.elf" "$@" > "$W/audit.json"
python3 -B "$V/messages.py" "$W"
"$Z" boot audit "$W/obj" "$W/image.elf" "$@" > "$W/reopened.json"
python3 -B "$V/messages.py" "$W" verify
python3 -B tests/view_faults.py "$W" boot "$@"
