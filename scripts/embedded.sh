#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# The Linux demo uses either an isolated QEMU guest or a native Linux arm64 runner.
set -eu
mode=${1:-emulated}
case "$mode" in
    emulated) : "${KERNEL:?Set KERNEL to the Alpine virt kernel described in docs/embedded.md}" ;;
    native) test "$(uname -sm)" = "Linux aarch64" || { echo "Native mode needs Linux aarch64" >&2; exit 1; } ;;
    macos) test "$(uname -sm)" = "Darwin arm64" || { echo "Use an Apple silicon Mac" >&2; exit 1; } ;;
    *) echo "Use emulated, native or macos" >&2; exit 1 ;;
esac
cargo build --locked --release --bin zero
Z=target/release/zero
W=$(mktemp -d "target/embedded-$mode.XXXXXXXX")
S=examples/rules
set -- "$S/range_fits.zero" "$S/tile_changed.zero" "$S/sample_event.zero"
t=linux
if test "$mode" = macos; then t=macos; fi
echo "Evidence in $W"
"$Z" compose check "$@" > "$W/typed.json"
"$Z" compose emit "$t" "$W/obj" "$@" > "$W/emission.json"
"$Z" compose audit-objects "$t" "$W/obj" "$@" > "$W/objects.json"
(
    if test "$t" = linux; then
        host=$(rustc -vV | sed -n 's/^host: //p')
        linker="$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld"
        set -- --target aarch64-unknown-linux-musl -Clinker="$linker" -Ctarget-feature=+crt-static \
            -Crelocation-model=static -Clink-arg="-Map=$W/host.map"
    else
        set -- -Clink-arg="-Wl,-map,$W/host.map"
    fi
    rustc --edition 2024 -Dwarnings -O -Cpanic=abort -Cstrip=debuginfo "$S/sensor.rs" \
        -Clink-arg="$W/obj/range_fits.o" -Clink-arg="$W/obj/tile_changed.o" \
        -Clink-arg="$W/obj/sample_event.o" "$@" -o "$W/host"
)
"$Z" compose audit "$t" "$W/obj" "$W/host" "$@" > "$W/audit.json"
if test "$mode" = emulated; then
    python3 -B "$S/linux_guest.py" "$W/host" "$W/audit.json" > "$W/run.log"
else
    "$W/host" > "$W/run.log"
fi
python3 -B "$S/verify.py" "$W" "$mode"
