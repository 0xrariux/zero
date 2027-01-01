#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# The Linux demo uses either an isolated QEMU guest or a native Linux arm64 runner.
set -eu
mode=${1:-emulated}
case "$mode" in
    quick) ;;
    emulated) : "${KERNEL:?Set KERNEL to the Alpine virt kernel described in docs/embedded.md}" ;;
    native) test "$(uname -sm)" = "Linux aarch64" || { echo "Native mode needs Linux aarch64" >&2; exit 1; } ;;
    macos) test "$(uname -sm)" = "Darwin arm64" || { echo "Use an Apple silicon Mac" >&2; exit 1; } ;;
    *) echo "Use quick, emulated, native or macos" >&2; exit 1 ;;
esac
cargo build --locked --release --bin zero
Z=target/release/zero
W=$(mktemp -d "target/regions-$mode.XXXXXXXX")
S=examples/rules
V=examples/views
D=examples/regions
set -- "$D/copy_checked.zero" "$D/copy_message.zero" "$D/record_sample.zero" "$V/check_message.zero" "$V/check_sample.zero" "$S/range_fits.zero" "$S/tile_changed.zero" "$S/sample_event.zero"
t=linux
if test "$mode" = macos; then t=macos; fi
echo "Evidence in $W"
"$Z" compose check "$@" > "$W/typed.json"
python3 -B "$D/verify.py" "$W" prepare "$@"
if test "$mode" = quick; then exit 0; fi
export VECTORS="$PWD/$W/vectors.txt"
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
    rustc --edition 2024 -Dwarnings -O -Cpanic=abort -Cstrip=debuginfo "$D/consumer.rs" \
        -Clink-arg="$W/obj/copy_checked.o" -Clink-arg="$W/obj/copy_message.o" -Clink-arg="$W/obj/record_sample.o" \
        -Clink-arg="$W/obj/check_message.o" -Clink-arg="$W/obj/check_sample.o" \
        -Clink-arg="$W/obj/range_fits.o" -Clink-arg="$W/obj/tile_changed.o" \
        -Clink-arg="$W/obj/sample_event.o" "$@" -o "$W/host"
)
"$Z" compose audit "$t" "$W/obj" "$W/host" "$@" > "$W/audit.json"
if test "$mode" = emulated; then
    python3 -B "$S/linux_guest.py" "$W/host" "$W/audit.json" > "$W/run.log"
else
    "$W/host" > "$W/run.log"
fi
"$Z" compose audit "$t" "$W/obj" "$W/host" "$@" > "$W/reopened.json"
python3 -B "$D/verify.py" "$W" "$mode"
python3 -B tests/region_faults.py "$W" "$t" "$@"
