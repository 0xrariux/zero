#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
mode=${1:-quick}
case "$mode" in
    quick) ;;
    full|macos|boot|band) test "$(uname -sm)" = "Darwin arm64" || { echo "Use an Apple silicon Mac" >&2; exit 1; } ;;
    native) test "$(uname -sm)" = "Linux aarch64" || { echo "Use native ARM64 Linux" >&2; exit 1; } ;;
    emulated) ;;
    *) echo "Use quick, full, macos, native, emulated, boot or band" >&2; exit 1 ;;
esac
cargo build --locked --release --bin zero
if test "$mode" = full || test "$mode" = emulated; then
    KERNEL="${KERNEL:-$(sh scripts/kernel.sh)}"
    # The module driver launches the guest from its evidence directory.
    case "$KERNEL" in
        /*) ;;
        *) KERNEL="$PWD/$KERNEL" ;;
    esac
    export KERNEL
fi
if test "$mode" = full; then
    set -- quick macos emulated boot band
else
    set -- "$mode"
fi
for profile do
    work=$(mktemp -d "target/modules-$profile.XXXXXXXX")
    echo "Evidence in $work"
    python3 -B examples/modules/run.py "$profile" "$work"
done
