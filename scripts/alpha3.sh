#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# All local suites. The earlier Linux guest uses a separately verified kernel.
set -eu
cd "$(dirname "$0")/.."
test "$(uname -sm)" = "Darwin arm64" || { echo "Use an Apple silicon Mac" >&2; exit 1; }
: "${KERNEL:?Set the test kernel as described in docs/embedded.md}"
python3 -B scripts/check.py --readme
cargo fmt --all -- --check
rustfmt --edition 2024 --check examples/rules/call.rs examples/rules/sensor.rs examples/views/consumer.rs tests/fixtures/span.rs examples/regions/consumer.rs tests/fixtures/band.rs examples/modules/band/driver.rs
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --release --all-targets
sh scripts/irq.sh
sh scripts/tick.sh test
sh scripts/try.sh
sh scripts/system.sh
sh scripts/messages.sh
sh scripts/padding.sh
sh scripts/region-boot.sh
sh scripts/band.sh
sh scripts/views.sh quick
sh scripts/regions.sh quick
for mode in macos emulated; do
    sh scripts/embedded.sh "$mode"
    sh scripts/views.sh "$mode"
    sh scripts/regions.sh "$mode"
done
sh scripts/modules.sh full
echo "Local Apple silicon and QEMU checks passed. Native Linux runs separately."
