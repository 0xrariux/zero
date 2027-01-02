#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
cd "$(dirname "$0")/.."
rustc -vV
cargo -V
clang -target aarch64-none-elf -### -c -x assembler - -o /dev/null </dev/null 2>&1
host=$(rustc -vV | sed -n 's/^host: //p')
"$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld" -flavor gnu --version
cargo build --locked --release --bin zero
python3 -B tests/system_profile.py
python3 -B tests/system_stages.py
