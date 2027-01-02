#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
cd "$(dirname "$0")/.."
cargo build --locked --release --bin zero
python3 -B tests/system_profile.py
python3 -B tests/system_stages.py
