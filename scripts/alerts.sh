#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# See docs/alerts.md for the event contract and evidence layout.
set -eu
cd "$(dirname "$0")/.."
cargo build --locked --release --bin zero
python3 -B tests/alerts.py
