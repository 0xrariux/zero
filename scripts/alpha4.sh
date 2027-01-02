#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
cd "$(dirname "$0")/.."
sh scripts/alpha3.sh
python3 -B tests/domains.py
python3 -B tests/system_fresh.py
python3 -B tools/system/switches.py
python3 -B tests/kernel_negative.py
sh scripts/lab.sh full
sh scripts/service.sh all
sh scripts/lab.sh orders full
sh scripts/alerts.sh
echo "Local single-core suites passed"
