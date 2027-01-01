#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# A native example and a contract violation, both built from source.
set -eu
test "$(uname -sm)" = "Darwin arm64" || { echo "Use an Apple silicon Mac" >&2; exit 1; }
cargo build --locked --release --bin zero
Z=target/release/zero
W=$(mktemp -d target/example.XXXXXXXX)
S=examples/rules/tile_changed
echo "Evidence in $W"
"$Z" check "$S.zero"
test "$("$Z" run "$S.zero" 65280 65280)" = 1
"$Z" emit-object "$S.zero" -o "$W/tile.o"
"$Z" audit-rule "$W/tile.o" --spec "$S.zero" --contract "$S.json" --json > "$W/object.json"
export ZERO_BINDING="$PWD/$W/tile.rs"
rustc --edition 2024 -Dwarnings -O examples/rules/call.rs -Clink-arg="$W/tile.o" -o "$W/call"
"$Z" audit-rule "$W/call" --spec "$S.zero" --contract "$S.json" --caller _check_tile \
    --json > "$W/linked.json"
"$W/call"

sed 's/threshold <= score/threshold < score/' "$S.zero" > "$W/strict.zero"
test "$("$Z" run "$W/strict.zero" 65280 65280)" = 0
"$Z" emit-object "$W/strict.zero" -o "$W/strict.o"
if "$Z" audit-rule "$W/strict.o" --spec "$W/strict.zero" --contract "$S.json" \
        --json > "$W/refusal.json" 2> "$W/refusal.log"; then
    echo "Expected the original contract to reject the strict comparison" >&2
    exit 1
fi
python3 -B - "$W/refusal.json" <<'PY'
import json
from pathlib import Path
import sys

r = json.loads(Path(sys.argv[1]).read_text())
w = r["witnesses"]["source_contract"]
if (r["certified"] or r["properties"]["source_contract"] != "refuted"
        or w["input"] != [65280, 65280] or w["source"] != 0 or w["contract"] != 1):
    raise SystemExit("Missing or incorrect counterexample")
print("Rejected strict comparison at (65280, 65280) · got 0, contract requires 1")
PY
