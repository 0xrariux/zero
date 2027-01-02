# SPDX-License-Identifier: GPL-3.0-only
"""Independent reference for the 12-byte subgrant exercise."""
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys

if not __debug__:
    raise SystemExit("Enable Python assertions")

root = Path(sys.argv[1])
src = Path(sys.argv[2])
z = "target/release/zero"
bare = root/"bare"
for report, file in [(root/"native.json", root/"driver"), (bare/"audit.json", bare/"image.elf")]:
    cert = json.loads(report.read_text())
    assert cert["certified"] and hashlib.sha256(file.read_bytes()).hexdigest() == cert["image"]["sha256"]
    proof = cert["linked"]["write_band"]["proof"]
    assert proof["induction"]["prefix_steps_checked"] == 12
    assert proof["spec"]["restrict"] == [5, 17]

rows, expected = [], []
windows = [(1, 16, 29), (16, 16, 5), (28, 12, 8), (9, 7, 9)]
for (s, r, d), w, grant, off, n in itertools.product(windows, (21, 22, 23, 40), range(2), range(19), range(15)):
    before = bytes((i*37 + n) % 256 for i in range(80))
    rows.append(f"{before.hex()} {s} {r} {d} {w} {grant} {off} {n}\n")
    start = d + 5 + off
    ok = (grant and w >= 22 and n <= 12 and n <= r and off+n <= 17
          and not set(range(start, start+n)).intersection(range(s, s+r)))
    result = before[:start] + before[s:s+n] + before[start+n:] if ok else before
    expected.append(f"{int(ok)} {result.hex()}\n")

(root/"inputs.txt").write_text("".join(rows))
for name, cmd in [("interpreter", [z, "compose", "transfer", "write_band", "--", src]),
                  ("native", [root/"driver"])]:
    result = subprocess.run(cmd, input="".join(rows), text=True, capture_output=True, check=True)
    (root/(name+".out")).write_text(result.stdout)
    assert result.stdout == "".join(expected)
    print(name, len(rows), "subgrant cases · all neighbors preserved")

# The unchanged linked graph must also fail against a wider reference.
alt = root/"widened.zero"
alt.write_bytes(src.read_bytes())
spec = json.loads(src.with_suffix(".json").read_text())
spec["restrict"] = [5, 18]
alt.with_suffix(".json").write_text(json.dumps(spec))
failed = subprocess.run([z, "compose", "audit", "bare", bare/"obj", bare/"image.elf", alt],
                        capture_output=True)
(root/"refusal.json").write_bytes(failed.stdout)
assert failed.returncode == 1 and "disagree with reference" in str(json.loads(failed.stdout)["issue"])
print("Rejected mismatched subgrant contract")
