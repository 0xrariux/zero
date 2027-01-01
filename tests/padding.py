# SPDX-License-Identifier: GPL-3.0-only
"""A third author's fixture. Use only the documented CLI to build and audit."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

if not __debug__:
    raise SystemExit("Enable Python assertions")

root = Path(sys.argv[1])
sources = sys.argv[2:]
z = "target/release/zero"
layout = json.loads((root / "layout.json").read_text())
assert (layout["size"], layout["align"]) == (24, 8)
assert layout["holes"] == [[2, 2], [16, 4], [22, 2]]
driver = root / "driver"
bare = root / "bare"
for report, file in [(root/"driver.json", driver), (bare/"audit.json", bare/"image.elf")]:
    cert = json.loads(report.read_text())
    assert cert["certified"] and cert["image"]["sha256"] == hashlib.sha256(file.read_bytes()).hexdigest()
    assert cert["rules_sha256"] == (bare/"rules.sha256").read_text().strip()
    assert cert["linked"]["check_span"]["proof"]["access"] == "proved"

rows, expected = [], []
for pad in range(256):
    for count, limit, origin, lane in [
        (0x1234, 0x12345678, 0x12344444, 37),
        (0x1234, 0x12345678, 0x12344445, 37),
        (1, 100, 8, 36), (0xffff, 0xffffffff, 2**64-1, 37),
    ]:
        data = bytearray([pad]*40)
        struct.pack_into("<H", data, 0, count)
        struct.pack_into("<IQ", data, 4, limit, origin)
        struct.pack_into("<H", data, 20, lane)
        for n in (0, 23, 24, 40):
            rows.append(f"{n} {data.hex()}\n")
            expected.append(2 if n < 24 else int(lane == 37 and origin + count <= limit))
inputs = "".join(rows)
for cmd in ([z, "compose", "decode", "check_span", "--", *sources], [driver]):
    output = subprocess.run(cmd, input=inputs, text=True, capture_output=True, check=True)
    records = [json.loads(s) for s in output.stdout.splitlines()]
    assert [r["result"] if isinstance(r, dict) else r for r in records] == expected
print(len(expected), "interpreter and native cases · 256 byte patterns in three gaps")

# Have the original load write X0 directly. Spend the freed MOV on a dead
# LDRH at offset 2, sliding the comparison and its branch one word later.
data = bytearray((bare/"image.elf").read_bytes())
off = cert["linked"]["check_span"]["body"]["offset"] + 24
assert struct.unpack_from("<4I", data, off) == (0xf940052c, 0xf10095bf, 0x54000121, 0xaa0c03e0)
struct.pack_into("<4I", data, off, 0xf9400520, 0x79400527, 0xf10095bf, 0x54000101)
copy = root/"padding.bin"
copy.write_bytes(data)
copy.chmod(0o600)
result = subprocess.run([z, "compose", "audit", "bare", bare/"obj", copy, *sources], capture_output=True)
(root/"refusal.json").write_bytes(result.stdout)
refusal = json.loads(result.stdout)
assert result.returncode == 1 and not refusal["certified"] and refusal["provenance"] == "refuted"
proof = refusal["linked"]["check_span"]["proof"]
assert proof["calculation"] == proof["abi"] == "proved" and proof["access"] == "refuted"
assert [2, 2] in proof["paths"][-1]["reads"]
print("Rejected unused 16-bit read in padding at offset 2 · calculation preserved")
