# SPDX-License-Identifier: GPL-3.0-only
"""Mutate private, non-executable copies. Only the verifier opens them."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

if not __debug__:
    raise SystemExit("Enable Python assertions")

root = Path(sys.argv[1])
profile = sys.argv[2]
sources = sys.argv[3:]
boot = profile == "boot"
image = root / ("image.elf" if boot else "host")
original = image.read_bytes()
audit = json.loads((root / "audit.json").read_text())
assert audit["certified"] and audit["image"]["sha256"] == hashlib.sha256(original).hexdigest()
dest = root / "faults"
dest.mkdir()
Z = "target/release/zero"
prefix = [Z, "boot", "audit"] if boot else [Z, "compose", "audit", profile]
M, S = "check_message", "check_sample"


def test(label, symbol, changes, issue, verdicts=None):
    raw = bytearray(original)
    body = audit["linked"][symbol]["body"]
    for index, replacement in changes.items():
        assert 0 <= 4*index < body["size"]
        pos = body["offset"] + 4*index
        before, = struct.unpack_from("<I", raw, pos)
        assert before != replacement
        struct.pack_into("<I", raw, pos, replacement)
    path = dest / (label+".bin")
    path.write_bytes(raw)
    path.chmod(0o600)
    proc = subprocess.run([*prefix, root/"obj", path, *sources], capture_output=True)
    (dest / (label+".json")).write_bytes(proc.stdout)
    result = json.loads(proc.stdout)
    assert proc.returncode == 1 and not result["certified"], label
    assert issue in str(result["issue"]), (label, result["issue"])
    if verdicts:
        assert result["image"]["sha256"] == hashlib.sha256(raw).hexdigest()
        proof = result["linked"][symbol]["proof"]
        keys = ("calculation", "access", "abi")
        assert tuple(proof[k] for k in keys) == verdicts, (label, proof["issues"])
        assert result["provenance"] == "refuted"
        if label == "early":
            assert proof["paths"][0]["reads"] == [[0, 2]]
            assert proof["paths"][0]["return"] == 2
        if label == "permutation":
            assert proof["certified"] and "outside a relocation" in result["difference"]
    print("Detected", label, "·", str(result.get("issue") or result.get("difference"))[:110])


def word(symbol, index):
    return struct.unpack_from("<I", original, audit["linked"][symbol]["body"]["offset"]+4*index)[0]


P, F, U = "proved", "refuted", "unproved"
test("bound", M, {1: word(M, 1) - (1 << 10)}, "wrong length bound 15", (F, F, P))
# Replace the initial base copy with LDRH W7,[X0]. Use X0 directly for the
# normal loads. X7 is dead, including at length zero. The result still agrees
# whenever RAM responds, even though no read was authorized there.
test("early", M, {0: 0x79400007, **{i: word(M, i) & ~(31 << 5) for i in range(4, 8)}},
     "premature read", (P, F, P))
test("wide", M, {5: 0xf940052b}, "wrong field reads", (F, F, P))
test("signed", M, {5: 0xb980092b}, "signed extension", (F, P, P))
test("argument", M, {14: 0xaa0a03e2}, "wrong arguments", (F, P, P))
# Redirect BL to the start of its own function, preserving its encoding.
test("wrong-target", M, {17: 0x94000000 | (-17 & 0x3ffffff)}, "wrong scalar call target")
test("store", M, {4: 0xf900012a}, "unsupported word", (U, U, U))
test("no-restore", M, {18: 0xd503201f}, "LDP", (U, U, U))
test("permutation", M, {4: word(M, 5), 5: word(M, 4)}, "", (P, P, P))
if boot:
    # Swap the effective addresses of kind and flags, retaining destinations.
    test("swapped", M, {6: word(M, 6)+1024, 7: word(M, 7)-1024}, "wrong guards", (F, P, P))
    entry = audit["linked"]["_start"]
    cmp_pc, = [v["pc"] for v in entry["proof"]["words"] if v["action"] == "CMP X1, #48"]
    index = (cmp_pc-entry["body"]["start"])//4
    test("metadata-bound", "_start", {index: word("_start", index)+1024}, "CMP X1, #48")
else:
    test("swapped", S, {5: word(S, 5)+1024, 6: word(S, 6)-1024}, "wrong arguments", (F, P, P))
    test("sample-bound", S, {1: word(S, 1)-1024}, "wrong length bound 31", (F, F, P))
    # A legitimate permutation also passes the full provenance check after
    # compiling the two swapped declarations against the very same contract.
    src = Path(sources[0])
    alt = dest / "order.zero"
    fields = "    offset: u64 @0\n    length: u32 @8"
    assert fields in src.read_text()
    alt.write_text(src.read_text().replace(fields, "\n".join(reversed(fields.splitlines()))))
    alt.with_suffix(".json").write_bytes(src.with_suffix(".json").read_bytes())
    # An intact graph must also fail against a different, independently
    # supplied policy, even when both generated artifacts agree.
    wrong = dest / "mismatch.zero"
    wrong.write_bytes(src.read_bytes())
    policy = json.loads(src.with_suffix(".json").read_text())
    policy["requires"][0][1] = 2
    wrong.with_suffix(".json").write_text(json.dumps(policy))
    denied = subprocess.run([*prefix, root/"obj", image, wrong, *sources[1:]], capture_output=True)
    (dest/"mismatch.json").write_bytes(denied.stdout)
    assert denied.returncode == 1 and "differ from reference" in str(json.loads(denied.stdout)["issue"])
    graph = dest / "reordered"
    subprocess.run(["sh", "scripts/audit-views.sh", graph, alt, *sources[1:]], check=True)
    accepted = json.loads((graph / "audit.json").read_text())
    assert accepted["certified"]
    assert accepted["linked"][M]["proof"]["paths"][-1]["reads"][:2] == [[8, 4], [0, 8]]
    print("Accepted reordered loads with matching source, objects and linked image")
assert original == image.read_bytes()
