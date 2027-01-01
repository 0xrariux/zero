# SPDX-License-Identifier: GPL-3.0-only
"""Inspect edited, non-executable data files. Never start a mutated target."""
from pathlib import Path
import hashlib
import json
import struct
import subprocess
import sys

if not __debug__:
    raise SystemExit("Enable Python assertions")

root = Path(sys.argv[1])
mode, files = sys.argv[2], sys.argv[3:]
z = "target/release/zero"
boot = mode == "boot"
image = root / ("image.elf" if boot else "host")
raw = image.read_bytes()
audit = json.loads((root/"audit.json").read_text())
assert audit["certified"] and audit["image"]["sha256"] == hashlib.sha256(raw).hexdigest()
dest = root/"mutations"
dest.mkdir()
cmd = [z, "boot", "audit"] if boot else [z, "compose", "audit", mode]


def refuse(label, symbol, edits, issue, restored=False):
    data = bytearray(raw)
    body = audit["linked"][symbol]["body"]
    for index, replacement in edits.items():
        assert 0 <= index*4 < body["size"]
        pos = body["offset"] + 4*index
        assert struct.unpack_from("<I", data, pos)[0] != replacement
        struct.pack_into("<I", data, pos, replacement)
    path = dest/(label+".bin")
    path.write_bytes(data)
    path.chmod(0o600)
    proc = subprocess.run([*cmd, root/"obj", path, *files], capture_output=True)
    (dest/(label+".json")).write_bytes(proc.stdout)
    report = json.loads(proc.stdout)
    assert proc.returncode == 1 and not report["certified"], label
    assert issue in str(report["issue"]), (label, report["issue"])
    if symbol != "_start":
        assert report["image"]["sha256"] == hashlib.sha256(data).hexdigest()
        proof = report["linked"][symbol]["proof"]
        assert not proof["certified"]
        if restored:
            assert proof["result"] == proof["final_state"] == proof["abi"] == "proved"
            assert proof["access"] == report["provenance"] == "refuted"
            overlap, = [p for p in proof["paths"] if "history" in p]
            assert overlap["history"][1]["restores_initial"] is False
            assert overlap["history"][2]["restores_initial"] is True
        else:
            assert proof["access"] == "unproved"
    print("Rejected", label, "·", str(report["issue"])[:115])


def index(symbol, op):
    words = audit["linked"][symbol]["proof"]["instructions"]
    i, = [i for i, x in enumerate(words) if x["op"] == op]
    return i


def restore(symbol):
    # The fallthrough here has a nonempty in-bounds W intersecting S.
    # LDRB W11,[X8], STRB WZR,[X8], STRB W11,[X8] changes and restores W[0].
    pos = index(symbol, "overlap refusal") - 3
    assert all(x["op"] == "NOP" for x in audit["linked"][symbol]["proof"]["instructions"][pos:pos+3])
    refuse("write-restore-"+symbol, symbol, {pos: 0x3940010b, pos+1: 0x3900011f, pos+2: 0x3900010b},
           "forbidden destination access", restored=True)


M, D, S = "copy_message", "copy_checked", "record_sample"
restore(M)
refuse("skip-validator", M, {index(M, "validator != 1"): 0xd503201f}, "validator != 1")
refuse("wrong-offset-field", M, {18: 0xf94004e5}, "validated field")
refuse("missing-right", M, {index(M, "grant absent"): 0xd503201f}, "grant absent")
if boot:
    start = audit["linked"]["_start"]
    policy, = [step["effects"] for step in start["proof"]["steps"] if step["binding"] == "result"]
    edge = policy["failure_edges"][-1]
    assert edge["reason"] == "destination length"
    pos = (edge["pc"] - start["body"]["start"])//4
    refuse("missing-policy-bound", "_start", {pos: 0xd503201f}, "B.HI invalid policy")
else:
    restore(D)
    refuse("early-load", D, {0: 0x3940000b}, "CMP unsigned")
    refuse("allow-65", D, {2: 0xf10104df}, "CMP unsigned")
    # Redirect the actual remaining-width guard to the next instruction.
    refuse("allow-8-in-7", D, {10: 0x54000028}, "n > remaining")
    refuse("missing-source-check", D, {5: 0xd503201f}, "n > r")
    refuse("accept-overlap", D, {15: 0x54000103}, "p >= s+r")
    refuse("store-halfword", D, {25: 0x782a690b}, "STRB")
    refuse("wrong-index", D, {25: 0x3825690b}, "STRB")
    # For n=8 this comparison terminates after the seventh store.
    refuse("missing-final-byte", D, {27: 0xf1001d5f}, "CMP Xn, Xm")
    refuse("unknown", D, {24: 0xffffffff}, "LDRB")
    refuse("wrong-field-source", S, {index(S, "zero-extended validated field")+1: 0x910020e0},
           "ADD Xd, Xn, immediate")
    # The reference contract is unchanged. Re-emission and relinking also
    # establish provenance for the legal W11 -> W14 renaming.
    src = Path(files[0])
    alt = dest/"renamed.zero"
    alt.write_text(src.read_text().replace("{\n", "{\n    @byte_register(14)\n"))
    alt.with_suffix(".json").write_bytes(src.with_suffix(".json").read_bytes())
    graph = dest/"renamed"
    subprocess.run(["sh", "scripts/audit-views.sh", graph, alt], check=True)
    cert = json.loads((graph/"audit.json").read_text())
    assert cert["certified"] and cert["linked"][D]["proof"]["induction"]["byte_register"] == 14
    print("Accepted W14 with the original contract and matching provenance")
assert raw == image.read_bytes()
