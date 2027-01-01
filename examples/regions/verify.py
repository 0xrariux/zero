# SPDX-License-Identifier: GPL-3.0-only
"""Independent byte oracle. Only inputs go to the target executable."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

from annex import S, D, base, cases, msg, oracle

MAX = 2**64 - 1
SYMBOLS = {"M": "copy_message", "D": "copy_checked", "S": "record_sample"}
ROOT = Path(sys.argv[1])


def sample(before, desc, dst):
    if len(desc) < 32:
        return 2, before
    offset, declared, score, threshold = struct.unpack_from("<4Q", desc)
    if offset + 8 > declared or not (0 < threshold <= score <= 65280):
        return 0, before
    if dst is None or offset + 8 > dst[1]:
        return 3, before
    at = dst[0] + offset
    return 1, before[:at] + score.to_bytes(8, "little") + before[at+8:]


def direct(before, off, count, source, target):
    if target is None or count > 64:
        return 0, before
    s, r = source
    d, w = target
    if count > r or off+count > w:
        return 0, before
    start = d + off
    if set(range(start, start+count)).intersection(range(s, s+r)):
        return 0, before
    return 1, before[:start] + before[s:s+count] + before[start+count:]


def vectors():
    # Keep the physical storage unchanged in the 16/15 pair.
    for desc, dst, expected in cases:
        assert oracle(base, desc, S, dst)[0] == expected
        yield "annex", "M", base, S, dst or D, dst is not None, len(desc), desc.ljust(16, b"\0")
    for n in range(18):
        yield "descriptor", "M", base, S, D, True, n, msg()+b"\xaa"
    for off, n in [(MAX, 1), (MAX-7, 8), (2**63, 0), (1, 2**32-1), (0, 2**31),
                   (64, 0), (65, 0), (0, 0), (0, 63), (0, 64), (0, 65)]:
        yield "limits", "M", bytes(range(192)), (1, 70), (99, 72), True, 16, msg(off, n)
    for off, n in [(MAX, MAX), (0, MAX), (MAX, 0), (0, 2**32), (0, 2**63), (0, 64), (0, 65)]:
        yield "wide", "D", bytes(range(192)), (1, 70), (99, 72), True, off, n
    for n in range(66):
        for kind in ("M", "D"):
            a, b = (16, msg(0, n)) if kind == "M" else (0, n)
            yield "all-lengths", kind, bytes(range(192)), (1, 70), (99, 72), True, a, b
    for source, target, off, n in [
        ((8, 8), (8, 32), 8, 8), ((8, 8), (8, 32), 7, 1),
        ((8, 8), (8, 32), 0, 0), ((128, 0), (128, 0), 0, 0),
        ((0, 65), (65, 63), 0, 63), ((8, 8), (16, 8), 0, 8),
    ]:
        yield "equal-bytes", "M", b"\x7e"*128, source, target, True, 16, msg(off, n)
    yield "sequence", "M", base, S, D, True, 16, msg()
    yield "sequence", "M", None, S, D, False, 16, msg(48)
    yield "sequence", "M", None, S, D, True, 16, msg(48)

    # All legal windows in the same eight bytes. No pre-filter on overlap.
    windows = [(i, n) for i in range(9) for n in range(9-i)]
    tiny = bytes.fromhex("00 11 22 33 80 fe ff 00")
    for kind in ("M", "D"):
        for src in windows:
            for dst in windows:
                for off in range(dst[1]+2):
                    for n in range(10):
                        a, b = (16, msg(off, n)) if kind == "M" else (off, n)
                        yield "arena", kind, tiny, src, dst, True, a, b

    rng = random.Random(180023)
    for i in range(512):
        data = rng.randbytes(160)
        s, d = rng.randrange(97), rng.randrange(97)
        r, w = rng.randrange(65), rng.randrange(65)
        off, n = rng.randrange(24), rng.randrange(36)
        if i % 4 == 0:
            s, r, d, w = 1, 64, 75, 64
        value = msg(off, n, 2 if i % 23 == 0 else 1, int(i % 41 == 0))
        yield "seed", "M", data, (s, r), (d, w), i % 13 != 0, 16, value
        yield "seed", "D", data, (s, r), (d, w), i % 13 != 0, off, n

    # An isolated series. No refusal feeds the temporal tracker.
    normal = struct.pack("<4Q", 56, 64, 5120, 5120)
    for size, w, present in [(32, 64, True), (32, 63, True), (32, 64, False),
                             (31, 63, False), (32, 0, True), (0, 0, False)]:
        yield "samples", "S", base, (0, 0), (33, w), present, size, normal
    for fields, w in [((56, MAX, 5120, 5120), 8), ((56, 63, 5120, 5120), 64),
                      ((56, 64, 5119, 5120), 64), ((56, 64, 5120, 0), 64),
                      ((MAX, MAX, 5120, 5120), 64), ((0, 8, 65280, 1), 8),
                      ((0, 8, 65281, 1), 8)]:
        yield "samples", "S", base, (0, 0), (33, w), True, 32, struct.pack("<4Q", *fields)


def frames():
    return [row.split() for row in Path("tests/data/grid.tsv").read_text().splitlines()[1:]]


def prepare():
    counts = Counter()
    histogram = Counter()
    inputs = {k: (ROOT/f"{k}.in").open("w") for k in SYMBOLS}
    expected = {k: (ROOT/f"{k}.out").open("w") for k in SYMBOLS}
    prev = None
    with (ROOT/"vectors.txt").open("w") as data, (ROOT/"oracle.txt").open("w") as ref:
        for group, k, arena, src, dst, allowed, a, b in vectors():
            before = prev if arena is None else arena
            s, r = src
            d, w = dst
            assert s+r <= len(before) and d+w <= len(before)
            right = dst if allowed else None
            if k == "D":
                code, after = direct(before, a, b, src, right)
                operands = f"{a} {b}"
                storage = b
            else:
                assert a <= len(b)
                desc = b[:a]
                code, after = oracle(before, desc, src, right) if k == "M" else sample(before, desc, right)
                operands = desc.hex() or "-"
                storage = b.hex()
            prev = after
            assert len(after) == len(before) and (code == 1 or after == before)
            counts[f"{k}/{group}"] += 1
            histogram[f"{k}/{group}/{code}"] += 1
            # '=' instructs the Rust runner to reuse the very same allocation.
            print(k, "=" if arena is None else arena.hex(), s, r, d, w, int(allowed), a, storage, file=data)
            print(before.hex(), s, r, d, w, int(allowed), operands, file=inputs[k])
            print(code, after.hex(), file=expected[k])
            print(code, after.hex(), file=ref)
        for f in frames():
            print("F", *f[:3], file=data)
    for f in [*inputs.values(), *expected.values()]:
        f.close()
    assert counts["M/annex"] == 20 and counts["M/arena"] == counts["D/arena"] == 94500
    for k, symbol in SYMBOLS.items():
        cmd = ["target/release/zero", "compose", "transfer", symbol, "--", *sys.argv[3:]]
        with (ROOT/f"{k}.in").open() as source, (ROOT/f"{k}.actual").open("w") as target:
            subprocess.run(cmd, stdin=source, stdout=target, check=True)
        with (ROOT/f"{k}.actual").open() as got, (ROOT/f"{k}.out").open() as want:
            for i, (actual, required) in enumerate(zip(got, want, strict=True), 1):
                assert actual == required, (k, i, actual, required)
        print(symbol, i, "interpreted, including", counts[k+"/arena"], "exhaustive")
    (ROOT/"counts.json").write_text(json.dumps(dict(counts=counts, results=histogram), indent=2)+"\n")
    print(sum(counts.values()), "interpreter calls · complete arenas agree")

def observations(log):
    for line in log:
        if line.startswith("RUN "):
            _, count, rc, data = line.split()
            assert 0 < int(count) <= 190234
            for _ in range(int(count)):
                yield f"{rc} {data}\n"


def verify():
    mode = sys.argv[2]
    platform = "macos" if mode == "macos" else "linux"
    log = (ROOT/"run.log").read_text().splitlines()
    cert = json.loads((ROOT/"audit.json").read_text())
    assert cert["certified"] and cert["image"]["sha256"] == hashlib.sha256((ROOT/"host").read_bytes()).hexdigest()
    # Module proofs are replayed from the original per-package objects.
    stages = ("reopened",) if sys.argv[3:] == ["modules"] else ("objects", "reopened", "emission")
    for stage in stages:
        c = json.loads((ROOT/(stage+".json")).read_text())
        assert c["certified"] and c["rules_sha256"] == cert["rules_sha256"]
        for name, info in cert["objects"].items():
            assert info["summary_sha256"] == c["objects"][name]["summary_sha256"]
        if stage == "reopened":
            assert c["image"] == cert["image"] and c["provenance"] == cert["provenance"]
    addresses, = [line.split()[1:] for line in log if line.startswith("ADDRESS ")]
    slides = set()
    for key, address in zip(("M", "S", "D"), addresses, strict=True):
        info = cert["linked"][SYMBOLS[key]]
        slides.add(int(address) - info["body"]["start"])
        proof = info["proof"]
        assert all(proof[k] == "proved" for k in ("result", "final_state", "access", "abi"))
        for site in proof["sites"]:
            callee = cert["linked"][site["callee"]]
            assert site["target"] == callee["body"]["start"] and site["summary_sha256"] == callee["summary_sha256"]
    slide, = slides
    assert slide % 4096 == 0 and (platform != "linux" or slide == 0)
    assert log.count(f"PLATFORM {platform} aarch64") == log.count("ZERO_REGIONS_OK") == 1
    assert log.count("SEPARATE 1 0 1 cc2182fa2182") == 1
    # These probes are separate from the corpus compressed into RUN lines.
    boundary = []
    for width, present in [(64, 1), (63, 1), (0, 1), (64, 0)]:
        dst = (D[0], width) if present else None
        code, after = oracle(base, msg(), S, dst)
        for kind in ("D", "M"):
            boundary.append(f"BOUNDARY {kind} {width} {present} {code} {after.hex()}")
    assert [s for s in log if s.startswith("BOUNDARY ")] == boundary
    print("Direct and message copies at 56 · checked all 128 bytes for grants 64, 63, 0 and absent")
    if mode == "emulated":
        assert "CHILD_EXIT\texit status: 0" in log and log[-1] == "ZERO_LINUX_OK"
    with (ROOT/"oracle.txt").open() as reference:
        for index, (got, want) in enumerate(zip(observations(log), reference, strict=True), 1):
            assert got == want, (index, got, want)
    counts = json.loads((ROOT/"counts.json").read_text())
    assert index == sum(counts["counts"].values()) and log.count(f"CALLS {index}") == 1
    totals = [counts["results"][f"S/samples/{i}"] for i in range(4)]
    assert log.count("SAMPLES " + " ".join(map(str, totals))) == 1

    rows = [s for s in log if s.startswith(("DECISION ", "SLOT ", "STATE "))]
    expected, alerts = [], []
    for frame, n, delta, active, high, low, armed, alert in frames():
        records = []
        for i in range(4096):
            score = 256*int(delta) if i < int(n) else 0
            if 5120 <= score <= 65280:
                expected.append(f"DECISION {frame} {i} 1")
                records.append(f"SLOT {frame} {i} {score.to_bytes(8, 'little').hex()}")
        assert len(records) == int(active)
        expected.extend(records)
        expected.append(f"STATE {frame} {active} {high} {low} {armed} {alert} {4096-int(active)} 0 0")
        if alert == "true":
            alerts.append(int(frame))
    assert rows == expected and alerts == [6, 13]
    recorded, denied, *_ = (ROOT/"S.actual").read_text().splitlines()
    assert recorded.split()[0] == "1" and denied == "3 " + base.hex()
    score_bytes = bytes.fromhex(recorded.split()[1])[33+56:33+64]
    assert score_bytes == bytes.fromhex("00 14 00 00 00 00 00 00")
    print("Sample score at 56", score_bytes.hex(" "), "· 63-byte grant refused with status 3")
    print(platform, index, "complete arenas · 94500 each via message and direct copy")
    print("Sample injection counts (0/1/2/3)", totals, "· 53248 decisions and slots · alerts", alerts)
    print("Reaudited", cert["image"]["sha256"])


if sys.argv[2] == "prepare":
    prepare()
else:
    verify()
