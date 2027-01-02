# SPDX-License-Identifier: GPL-3.0-only
"""Compare interpreter traces and actual linked decisions against a byte oracle."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from oracle import frames, grid, message, sample, vectors

ROOT = Path(sys.argv[1])
MODE = sys.argv[2]
CASES = list(vectors())
FRAMES = list(frames())
assert len(FRAMES) == 13


def row(data, n, cap):
    assert 0 <= n <= len(data) <= 128
    return f"{n} {data.hex() or '-'}" + ("" if cap is None else f" {cap}")


def decision(tag, data, n, cap):
    assert 0 <= n <= len(data)
    if tag == "m":
        return message(data[:n], cap)
    return sample(data[:n])


def prepare():
    # The guest receives only bytes, lengths, capacities and scene inputs.
    with (ROOT / "vectors.txt").open("w") as out:
        for tag, data, n, cap in CASES:
            print(tag, row(data, n, cap), file=out)
        for args in FRAMES:
            print("frame", *args, file=out)
    for tag, symbol in [("m", "check_message"), ("s", "check_sample")]:
        cases = [v for v in CASES if v[0] == tag]
        if tag == "s":
            cases.extend(("s", data, 32, None) for _, n, delta in FRAMES for data in grid(n, delta))
        cmd = ["target/release/zero", "compose", "decode", symbol, "--", *sys.argv[3:]]
        inputs = "".join(row(data, n, cap) + "\n" for _, data, n, cap in cases)
        trace = ROOT / (symbol + ".jsonl")
        with trace.open("w") as out:
            subprocess.run(cmd, input=inputs, text=True, stdout=out, check=True)
        with trace.open() as lines:
            for case, line in zip(cases, lines, strict=True):
                record = json.loads(line)
                expected = decision(*case)
                assert record["result"] == expected, (case, record)
                if expected == 2:
                    assert record["trace"] == [symbol]
                elif tag == "s":
                    assert record["trace"][:3] == [symbol, "sample_event", "range_fits"]
        print(symbol, len(cases), "interpreter decisions checked")


def verify():
    cert = json.loads((ROOT / "audit.json").read_text())
    digest = hashlib.sha256((ROOT / "host").read_bytes()).hexdigest()
    assert cert["certified"] and cert["image"]["sha256"] == digest
    for stage in ("objects", "emission", "reopened"):
        c = json.loads((ROOT / (stage+".json")).read_text())
        assert c["certified"] and c["rules_sha256"] == cert["rules_sha256"]
        for name, info in cert["objects"].items():
            assert info["summary_sha256"] == c["objects"][name]["summary_sha256"]
        if stage == "reopened":
            assert c["provenance"] == cert["provenance"] and c["image"]["sha256"] == digest
    log = (ROOT / "run.log").read_text().splitlines()
    platform = "macos" if MODE == "macos" else "linux"
    assert log.count(f"PLATFORM {platform} aarch64") == 1
    assert log.count("MISALIGNED rejected") == log.count("ZERO_VIEWS_OK") == 1
    if MODE == "emulated":
        assert "CHILD_EXIT\texit status: 0" in log and log[-1] == "ZERO_LINUX_OK"
    addresses, = [line.split()[1:] for line in log if line.startswith("ADDRESS ")]
    slides = set()
    for symbol, address in zip(("check_message", "check_sample"), addresses, strict=True):
        unit = cert["linked"][symbol]
        proof = unit["proof"]
        assert all(proof[k] == "proved" for k in ("calculation", "abi", "access"))
        assert proof["paths"][0]["reads"] == proof["paths"][0]["calls"] == []
        site, = proof["sites"]
        target = cert["linked"][site["callee"]]
        assert site["target"] == target["body"]["start"]
        assert site["summary_sha256"] == target["summary_sha256"]
        slides.add(int(address) - unit["body"]["start"])
    slide, = slides
    assert slide % 4096 == 0 and (platform != "linux" or slide == 0)
    rows = [s for s in log if s.startswith("CASE ")]
    guards = 0
    for index, (case, actual) in enumerate(zip(CASES, rows, strict=True)):
        expected = decision(*case)
        guard = case[2] % 8 == 0
        guards += guard
        assert actual == f"CASE {index} {expected} {expected if guard else '-'}", (case, actual)
        if index in (0, 1, 9, 10):
            name, labels = (("MessageV1", ("REJECTED", "ACCEPTED", "TRUNCATED")) if case[0] == "m"
                            else ("SampleV1", ("INACTIVE", "ACTIVE", "TRUNCATED")))
            print(platform, name, case[2], "bytes", expected, labels[expected])
    bits = [line for line in log if line.startswith("BITS ")]
    states = [line for line in log if line.startswith("STATE ")]
    assert len(bits) == 16*len(FRAMES)
    expected_states = Path("tests/data/grid.tsv").read_text().splitlines()[1:]
    alerts = []
    for (i, n, delta), actual, ref in zip(FRAMES, states, expected_states, strict=True):
        decisions = "".join(str(sample(data)) for data in grid(n, delta))
        for j in range(16):
            assert bits[16*(i-1)+j] == f"BITS {i} {j} {decisions[256*j:256*(j+1)]}"
        assert actual == f"STATE {i} " + " ".join(ref.split()[3:])
        assert decisions.count("1") == int(actual.split()[2])
        if actual.endswith(" true"):
            alerts.append(i)
    assert alerts == [6, 13]
    print(len(rows), "vectors ·", guards, "guarded calls · 53248 decisions · alerts", alerts)
    print("Reaudited", digest)


if MODE == "prepare":
    prepare()
else:
    verify()
