# SPDX-License-Identifier: GPL-3.0-only
"""Compare every PC, byte of RAM and UART byte of a single immutable ELF."""
import json
from pathlib import Path
import re
import struct
import sys

from annex import base, msg, oracle

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "views"))
from messages import expansion, check_serial, must_fail
from run import drive, machine, match_path, save, sha


def trials():
    # Keep descriptor storage and the arena identical across policy changes.
    policy = (16, 8, 8, 32, 64, 1)
    yield msg(), policy
    yield msg(), (16, 8, 8, 32, 63, 1)
    yield msg(), (16, 8, 8, 32, 64, 0)
    yield msg(), (15, 8, 8, 32, 64, 0)
    yield msg(), (15, 8, 8, 32, 64, 1)
    yield msg(0, 8), (16, 8, 8, 12, 8, 1)
    yield msg(0, 1), (16, 8, 8, 15, 1, 1)
    yield msg(0, 8), (16, 8, 8, 16, 8, 1)
    yield msg(0, 8), (16, 8, 8, 0, 8, 1)
    yield msg(64, 0), policy
    yield msg(64, 0), (16, 8, 8, 32, 64, 0)
    yield msg(flags=1), policy
    yield msg(0, 9), policy
    yield msg(0, 64), (16, 0, 64, 64, 64, 1)
    yield msg(8, 8), (16, 8, 8, 8, 32, 1)
    for i, bad in enumerate([33, 129, 121, 129, 97, 2]):
        words = list(policy)
        words[i] = bad
        yield msg(), tuple(words)


def path(linked, desc, policy, key="copy_message"):
    available, src, r, dst, width, present = policy
    off, n, kind, flags = struct.unpack("<QIHH", desc)
    accepted = available >= 16 and kind == 1 and flags == 0 and off+n <= width
    decisions = {
        "validator != 1": not accepted, "grant absent": present != 1, "n > limit": n > 64,
        "n > r": n > r, "offset > w": off > width, "n > remaining": off+n > width,
        "n == 0": n == 0, "p >= s+r": dst+off >= src+r, "p+n <= s": dst+off+n <= src,
        "overlap refusal": True, "success return": True,
    }
    unit = linked[key]
    instructions = {item["pc"]: item for item in unit["proof"]["instructions"]}
    pc, pcs, stores, reads = unit["body"]["start"], [], 0, 0
    while len(pcs) < 1024:
        item = instructions[pc]
        pcs.append(pc)
        if item["op"] == "BL validator":
            view = unit["proof"]["sites"][0]["callee"]
            rule = linked[view]["proof"]["sites"][0]["callee"]
            pcs.extend(expansion({"check_message": linked[view], "range_fits": linked[rule]}, desc, available))
        if item["op"] == "BL transfer":
            body, reads, stores = path(linked, desc, policy, "copy_checked")
            pcs.extend(body)
        if "read" in item:
            reads += 1
        if "write" in item:
            stores += 1
        if item["op"] == "RET":
            return pcs, reads, stores
        decisions["i < n"] = decisions["remaining != 0"] = stores < n
        pc = item["target"] if "target" in item and decisions[item["op"]] else pc+4
    raise AssertionError("excessive copy path")


def trial(work, report, image, desc, policy):
    available, s, r, d, w, present = policy
    # Error edges appear in machine order. A bad test word never forms a view.
    invalid = [available > 32, present > 1, s > 128, s+r > 128, d > 128, d+w > 128]
    head = struct.pack("<6Q", *policy) + desc + b"\x7e"*16 + b"\xc3"*16
    tail = b"\x3c"*16
    payload = head + base + tail
    linked = report["linked"]
    fx, = [step["effects"] for step in linked["_start"]["proof"]["steps"] if step["binding"] == "result"]
    edge = None
    if any(invalid):
        edge = fx["failure_edges"][invalid.index(True)]["pc"]
        rc, after = 3, base  # runner sentinel for the error wait, no serial line
        pcs, reads, writes = [], 0, 0
    else:
        rc, after = oracle(base, (desc + b"\x7e"*16)[:available], (s, r), (d, w) if present else None)
        pcs, reads, writes = path(linked, desc, policy)
        assert reads == writes == (struct.unpack("<QIHH", desc)[1] if rc == 1 else 0)
    raw, _, post, _ = drive(work, image, report, payload, exit_code=int(edge is not None),
                             expected_final=head+after+tail)
    actual = (work/"uart.out").read_bytes()
    check_serial(actual, rc)
    if actual:
        must_fail(check_serial, actual[:-1], rc)
        assert struct.unpack_from("<Q", (work/"frame.bin").read_bytes(), 8)[0] == rc
    trace = [int(re.match(r"^Trace 0: \S+ \[[0-9a-f]+/([0-9a-f]+)/", line)[1], 16)
             for line in (work/"exec.log").read_text().splitlines()]
    opts = dict(expansions={"copy_message": pcs}, error_edge=edge)
    match_path(trace, report, **opts)
    must_fail(match_path, trace[:-1], report, **opts)
    print(policy, actual.decode().strip() or "POLICY ERROR", "stores", writes, "tail", after[88:96].hex())
    return dict(policy=policy, serial=actual.decode(), image=sha(raw), reads=reads, stores=writes,
                before=base.hex(), after=after.hex(), error_edge=edge, registers=post, pcs=len(trace))


def main():
    out = Path(sys.argv[1])
    image = (out/"image.elf").resolve()
    cert = json.loads((out/"audit.json").read_text())
    assert cert["certified"] and cert["image"]["sha256"] == sha(image.read_bytes())
    assert cert["autonomy"]["unattributed_rx_bytes"] == 0
    if "modules" in cert:
        view = cert["linked"]["copy_message"]["proof"]["sites"][0]["callee"]
        rule = cert["linked"][view]["proof"]["sites"][0]["callee"]
        required = {"_start", "copy_message", "copy_checked", view, rule}
        assert cert["max_stack"] == 176
    else:
        required = {"_start", "copy_message", "check_message", "range_fits"}
    assert {s["symbol"] for s in cert["provenance"]} == required
    if sys.argv[2:] == ["verify"]:
        reopened = json.loads((out/"reopened.json").read_text())
        assert reopened["certified"] and reopened["image"] == cert["image"]
        assert reopened["provenance"] == cert["provenance"]
        print("Reaudited", cert["autonomy"]["code_bytes"]//4, "Zero instructions", sha(image.read_bytes()))
        return
    machine(out)
    results = []
    for i, (desc, policy) in enumerate(trials()):
        work = out / f"boot-{i:02}"
        work.mkdir()
        results.append(trial(work, cert, image, desc, policy))
    assert len({r["image"] for r in results}) == 1
    assert len({(out/f"boot-{i:02}/initial.input").read_bytes()[48:] for i in range(5)}) == 1
    assert [r["stores"] for r in results[:5]] == [8, 0, 0, 0, 0]
    save(out/"results.json", results)
    print(len(results), "boots · complete traces, guards and arena checked")


if __name__ == "__main__":
    main()
