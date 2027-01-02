# SPDX-License-Identifier: GPL-3.0-only
"""Separate the detector output, acknowledged deliveries and journal writes."""

import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools/system"))
from lab import checked, words
from link import SRC, build, load, read_sections, save, sha
from receipt import reopen, seal

if not __debug__:
    raise SystemExit("Enable assertions")


def detect(values):
    # Find runs in the input, without importing the guest decision function.
    previous = None
    run = 0
    ready = True
    events = []
    for pos, value in enumerate(values, 1):
        high = value >= 8
        run = run + 1 if high == previous else 1
        previous = high
        if run == 3:
            if high and ready:
                events.append(pos)
            ready = not high
    return events


def case(program, name, samples, *, revoke=False, capacity=2, duplicate=False):
    image = program[0]
    folder = image.parent / name
    data = [9001, 0, int(revoke), capacity, 0, 0, 0, 0, *samples, int(duplicate)]
    assert len(samples) == 13 and len(data) == 22
    ram, s, traps = checked(folder, program, data, 25, True)
    base = words(ram["backing"])
    a, b, journal = base[:1024], base[8192:9216], base[16384:17408]
    assert a[0] == samples[-1] and a[2] == 13 and list(a[32:45]) == samples
    assert s[16:19] == (2, 2, 2) and s[24] == 0 and s[32:34] == (0, 0)
    detected = detect(samples)
    assert a[9] == len(detected) and list(a[80 : 80 + a[9]]) == detected
    attempts = detected.copy()
    if duplicate:
        attempts.insert(1, attempts[0])
    assert list(a[96 : 96 + a[10]]) == attempts
    sent = []
    replies = []
    stored = []
    calls = []
    delivered = []
    fault = capacity == 9
    for value in attempts:
        calls.append((0, 50))
        if (revoke and stored) or (fault and delivered):
            sent.append(8 if fault else 2)
            replies.append(0)
            continue
        sent.append(0)
        calls.extend([(0, 51), (2, 52)])
        delivered.append(value)
        if fault:
            calls.append((2, "abort"))
            replies.append(8)
            continue
        calls.append((2, 53))
        if value in stored:
            replies.append(16)
        elif len(stored) == capacity:
            replies.append(17)
        else:
            stored.append(value)
            replies.append(0)
            if len(stored) == 1:
                calls.append((0, 54))
                if revoke:
                    calls.append((1, 55))
                calls.append((1, 54))
    calls.append((0, 57))
    actual = []
    for who, esr, far, *_ in traps:
        if esr >> 26 == 36:
            assert fault and who == 2 and esr == 0x9200000F and far == 0x42000000
            actual.append((who, "abort"))
        else:
            assert esr >> 26 == 21
            actual.append((who, esr & 65535))
    assert actual == calls, (actual, calls)
    assert list(a[112 : 112 + a[10]]) == sent and list(a[128 : 128 + a[10]]) == replies
    assert a[11] == len(stored) and b[:3] == (
        int(revoke),
        int(bool(stored)),
        int(revoke),
    )
    assert (s[20], s[21], s[22], s[23]) == (
        int(not revoke),
        1,
        int(revoke),
        int(not fault),
    )
    assert s[28] == len(delivered) - int(fault)
    assert (s[34], s[36], s[38], s[40]) == (0, 8, 1, 0)
    assert s[64:72] == (delivered[-1], 0, 0, 0, 0, 0, 0, 0)
    # Check all private journal data, including unused slots and the inbox.
    expected = [0] * 1024
    expected[0] = capacity
    expected[1] = len(stored)
    expected[64] = delivered[-1]
    expected[128 : 128 + len(stored)] = stored
    assert list(journal) == expected
    log = load(folder / "switches.json")
    writes = [
        (r["offset"], r["width"], r["value"]) for r in log if r["stop"] == "store"
    ]
    assert writes == [
        entry
        for i, v in enumerate(stored)
        for entry in ((1024 + 8 * i, 8, v), (8, 8, i + 1))
    ]
    inputs = [
        r["frame"][:5]
        for r in log
        if r["stop"] == "saved" and not r.get("irq") and r["frame"][34] == 0x56000032
    ]
    assert inputs == [[0, 1, 0, 384, 8]] * len(attempts)
    if fault:
        (denied_read,) = [
            r
            for r in log
            if r["stop"] == "saved"
            and not r.get("irq")
            and r["frame"][34] == 0x9200000F
        ]
        assert (
            denied_read["task"] == 2
            and denied_read["progress"][0] == samples[detected[0] - 1]
        )
    # An untouched reply word after a transport refusal is not an acknowledgement.
    observed_replies = [
        None if status else value for status, value in zip(sent, replies, strict=True)
    ]
    report = {
        "detected": detected,
        "attempts": attempts,
        "send_status": sent,
        "replies": observed_replies,
        "journal": stored,
        "calls": calls,
        "writes": writes,
        "elf": sha(image),
        "service_fault": fault,
    }
    save(folder / "alerts.json", report)
    seal(folder, Path(__file__).resolve())
    reopen(folder)
    denied = [v for v, st in zip(attempts, sent) if st == 2]
    print(
        name,
        "detected",
        detected,
        "journal",
        stored,
        "revoked",
        denied,
        "send",
        sent,
        "replies",
        observed_replies,
        flush=True,
    )
    print("Boot", folder)
    return report


def compare(original, changed, roles):
    old, new = (
        read_sections((d / "image.elf").read_bytes()) for d in [original, changed]
    )
    for key in [
        "system.o",
        "system.s",
        "provider/copy_checked.o",
        "layout.ld",
        *(role + ".o" for role in roles),
    ]:
        assert sha(original / key) == sha(changed / key), key
    for section in ["kernel", "vectors", *roles]:
        assert old["." + section] == new["." + section]
    assert sha(original / "a.o") != sha(changed / "a.o")
    assert sha(original / "image.elf") != sha(changed / "image.elf")


def main():
    out = Path(tempfile.mkdtemp(dir=ROOT / "target", prefix="alerts-"))
    print("Evidence", out, flush=True)
    original = build("orders", out / "orders")
    program = build("alerts", out / "alerts")
    compare(original[0].parent, program[0].parent, [])
    first = [0, 7, 0, 8, 8, 8, 8, 7, 0, 0, 8, 8, 8]
    second = [8, 8, 8, 7, 7, 8, 7, 7, 7, 8, 8, 8, 7]
    assert detect(first) == [6, 13] and detect(second) == [3, 12]
    kept = case(program, "kept", first)
    revoked = case(program, "revoked", first, revoke=True)
    assert kept["elf"] == revoked["elf"] and revoked["journal"] == [6]
    case(program, "different", second)
    case(program, "early-revoke", second, revoke=True)
    case(program, "duplicate", first, duplicate=True)
    case(program, "capacity", first, capacity=1)
    case(program, "private", first, capacity=9)
    # A new sample sequence and two edge cases for acknowledgement order.
    third = [2, 11, 10, 9, 0, 1, 1, 6, 9, 9, 11, 0, 0]
    assert detect(third) == [4, 11]
    case(program, "shifted", third, revoke=True)
    case(program, "duplicate-full", third, capacity=1, duplicate=True)
    case(program, "no-space", third, capacity=0)
    # Relink a valid alternative threshold in isolation. Keep the executable used
    # for the observations above and its sources intact.
    src = out / "sources/systems"
    src.mkdir(parents=True)
    spec = load(SRC / "alerts.json")
    for item in [
        "alerts.json",
        "platform.json",
        *spec["transfer"],
        *(x + ".zero" for x in spec["order"]),
    ]:
        (src / item).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(SRC / item, src / item)
    rule = src / "decision.zero"
    rule.write_text(rule.read_text().replace("get(state, 1) < 8", "get(state, 1) < 9"))
    variant = build("variant", out / "variant", src / "alerts.json")
    compare(program[0].parent, variant[0].parent, ["b", "service"])
    print(
        "Detector rule changes only A. Kernel, vectors and copy provider unchanged",
        sha(out / "alerts/system.o"),
    )


if __name__ == "__main__":
    main()
