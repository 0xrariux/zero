# SPDX-License-Identifier: GPL-3.0-only
"""Compare the timer application and a separate one-boot logic batch to a window oracle."""

from collections import Counter
from itertools import product
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools/system"))
from link import build, load, save, sha
from machine import run
from events import words, exceptions
from vector_alignment import check_vector_alignment

CASES = {
    "history": ([0, 7, 0, 8, 8, 8, 8, 7, 0, 0, 8, 8, 8], (6, 13)),
    "interrupted": ([8, 8, 8, 7, 7, 8, 7, 7, 7, 8, 8, 8, 7], (3, 12)),
    "high": ([8] * 13, (3,)),
    "low": ([7] * 13, ()),
    "short": ([8, 8, 7, 8, 8, 7, 8, 8, 7, 8, 8, 7, 8], ()),
}


def reference(samples):
    alerts = []
    armed = True
    for end in range(3, len(samples) + 1):
        window = samples[end - 3 : end]
        if armed and min(window) >= 8:
            alerts.append(end)
            armed = False
        elif max(window) < 8:
            armed = True
    return tuple(alerts), armed


def decision(image):
    src = sha(ROOT / "systems/decision.zero")
    assert load(image.parent / "binding.json")["inputs"]["decision.zero"] == src
    return src


def batch(out, same_source):
    image, verify = build("decision_batch", out / "decision_batch")
    assert decision(image) == same_source
    d = image.parent / "binary"
    d.mkdir()
    ram = run(d, image, verify, bytes(8))
    assert not (d / "interrupts.log").read_bytes()
    s = words(ram["state"])
    assert s[12] == 8192 and s[0] == 13
    results = struct.unpack_from("<8192H", ram["state"], 4096)
    histogram = Counter()
    for seq, (samples, bits) in enumerate(
        zip(product((7, 8), repeat=13), results, strict=True)
    ):
        alerts, armed = reference(samples)
        histogram[len(alerts)] += 1
        got = tuple(i + 1 for i in range(13) if bits & (1 << i))
        actual = (got, bool(bits & 8192))
        if bits >> 14 or actual != (alerts, armed):
            save(
                d / "first-difference.json",
                dict(
                    index=seq,
                    samples=samples,
                    expected=[alerts, armed],
                    guest=actual,
                    bits=bits,
                ),
            )
            raise AssertionError(f"first mismatch at {seq}")
    assert histogram == {0: 3136, 1: 4867, 2: 189}
    save(
        d / "comparison.json",
        dict(checked=len(results), decision=same_source, histogram=histogram),
    )
    print(histogram)
    print("8192 ordered lists and final states matched in one separate guest boot")


def trial(program, name, samples, period, capacity=2, delay=0, compare=True):
    image, verify = program
    d = image.parent / f"{name}-{period}-{capacity}-{delay}"
    d.mkdir()
    assert len(samples) == 13 and all(0 <= n < 2**64 for n in samples)
    ram = run(
        d, image, verify, struct.pack("<17Q", period, 0, capacity, delay, *samples)
    )
    events = exceptions(d, ram, image)
    s = words(ram["state"])
    n = s[0]
    assert s[15] == 62500000 and s[5] in (0, 1)
    if period:
        assert len(events) >= n == 13 and s[11] == 0
        # Each sample consumes the next published IRQ. The guest can lag behind.
        assert s[64:77] == tuple(range(1, 14))
        seen = s[96:109]
        assert list(seen) == sorted(seen)
        assert all(i <= count <= len(events) for i, count in enumerate(seen, 1))
        if delay:
            assert seen[0] > 1
        at_irq = s[1027 : 1024 + 4 * len(events) : 4]
        assert len(at_irq) == len(events) and list(at_irq) == sorted(at_irq)
        assert all(value <= min(12, j) for j, value in enumerate(at_irq))
        assert all(at_irq[seen[i] - 1] <= i for i in range(13))
    else:
        assert not events and n == 0 and s[11] == 1
        assert not any(s[64:77]) and not any(s[96:109])
    assert list(s[32 : 32 + n]) == samples[:n] and not any(s[32 + n : 45])
    assert s[9] <= capacity
    alerts = tuple(ram["arena"][64 : 64 + s[9]])
    armed = bool(s[5])
    if compare:
        expected, final = reference(samples[:n])
        assert (alerts, armed) == (expected[:capacity], final)
        assert s[10] == max(0, len(expected) - capacity)
    assert alerts == tuple(sorted(set(alerts))) and all(1 <= x <= n for x in alerts)
    arena = bytearray(4096)
    arena[63] = 165
    arena[64 + capacity] = 90
    arena[64 : 64 + len(alerts)] = bytes(alerts)
    assert ram["arena"] == arena
    save(
        d / "result.json",
        dict(
            binary=sha(image),
            period=period,
            irqs=len(events),
            consumed=n,
            capacity=capacity,
            alerts=alerts,
            armed=armed,
            refused=s[10],
            samples=s[32 : 32 + n],
            seen=s[96 : 96 + n],
        ),
    )
    print(
        f"{name} period={period} IRQs={len(events)} samples={n} alerts={list(alerts)} armed={armed} refused={s[10]}",
        flush=True,
    )


def main(args):
    out = Path(tempfile.mkdtemp(dir=ROOT / "target", prefix="tick-"))
    print("Evidence", out, flush=True)
    program = build("tick_alert", out / "tick_alert")
    source = decision(program[0])
    if args == ["custom"]:
        print("Custom policy. Checking delivery and journal structure only.")
        trial(program, "custom", CASES["history"][0], 2500, capacity=13, compare=False)
        return
    assert args in (["demo"], ["test"])
    if args == ["test"]:
        check_vector_alignment(program[0], ROOT / "systems/tick_alert.json")
    for name, (samples, expected) in CASES.items():
        assert reference(samples)[0] == expected
        for period in [2500, 4201] if args == ["test"] else [2500]:
            trial(program, name, samples, period)
    history = CASES["history"][0]
    trial(program, "disabled", history, 0)
    if args == ["test"]:
        trial(program, "delayed", history, 2500, delay=4096)
        trial(program, "backlog", history, 701, delay=4096)
        for capacity in (0, 1):
            trial(program, "short-journal", history, 2500, capacity=capacity)
        batch(out, source)
    print("Timer tests passed", sha(program[0]))


if __name__ == "__main__":
    main(sys.argv[1:])
