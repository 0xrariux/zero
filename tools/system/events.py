# SPDX-License-Identifier: GPL-3.0-only
"""Cross-check complete QEMU EL1 exception records against guest RAM."""

import re
import struct
from link import load, save
from profile_data import MAP


def words(data):
    return struct.unpack(f"<{len(data) // 8}Q", data)


def records(text):
    lines = text.splitlines()
    assert text.endswith("\n")
    result = []
    while lines:
        assert len(lines) >= 6
        head, origin, esr, spsr, elr, vector = lines[:6]
        del lines[:6]
        irq = head == "Taking exception 5 [IRQ] on CPU 0"
        assert irq or head == "Taking exception 2 [SVC] on CPU 0"
        assert origin == "...from EL1 to EL1"
        slot = 5 if irq else 4
        assert (
            vector == f"...to EL1 PC {MAP['vectors'][0] + slot * 128:#x} PSTATE 0x3c5"
        )
        assert re.fullmatch(r"\.\.\.with ESR 0x[0-9a-f]+/0x[0-9a-f]+", esr)

        def number(line, key):
            assert re.fullmatch(rf"\.\.\.with {key} 0x[0-9a-f]+", line)
            return int(line.split()[-1], 16)

        ps = number(spsr, "SPSR")
        pc = number(elr, "ELR")
        assert ps & 0x3CF == (0x345 if irq else 0x3C5)
        returned = bool(lines and lines[0].startswith("Exception return"))
        if returned:
            assert (
                lines.pop(0)
                == f"Exception return from AArch64 EL1 to AArch64 EL1 PC {pc:#x}"
            )
        result.append(
            dict(
                irq=irq,
                pc=pc,
                ps=ps,
                esr=int(esr.split("/")[-1], 16),
                returned=returned,
            )
        )
    return result


def exceptions(folder, ram, image, svc=7):
    events = records((folder / "interrupts.log").read_text())
    s = words(ram["state"])
    assert events and not events[0]["irq"] and events[0]["esr"] == 0x56000000 + svc
    assert s[3] == svc and s[4] == int(svc != 7)
    assert all(v["returned"] for v in events)
    assert len(events) == s[2] + 1 and s[2] <= 384
    flow = load(image.parent / "flow.json")
    live = folder / "live.json"
    if live.exists():
        observations = load(live)
        assert len(observations) == len(events)
        for o, e in zip(observations, events, strict=True):
            assert o["frame"][32:34] == [e["pc"], e["ps"]]
            assert o["kind"] == ("irq" if e["irq"] else "sync")
    for j, e in enumerate(events[1:]):
        assert e["irq"] and e["pc"] in flow["irq_eligible"]
        assert s[1025 + 4 * j : 1027 + 4 * j] == (e["pc"], e["ps"])
    save(folder / "events.json", events)
    return events[1:]
