# SPDX-License-Identifier: GPL-3.0-only
"""End-to-end tests on real ELF images and deliberately separate offline mutations."""

from pathlib import Path
import shutil
import struct
import sys
import tempfile
from system_profile import ROOT, SRC, command

sys.path.insert(0, str(ROOT / "tools/system"))
from link import build, load, save, sha
from machine import run
from events import exceptions, records, words
from profile_data import MAP, FRAME
from vector_alignment import check_vector_alignment


def boot(program, label, values, **options):
    image, verify = program
    folder = image.parent / label
    folder.mkdir()
    ram = run(
        folder, image, verify, struct.pack(f"<{len(values)}Q", *values), **options
    )
    return folder, ram, words(ram["state"])


def must_fail(reason, operation):
    try:
        operation()
    except reason:
        return
    raise AssertionError("invalid test accepted")


def context(out):
    program = build(20, out / "20")
    folder, ram, s = boot(program, "context", [0])
    assert s[:2] == (4, MAP["vectors"][0]) and not any(ram["stack"])
    assert not (folder / "interrupts.log").read_bytes()
    must_fail(TimeoutError, lambda: boot(program, "expired", [0], timeout=0))
    command(
        "build",
        SRC / "20.json",
        out / "absent",
        env={"PATH": str(out / "empty")},
        why="rustc:",
    )
    # All serial writes must follow a bounded wait. Device instructions carry
    # their own barriers and the independent decoder verifies their width.
    ops = load(out / "20" / "instructions.json")
    writes = [i for i, (_, op, _) in enumerate(ops.values()) if op == "str w9, [x16]"]
    assert len(writes) == 8
    labels = [e[1] for e in ops.values()]
    destinations = []
    for i in writes:
        start = max(k for k in range(i) if labels[k].startswith("movz x16"))
        address = int(labels[start].split("#")[1]) + (
            int(labels[start + 1].split("#")[1].split(",")[0]) << 16
        )
        destinations.append(address - 0x09000000)
        assert labels[i + 1] == "dsb sy" and "dsb sy" in labels[i - 12 : i]
    assert destinations == [48, 56, 36, 40, 44, 48, 0, 0]
    assert labels.count("subs x10, x10, #1") == 4
    print("20  EL1, VBAR, bounded PL011, absent tool and expired deadline passed")


def memory(out):
    program = build(21, out / "21")
    for n, overflow in [(16, 0), (32, 0), (64, 0), (64, 2**64 - 1)]:
        poison = 0xFADEDEAD + n
        payload = [n, poison, *range(1, 9), overflow]
        folder, ram, s = boot(
            program,
            f"grant-{n}-{bool(overflow)}",
            payload,
            observe="bss" if n == 32 else False,
        )
        assert not (folder / "interrupts.log").read_bytes()
        assert s[:4] == (poison, 4096 - n, 4096, overflow or 4096)
        assert ram["bss"] == bytes(4096) and words(ram["data"])[0] == 0xA123
        assert words((folder / "post.rodata").read_bytes()) == (0xCAFE,)
        arena = bytearray(4096)
        arena[-n - 6] = 123
        arena[-n:] = struct.pack("<8Q", *payload[2:10])[:n]
        assert ram["arena"] == arena and not any(ram["stack"])
    print(
        "21  Dirty and cleared BSS observed, final 16/32/64 bytes, exhaustion and overflow passed"
    )


def compute(out):
    program = build(22, out / "22")
    image = program[0]
    check_vector_alignment(image, SRC / "22.json")
    useful = set()
    expected = 17
    for i in range(12000):
        expected = (expected * 3 ^ i) % (1 << 64)
    for period, other, observe in [
        (0, 0, False),
        (2500, 0, False),
        (4201, 0, False),
        (0, 1, False),
        (4201, 0, "irq"),
    ]:
        d, ram, s = boot(
            program,
            f"timer-{period}-{other}-{observe}",
            [period, other],
            observe=observe,
        )
        events = exceptions(d, ram, image, 7 + other)
        if other:
            assert not events and not any(s[5:9])
            continue
        assert s[5:9] == (12000, expected, 0xDEADBEEF76543210, 0x1122334455667788)
        assert s[15] == 62500000
        assert bool(period) == bool(events)
        if not period:
            continue
        assert len(events) >= 2
        progress = s[1024 : 1024 + 4 * len(events) : 4]
        assert list(progress) == sorted(progress) and any(
            0 < p < 12000 for p in progress
        )
        if not observe:
            assert (
                len(set(progress)) == len(progress)
                and 0 < progress[0] <= progress[-1] < 12000
            )
        instructions = load(image.parent / "instructions.json")
        for event in events:
            loc, op, _ = instructions[hex(event["pc"])]
            assert loc.startswith("compute.zero:")
            if not observe and op != "msr DAIFSet, #2":
                useful.add(event["pc"])
        if observe:
            print("Live IRQ frame comparisons", len(events))
        else:
            print(
                "22  period",
                period,
                "IRQs",
                len(events),
                "first progress",
                progress[:3],
            )
        trace = (d / "interrupts.log").read_text()
        must_fail(AssertionError, lambda: records(trace[:-5]))
        must_fail(
            AssertionError, lambda: records(trace.replace("to EL1 PC", "to EL0 PC", 1))
        )
        shortened = trace[: trace.rindex("Taking exception ")]
        damaged = out / ("short-" + d.name)
        damaged.mkdir()
        (damaged / "interrupts.log").write_text(shortened)
        must_fail(AssertionError, lambda: exceptions(damaged, ram, image))
    assert len(useful) >= 2
    print("Interrupted PCs", *[hex(pc) for pc in sorted(useful)])
    return image


def guard(out):
    src = out / "guard-source"
    shutil.copytree(SRC, src)
    timer = src / "timer.zero"
    # The acknowledged timer must really be pending before the nested exception.
    timer.write_text(
        timer.read_text().replace(
            "    n = get(state, 2)",
            "    put(state, 9, token)\n    svc(9)\n    n = get(state, 2)",
        )
    )
    m = src / "22.json"
    cfg = load(m)
    cfg["imports"]["timer"].append("svc")
    save(m, cfg)
    program = build("nested", out / "nested", m)
    image = program[0]
    check_vector_alignment(image, m)
    flow = load(image.parent / "flow.json")
    d, ram, s = boot(
        program,
        "fault",
        [2500, 0],
        observe="nested",
        terminal=flow["asynchronous"]["failed"],
    )
    events = records((d / "interrupts.log").read_text())
    assert [(e["irq"], e["returned"]) for e in events] == [
        (False, True),
        (True, False),
        (False, False),
    ]
    assert events[0]["esr"] == 0x56000007 and events[2]["esr"] == 0x56000009
    assert flow["nested_terminal"] == [events[2]["pc"] - 4]
    assert (
        (d / "nested.frame").read_bytes()
        == (d / "stopped.frame").read_bytes()
        == ram["stack"][-FRAME:]
    )
    first = words(ram["stack"][-FRAME:])
    assert first[32:34] == (events[1]["pc"], events[1]["ps"])
    assert first[21:23] == (0xDEADBEEF76543210, 0x1122334455667788)
    assert 0 < first[19] < 12000 and s[9] == 30 and s[2] == 0 and s[5] == 0
    print("IRQ 30 interrupted by SVC 9, terminal vector with one live frame")


def offline(out, image):
    src = out / "limits"
    shutil.copytree(SRC, src)
    m = src / "22.json"
    cfg = load(m)
    cfg["stack_bytes"] = FRAME
    save(m, cfg)
    command("build", m, out / "exact")
    assert command("audit", m, out / "exact")["binary"] == sha(image)
    cfg["stack_bytes"] = FRAME - 16
    save(m, cfg)
    command("audit", m, image.parent, why=f"needs {FRAME} bytes")
    cfg["stack_bytes"] = 16384
    save(m, cfg)
    # A missing guard cannot be replaced by the assumption of masked IRQs.
    v = src / "guard.zero"
    v.write_text(
        v.read_text().replace("failed guarded tick", "failed synchronous tick")
    )
    command("build", m, out / "unguarded", why="expected SP guard")
    # Change one LDP destination, leaving a valid A64 instruction. Never boot it.
    copy = out / "wrong-restore"
    copy.mkdir()
    for f in (
        "image.elf",
        "system.s",
        "system.o",
        "flow.json",
        "origins.json",
        "layout.ld",
        "binding.json",
        "units.json",
    ):
        shutil.copyfile(image.parent / f, copy / f)
    ins = load(image.parent / "instructions.json")
    pc = next(int(pc, 0) for pc, row in ins.items() if row[1].startswith("ldp x0,"))
    bad = bytearray(image.read_bytes())
    pos = struct.unpack_from("<Q", bad, 72)[0] + pc - MAP["kernel"][0]
    bad[pos] ^= 2
    (copy / "image.elf").write_bytes(bad)
    command("audit", SRC / "22.json", copy, why="modified image.elf")
    print(
        "Offline 288 accepted, 272 rejected, missing guard and wrong restore rejected"
    )


def main():
    out = Path(tempfile.mkdtemp(dir=ROOT / "target", prefix="stages-"))
    print("Evidence", out, flush=True)
    context(out)
    memory(out)
    image = compute(out)
    guard(out)
    offline(out, image)
    print("All three system stages passed")


if __name__ == "__main__":
    main()
