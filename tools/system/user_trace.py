# SPDX-License-Identifier: GPL-3.0-only
"""Cross-check the TCG exception stream against the EL1 logs and live samples."""

import re

from events import words
from link import load, rejects, save, sha


IRQ_START = 128
IRQ_LIMIT = 640


def interrupts(state):
    """EL0 profiles reserve four words per IRQ before the document log."""
    assert 0 <= state[2] <= IRQ_LIMIT
    end = IRQ_START + 4 * state[2]
    assert not any(state[end : IRQ_START + 4 * IRQ_LIMIT])
    return [state[j : j + 4] for j in range(IRQ_START, end, 4)]


def records(trace, state, traps, code):
    samples = interrupts(state)
    assert trace.endswith("\n")
    lines = trace.splitlines()
    result = []
    irq_count = sync_count = 0
    returned = []
    selected = None

    def address(line, name):
        assert re.fullmatch(rf"\.\.\.with {name} 0x[0-9a-f]+", line), line
        return int(line.split()[-1], 16)

    while lines:
        assert len(lines) >= 1
        ret = lines.pop(0)
        assert re.fullmatch(
            r"Exception return from AArch64 EL1 to AArch64 EL0 PC 0x[0-9a-f]+", ret
        ), ret
        pc = int(ret.split()[-1], 16)
        selected = (pc - 0x41000000) // 4096
        assert 0 <= selected < state[14] and hex(pc) in code
        returned.append(pc)
        assert len(lines) >= 6
        head, origin, cause = lines[:3]
        del lines[:3]
        assert origin == "...from EL0 to EL1"
        assert re.fullmatch(r"\.\.\.with ESR 0x[0-9a-f]+/0x[0-9a-f]+", cause)
        irq = head == "Taking exception 5 [IRQ] on CPU 0"
        esr = int(cause.split("/")[-1], 16)
        far = None
        if not irq:
            expected = {
                36: "4 [Data Abort]",
                32: "3 [Prefetch Abort]",
                7: "1 [Undefined Instruction]",
                21: "2 [SVC]",
            }
            assert esr >> 26 in expected
            assert head == f"Taking exception {expected[esr >> 26]} on CPU 0"
            if esr >> 26 in (32, 36):
                far = address(lines.pop(0), "FAR")
        assert len(lines) >= 3
        ps = address(lines.pop(0), "SPSR")
        elr = address(lines.pop(0), "ELR")
        assert ps & 0x3CF == 0
        slot = 9 if irq else 8
        assert lines.pop(0) == f"...to EL1 PC {0x40210000 + 128 * slot:#x} PSTATE 0x3c5"
        if irq:
            assert irq_count < len(samples)
            assert tuple(samples[irq_count][1:]) == (elr, ps, selected)
            irq_count += 1
        else:
            assert sync_count < len(traps)
            who, c, f, p, s, sp = traps[sync_count]
            assert (who, c, p, s, sp) == (selected, esr, elr, ps, 0x41021000)
            assert far is None or far == f
            sync_count += 1
            if esr >> 26 == 21:
                assert code.get(hex(elr - 4), [None, None])[1] == f"svc #{esr & 65535}"
            if esr >> 26 in (36, 7):
                op = code.get(hex(elr), [None, None])[1]
                assert op == (
                    "fmov d0, xzr"
                    if esr >> 26 == 7
                    else "str xzr, [x9]"
                    if esr & 64
                    else "ldr x10, [x9]"
                )
        if irq or esr >> 26 != 32:
            assert (elr - 0x41000000) // 4096 == selected and hex(elr) in code
        else:
            assert elr == far == 0x41010000
        result.append(
            dict(task=selected, start=pc, irq=irq, pc=elr, ps=ps, far=far, esr=esr)
        )
    assert (
        result
        and (irq_count, sync_count) == tuple(state[2:4])
        and sync_count == len(traps)
    )
    return result


def compare_live(log, events, tables):
    assert log and [x["stop"] for x in log if x["stop"] in ("irq", "sync")] == [
        "irq" if e["irq"] else "sync" for e in events
    ]
    switches = [x for x in log if x["stop"] == "root"]
    assert switches and all(
        x["tables"] == tables and int(x["root"], 0) == 0x40700000 + 65536 * x["task"]
        for x in switches
    )
    starts = [x for x in log if x["stop"] == "eret"]
    saves = [x for x in log if x["stop"] == "saved"]
    for entry, ret, evt in zip(saves, starts, events, strict=True):
        assert ret["task"] == entry["task"] == evt["task"]
        assert ret["return"][32] == evt["start"]
        assert entry["frame"][32:34] == [evt["pc"], evt["ps"]]
        assert ret["states"][ret["task"]] == 0
        assert entry.get("irq", False) == evt["irq"]
        if not evt["irq"]:
            assert entry["frame"][34] == evt["esr"]
    return saves


def inspect(folder, ram, stage):
    state = words(ram["state"])
    traps = [state[i : i + 6] for i in range(5120, 5120 + state[3] * 6, 6)]
    trace = (folder / "interrupts.log").read_text()
    code = load(folder.parent / "instructions.json")
    events = records(trace, state, traps, code)
    rejects(lambda: records(trace[:-1], state, traps, code))
    rejects(
        lambda: records(trace[: trace.rfind("Exception return")], state, traps, code)
    )
    save(folder / "events.json", events)
    live = folder / "switches.json"
    if live.exists():
        log = load(live)
        assert (folder / "active.tables").read_bytes() == ram["tables"]
        digest = sha(folder / "active.tables")
        saves = compare_live(log, events, digest)
        rejects(
            lambda: compare_live(
                [r for r in log if r["stop"] != "saved"], events, digest
            )
        )
        if stage != 23:
            from switches import choose

            for i, row in enumerate(log):
                if row["stop"] == "schedule":
                    candidate = choose(row["task"], row["states"])
                    next_row = log[i + 1] if i + 1 < len(log) else None
                    if candidate is None:
                        assert next_row is None
                    else:
                        assert (
                            next_row
                            and next_row["stop"] == "root"
                            and next_row["task"] == candidate
                        )
        if stage == 23:
            # One full group per turn. Check both private physical words at each exception.
            size = len(saves) // 4
            assert size in (7, 10)
            other = sorted(
                int(k, 0)
                for k, v in code.items()
                if v[1] == "ldr x10, [x9]" and 0x41000050 < int(k, 0) < 0x41001000
            )
            assert len(other) == 3
            for turn in range(4):
                group = saves[turn * size : turn * size + size]
                assert [x["progress"] for x in group] == [
                    [11 * (turn + 1), 23 * turn]
                ] * (size - 1) + [[11 * (turn + 1), 23 * (turn + 1)]]
                assert [x["frame"][32] for x in group] == [
                    0x41000028,
                    0x41000034,
                    0x41000040,
                    0x4100004C,
                    0x41000050,
                    *other[: size - 7],
                    0x41010000,
                    0x41001044,
                ]
            assert any(row[1] == "br x9" for row in code.values())
        if stage == 24:
            a, b, c = saves[:3]
            assert (
                a["irq"] and b["irq"] and [a["task"], b["task"], c["task"]] == [0, 1, 0]
            )
            assert 0 < a["progress"][0] < 12000 and a["progress"][1] == 0
            assert a["progress"][0] == b["progress"][0] and 0 < b["progress"][1] < 3000
            assert c["progress"][0] > a["progress"][0]
            assert events[2]["start"] == events[0]["pc"]
            assert all(
                not row[1].startswith(("svc ", "wfi", "wfe", "yield"))
                for pc, row in code.items()
                if 0x41000000 <= int(pc, 0) <= events[0]["pc"]
            )
            assert any(row.get("restart") == 1 for row in log)
            print(
                "A interrupted",
                a["progress"],
                hex(events[0]["pc"]),
                "B ran",
                b["progress"],
                "A resumed",
                hex(events[2]["start"]),
                c["progress"],
            )
    return events
