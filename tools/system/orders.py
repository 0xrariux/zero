# SPDX-License-Identifier: GPL-3.0-only
"""Independent object model vs. six operations requested by two real EL0 callers."""

from collections import Counter
from itertools import permutations

from lab import checked, words
from link import build, load, rejects, save


def schedules():
    for order in permutations("RNTFPB"):
        r, n, t, f, p, _ = map(order.index, "RNTFPB")
        if r < n < min(t, f):
            yield (
                "".join(order),
                (
                    "before_revoke"
                    if p < r
                    else "before_reuse"
                    if p < n
                    else "after_reuse"
                ),
            )


def oracle(order, values):
    # A queue entry owns a snapshot of the resolved object and bytes.
    rights = {1: 0}
    pending = (0, values[0])
    committed = []
    status = []
    for op in order:
        code = 0
        if op == "R":
            del rights[1]
        elif op == "N":
            rights[2] = 2
        elif op in "TF":
            ref = 1 if op == "T" else 2
            if ref not in rights:
                code = 2
            elif pending is not None:
                code = 5
            else:
                pending = (rights[ref], values[2])
        elif op == "P":
            assert pending and pending[0] == 0
            committed.append(pending)
            pending = None
        elif op == "B":
            committed.append((1, values[1]))
        status.append(code)
    # A retries once when the first F saw a full slot.
    if pending is None:
        assert status[order.index("F")] == 5
        pending = (rights[2], values[2])
    committed.append(pending)
    return status, committed


def evidence(order, values, a, b, service, s, traps):
    status, committed = oracle(order, values)
    assert a[72:78] == tuple(map(ord, order)) and a[64:70] == tuple(status)
    assert a[90:95] == (values[0], values[2], 0, 9, 2) and b[1] == values[1]
    assert service[1] == 3 and service[2:5] == tuple(i for i, _ in committed)
    assert service[128:131] == tuple(values)
    assert s[20:25] == (0, 1, 2, 1, 0) and s[28] == 3 and s[32:34] == (0, 0)
    return status, committed


def actions(traps, code):
    # Read the generation loaded into the invoke sequence from the linked
    # MOVZ and MOV. SVC ELR points to the following instruction.
    def word(pc):
        return int.from_bytes(bytes.fromhex(code[hex(pc)][2]), "little")

    assert traps[0][:2] == (0, 0x56000032)
    result = []
    for who, esr, _, elr, *_ in traps[1:]:
        assert esr >> 26 == 21
        n = esr & 65535
        if who == 1 and n in (55, 56, 50):
            result.append({55: "R", 56: "N", 50: "B"}[n])
        if who == 0 and n == 50:
            mov = word(elr - 44)
            assert mov & 0xFFE0001F == 0xD2800009 and word(elr - 40) == 0xAA0903F1
            result.append({1: "T", 2: "F"}[mov >> 5 & 65535])
        if who == 0 and n == 51:
            result.append("P")
    return "".join(result)


def replay(out, full):
    orders = dict(schedules())
    counts = Counter(orders.values())
    assert len(orders) == 60 and counts == dict(
        before_revoke=12, before_reuse=12, after_reuse=36
    )
    program = build("orders", out)
    seen = set()
    results = {}
    code = load(out / "instructions.json")
    for number, (order, phase) in enumerate(orders.items()):
        values = [1000 + number, 2000 + number, 3000 + number]
        oracle(order, values)
        if not full and phase in seen:
            continue
        folder = out / order
        cfg = [
            7101,
            0,
            values[1],
            0,
            0,
            0,
            0,
            0,
            *map(ord, order),
            values[0],
            values[2],
            0,
        ]
        ram, s, traps = checked(folder, program, cfg, 25, phase not in seen)
        data = words(ram["backing"])
        a, b, server = data[:1024], data[8192:9216], data[16384:17408]
        status, writes = evidence(order, values, a, b, server, s, traps)
        suffix = ("F" if status[order.index("F")] == 5 else "") + "PRNF"
        assert actions(traps, code) == order + suffix
        if phase not in seen:
            rejects(
                lambda: evidence(
                    order, values, a, b, server[:128] + (0,) + server[129:], s, traps
                )
            )
            log = load(folder / "switches.json")
            stores = [
                (x["offset"] // 8 - 128, x["value"])
                for x in log
                if x["stop"] == "store" and x["offset"] >= 1024
            ]
            assert stores == writes
        seen.add(phase)
        results[order] = dict(status=status, writes=writes, phase=phase)
        save(folder / "result.json", results[order])
    for n, name in enumerate(["lost", "removed"], 1):
        ram, s, traps = checked(
            out / name,
            program,
            [7101, 0, 0, n, 0, 0, 0, 0, *([0] * 6), 4000, 5000, n],
            25,
            True,
        )
        a = words(ram["backing"])
        assert s[23] == 0 and not any(s[32:34]) and s[28] == 0
        assert not any(a[16384 + 128 : 16384 + 131])
        if n == 1:
            assert a[95:97] == (8, 8)
        else:
            assert s[11] == s[27] == 1 and a[97:99] == (1, 0) and s[20] == 0
    save(out / "orders.json", results)
    print(
        "60 modeled orders",
        dict(counts),
        len(results),
        "executed in QEMU, lost receiver and abandoned waiter checked",
    )
