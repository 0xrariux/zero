# SPDX-License-Identifier: GPL-3.0-only
"""Read live TCG state over an inherited, anonymous socket. No target writes."""

import hashlib
import struct
import time

import mmu
from link import load, save
from observe import channel as channel


def observe(sock, vm, mem, folder, image, mode=True):
    instructions = load(image.parent / "instructions.json")
    meta = load(image.parent / "units.json")
    sym = meta["object"]["symbols"]
    ops = {int(pc, 0): row[1] for pc, row in instructions.items()}
    irq = meta["object"]["vectors"][9]
    kernel = [name for sec, name, _, _ in meta["object"]["lines"] if sec == "kernel"]
    stops = {0x40210400: "sync", 0x40210480: "irq"}
    for pc, op in ops.items():
        if op == "mrs x9, TTBR0_EL1":
            stops[pc + 4] = "root"
        if op in ("eret", "wfi"):
            stops[pc] = op
        if op == "str x9, [sp, #280]":
            stops[pc + 4] = "saved"
        if 0x41002000 <= pc < 0x41003000 and op in ("str x9, [x10]", "strb w9, [x10]"):
            stops[pc] = "store"
    if "schedule" in sym:
        stops[0x40200000 + sym["schedule"][1]] = "schedule"

    def read(n=1):
        if time.monotonic() > vm.deadline:
            raise TimeoutError("live observer timed out")
        block = sock.recv(n)
        if not block:
            raise EOFError("short debugger stream")
        return block

    def packet(command):
        data = command.encode()
        sock.sendall(b"$" + data + b"#" + ("%02x" % (sum(data) & 255)).encode())
        assert read() == b"+" and read() == b"$"
        response = bytearray()
        while (v := read()) != b"#":
            response += v
            assert len(response) <= 4096
        assert int(read() + read(), 16) == sum(response) & 255
        sock.sendall(b"+")
        return response.decode()

    def regs():
        return struct.unpack("<33QI", bytes.fromhex(packet("g")))

    def watch(pc, on):
        assert packet(("Z" if on else "z") + f"1,{pc:x},4") == "OK"

    def advance(cmd):
        reason = packet(cmd)
        assert reason.startswith(("T05", "S05")), reason
        return regs()

    def frame():
        return struct.unpack("<36Q", mem("live.frame", 0x40404000 - 288, 288))

    vm.deadline = time.monotonic() + 60
    assert packet("?").startswith(("T05", "S05"))
    for pc in stops:
        watch(pc, True)
    log = []
    incoming = None
    restored = 0
    pending = {}
    selected = None
    next_task = None
    previous = None
    for _ in range(4096):
        r = advance("c")
        pc = r[32]
        kind = stops[pc]
        s = struct.unpack("<32Q", mem("live.state", 0x40500000, 256))
        if kind == "wfi":
            assert pc < 0x40200000 + sym["failed"][1] and not pending, (
                f"halt at {pc:#x}, IRQs {s[2]}, synchronous exceptions {s[3]}, "
                f"pending tasks {sorted(pending)}, service stores "
                f"{sum(row['stop'] == 'store' for row in log)}"
            )
            break
        who, count = s[0], s[14]
        ready = s[16 : 16 + count]
        assert count in (2, 3) and who < count
        row = dict(
            stop=kind, at=hex(pc), task=who, states=ready, queue=s[24], generation=s[20]
        )
        log.append(row)
        assert r[33] & 0x3CF == 0x3C5 or kind == "store"
        if kind in ("sync", "irq"):
            assert incoming is None and r[31] == 0x40404000
            incoming = r[:31]
        if kind == "schedule":
            next_task = choose(who, ready)
        if kind == "root":
            assert r[9] == 0x40700000 + who * 65536
            if selected is not None and meta["spec"]["stage"] != 23:
                assert who == next_task
            selected = who
            assert ready[who] == 0
            tables = mem("live.tables", 0x40700000, 196608)
            mmu.policy([mmu.walk(tables, i) for i in range(count)])
            digest = hashlib.sha256(tables).hexdigest()
            if previous is None:
                (folder / "active.tables").write_bytes(tables)
                previous = digest
            assert digest == previous
            row.update(root=hex(r[9]), tables=digest)
        if kind == "saved":
            f = frame()
            assert incoming == f[:31]
            incoming = None
            row["progress"] = list(
                struct.unpack("<Q", mem("live.A", 0x42000000, 8))
                + struct.unpack("<Q", mem("live.B", 0x42010000, 8))
            )
            assert r[31] == 0x40404000 - 288 and who == selected and not ready[who]
            assert f[33] & 15 == 0 and f[31] == 0x41021000
            if kernel[(pc - 0x40200000) // 4 - 1] == irq:
                assert who not in pending
                pending[who] = f[:34]
                row["irq"] = True
            row.update(frame=f)
        if kind == "eret":
            f = frame()
            assert who == selected and not ready[who]
            assert r[:31] == f[:31] and r[31] == 0x40404000
            if who in pending:
                assert pending.pop(who) == f[:34]
                restored += 1
            assert 0x41000000 + who * 4096 <= f[32] < 0x41001000 + who * 4096
            assert f[33] & 0x3CF == 0 and f[31] == 0x41021000
            if who == 0 and f[0] == 1 and f[32] == 0x41000000 and s[11]:
                assert not any(f[1:31]) and not f[33]
                assert not any(mem("fresh.private", 0x42000000, 12288))
                row["restart"] = s[11]
            row["return"] = f[:34]
        if kind == "store":
            assert who == selected == 2 and r[33] & 15 == 0 and not ready[who]
            width = 8 if ops[pc].startswith("str ") else 1
            offset = r[10] - 0x41010000
            assert 0 <= offset <= 8192 - width
            row.update(offset=offset, value=r[9] % 2 ** (8 * width), width=width)
        watch(pc, False)
        after = advance("s")
        if kind == "eret":
            assert after[:33] == f[:33] and (after[33] ^ f[33]) & 0xF00003CF == 0, (
                after,
                f,
            )
            assert after[31] == 0x41021000 and after[33] & 15 == 0
        if kind == "store":
            assert (
                int.from_bytes(mem("live.value", 0x42020000 + offset, width), "little")
                == row["value"]
            )
        watch(pc, True)
    else:
        raise AssertionError("missing terminal halt")
    for pc in stops:
        watch(pc, False)
    assert incoming is None
    assert restored == s[2], (restored, s[2])
    assert previous and any(t["stop"] == "eret" for t in log)
    save(folder / "switches.json", log)
    print(
        "live stops",
        len(log),
        "roots",
        sum(t["stop"] == "root" for t in log),
        "IRQ restored",
        restored,
        "service stores",
        sum(t["stop"] == "store" for t in log),
    )


def choose(current, states):
    """Minimum positive cyclic distance among runnable tasks, or idle."""
    n = len(states)
    return min(
        (i for i, v in enumerate(states) if v == 0),
        key=lambda i: (i - current - 1) % n,
        default=None,
    )


def explore(n, depth=7):
    """Enumerate finite status sequences. Keep multiplicity when states merge."""
    from collections import Counter

    initial = (0,) * n
    frontier = Counter({(n - 1, initial): 1})
    seen = set(frontier)
    transitions = 0
    counts = []
    for _ in range(depth):
        reached = Counter()
        for (cursor, states), multiplicity in frontier.items():
            ordered = [
                (cursor + k) % n
                for k in range(1, n + 1)
                if not states[(cursor + k) % n]
            ]
            assert len(ordered) == len(set(ordered)) == states.count(0)
            running = choose(cursor, states)
            assert running == (ordered[0] if ordered else None)
            changes = []
            if running is not None:
                # IRQ, block, exit or synchronous fault.
                changes.extend((running, t) for t in (0, 1, 2, 3))
            # Independent wake or restart. Repeated wakes of ready slots are inert.
            changes.extend((i, 0) for i, v in enumerate(states) if v in (1, 3))
            for i, new in changes:
                result = states[:i] + (new,) + states[i + 1 :]
                new_cursor = running if running is not None else cursor
                chosen = choose(new_cursor, result)
                assert (
                    chosen is None
                    and 0 not in result
                    or chosen is not None
                    and result[chosen] == 0
                )
                reached[new_cursor, result] += multiplicity
                transitions += 1
        counts.append(sum(reached.values()))
        seen.update(reached)
        frontier = reached
    print(
        "scheduler",
        n,
        "slots, depth",
        depth,
        "states",
        len(seen),
        "expanded edges",
        transitions,
        "path counts",
        counts,
    )
    return counts


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions")
    for n in (2, 3):
        explore(n)
