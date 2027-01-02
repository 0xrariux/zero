# SPDX-License-Identifier: GPL-3.0-only
"""Independent two-object machine. Input is chosen after linking."""

import random
import struct

from link import rejects, save
from user_trace import interrupts


def inputs(ticks):
    rng = random.Random(ticks)
    return [
        ticks,
        0,
        *struct.unpack("<16Q", b"\0" + rng.randbytes(63) + b"\1" + rng.randbytes(63)),
    ]


def model(config):
    a, b = map(bytearray, struct.unpack("64s64s", struct.pack("<16Q", *config[2:])))
    caps = {(0, 0): (1, 0, 7), (1, 1): (1, 1, 2)}
    docs = [bytearray(64), bytearray(64)]
    lengths = [0, 0]
    queue = bytearray(64)
    inbox = bytearray(64)
    phase = 0
    generation = 1
    channel = True
    rows = []

    def record(op, who, status, *args):
        row = [op, who, status, *args]
        row += [0] * (8 - len(row))
        row += [
            generation,
            caps.get((0, 0), (0, 0, 0))[2],
            int((1, 2) in caps),
            int(channel),
            phase,
        ]
        row += list(struct.unpack("<16Q", docs[0] + docs[1])) + lengths
        row += list(struct.unpack("<16Q", queue + inbox))
        rows.append(tuple(row))

    def send(who, slot, gen, obj, off=4080, n=64):
        nonlocal phase
        cap = caps.get((who, slot))
        data = [a, b][who]
        if not channel:
            code = 8
        elif (who, slot) not in [(0, 0), (1, 1), (1, 2)]:
            code = 1
        elif cap is None or cap[0] != gen:
            code = 2
        elif cap[1] != obj or not cap[2] & 2:
            code = 3
        elif n > 64:
            code = 6
        elif off + n > 8192:
            code = 7
        elif n and obj != data[0]:
            code = 4
        elif phase:
            code = 5
        else:
            assert not n or off == 4080
            code = 0
            phase = 1
            queue[:n] = data[:n]
        record(10, who, code, slot, gen, obj, off, n)

    def deliver(obj, n=64):
        nonlocal phase, channel, generation
        assert phase == 1
        if obj == 0 and generation == 2 and n:
            del caps[0, 0]
        inbox[:n] = queue[:n]
        phase = 2
        record(11, 2, 0, 0, obj, n)
        if n:
            docs[obj][:n] = inbox[:n]
            lengths[obj] = n
        if obj == 1:
            if generation == 1:
                del caps[1, 2]
                generation += 1
                caps[0, 0] = (generation, 0, 2)
            else:
                channel = False
        phase = 0
        record(12, 2, 0, 0, obj, n)

    send(0, 0, 1, 0)
    a[1] ^= 255
    send(0, 0, 1, 0)
    deliver(0)
    a[0] = 1
    for slot, obj in [(0, 0), (0, 1), (1, 1), (99, 1)]:
        send(0, slot, 1, obj)
    a[0] = 0
    for rights in (7, 1):
        allowed = rights < 7 and rights & ~1 == 0
        if allowed:
            caps[1, 2] = (generation, 0, rights)
        record(14, 0, 0 if allowed else 3, 0, 1, rights)
    send(1, 2, 1, 0, n=8)
    send(1, 1, 1, 1)
    deliver(1)
    send(1, 2, 1, 0, n=8)
    send(0, 0, 1, 0)
    send(0, 0, 2, 1)
    send(0, 0, 2, 0, n=65)
    send(0, 0, 2, 0, 8180)
    send(0, 0, 2, 0, 8192, 0)
    deliver(0, 0)
    send(0, 0, 2, 0)
    deliver(0)
    send(0, 0, 2, 0)
    a[:] = bytes(64)
    send(0, 0, 2, 0)
    send(0, 0, 1, 0)
    b[2] ^= 85
    send(1, 1, 1, 1)
    deliver(1)
    send(1, 1, 1, 1)
    return rows, docs


def check(config, folder, ram, s, traps):
    expected, docs = model(config)
    assert s[11] == 1 and s[16:19] == (2, 2, 2) and s[34] == 1
    assert s[33] == len(expected)
    rows = [s[j : j + 47] for j in range(2700, 2700 + s[33] * 48, 48)]

    def compare(observed):
        for i, (r, m) in enumerate(zip(observed, expected, strict=True)):
            assert r == m, (i, r, m)

    compare(rows)
    rejects(lambda: compare([rows[1], *rows[1:]]))
    assert ram["backing"][132096:132224] == docs[0] + docs[1]
    (fault,) = [i for i, t in enumerate(traps) if t[1] == 0x92000007]
    assert traps[fault][0] == 0 and traps[fault][2] == 0x41030000
    assert [(t[0], t[1] & 65535) for t in traps[fault + 1 :] if t[1] & 65535 == 10] == [
        (0, 10),
        (0, 10),
        (1, 10),
        (1, 10),
    ]
    if config[1] == 2:
        assert traps[0][:2] == (1, 0x56000010)
    else:
        assert [row[3] for row in interrupts(s)[:2]] == [0, 1]
    live = folder / "switches.json"
    if live.exists():
        from link import load

        log = load(live)
        stores = [r for r in log if r["stop"] == "store"]
        # Match each service write to the preceding drain and following completion.
        calls = iter(r for r in expected if r[0] == 12)
        drained = False
        active = None
        count = 0
        for row in log:
            if row["stop"] == "store":
                assert active is not None and row["task"] == 2
                count += 1
            if row["stop"] != "saved" or row.get("irq"):
                continue
            op = row["frame"][34] & 65535
            if op == 13:
                assert not drained
                drained = True
            if op == 11:
                assert drained and row["task"] == 2 and active is None
                active = next(calls)
            if op == 12:
                assert drained and row["task"] == 2 and active is not None
                assert count == active[5] + int(bool(active[5]))
                count = 0
                active = None
                drained = False
        assert not drained and active is None and next(calls, None) is None
        writes = []
        for r in expected:
            if r[0] == 12 and r[5]:
                obj = r[4]
                data = struct.pack("<16Q", *r[13:29])
                writes.extend(
                    (1024 + 64 * obj + i, 1, data[64 * obj + i]) for i in range(r[5])
                )
                writes.append((1152 + 8 * obj, 8, r[5]))
        assert len(writes) == 260
        assert [(r["offset"], r["width"], r["value"]) for r in stores] == writes
    save(folder / "documents.json", dict(transitions=rows, oracle=expected))
    print(
        "A and B exact, 32 responses, revoke, recycle, fault, restart, B commit. IRQ",
        s[2],
    )


def absent(folder, ram, s, traps):
    assert s[16:19] == (2, 2, 2) and s[23:25] == (0, 0)
    assert not any(ram["backing"][131072:]) and not any(s[64:72])
    assert s[33] == 3
    assert [s[i : i + 3] for i in range(2700, 2700 + 3 * 48, 48)] == [
        (10, 0, 8),
        (10, 1, 8),
        (10, 1, 8),
    ]
    assert all(t[0] != 2 for t in traps)
    from link import load

    assert all(
        r["task"] != 2 and r["stop"] != "store" for r in load(folder / "switches.json")
    )
    print("Endpoint disabled, no service entry, both documents and queue unchanged")
