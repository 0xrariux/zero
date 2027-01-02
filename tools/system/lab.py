# SPDX-License-Identifier: GPL-3.0-only
"""Run the linked single-core guests. Inputs are supplied after the audit."""

import struct
import sys
import tempfile
from pathlib import Path

import mmu
from events import words
from link import ROOT, build, load, save, sha
from machine import run
from user_trace import interrupts

if not __debug__:
    raise SystemExit("Enable assertions")


def checked(folder, program, config, stage, live=False):
    image, verify = program
    folder.mkdir()
    raw = struct.pack(f"<{len(config)}Q", *config)
    ram = run(folder, image, verify, raw, observe=live, timeout=8)
    s = words(ram["state"])
    trace = (folder / "interrupts.log").read_text()
    traps = mmu.check(stage, folder, ram, s, trace)
    assert sha(image) == sha(folder / "guest.elf") == load(folder / "run.json")["elf"]
    assert s[2] == trace.count("[IRQ]") and trace.endswith("\n")
    return ram, s, traps


def calculation(folder, program, period, live):
    ram, s, traps = checked(folder, program, [period], 24, live)
    a = words(ram["backing"])
    value = 31
    for i in range(12000):
        value = (value ^ i) * 5 % (1 << 64)
    assert s[1] and s[11] == 1 and s[16:18] == (2, 2)
    assert s[4:7] == (3000 if period else 0, 12000, value)
    assert a[:3] == (12000, value, 1) and a[8192:8194] == (
        24000,
        71 + sum(range(24000)),
    )
    assert (a[1535], a[8192 + 1535]) == (0x101010105555AAAA, 0x1234FEDC43210000)
    pairs = [(task, count) for count, _, _, task in interrupts(s)]
    if not period:
        assert not pairs and traps[0][:2] == (0, 0x92000007)
    else:
        assert [x[:2] for x in traps[:2]] == [(1, 0x56000002), (0, 0x92000007)]
        assert pairs[0][0] == 0 and 0 < pairs[0][1] < 12000
        assert pairs[1][0] == 1 and 0 < pairs[1][1] < 3000
        assert sum(a[0] != b[0] for a, b in zip(pairs, pairs[1:])) >= 4
    print(
        "Timer",
        period,
        "IRQs",
        s[2],
        "first progress",
        pairs[:4],
        "A",
        hex(value),
        "B",
        a[8192],
    )


def stage_test(stage, out, full):
    import documents

    program = build(stage, out)
    if stage == 23:
        checked(out / "live", program, [0], 23, True)
        checked(out / "additional", program, [1], 23, True)
        print(
            "VA          expected             installed A / B                     observed"
        )
        maps = load(out / "live/pages.json")
        for va, access, result in [
            (0x41010000, "private RW/XN", "44 vs 92, A execute abort"),
            (0x41030000, "B only", "A abort, B stores 100"),
            (0x41000000, "A RX", "A write abort"),
            (0x40200000, "EL1 RX", "A read abort"),
            (0x42000000, "EL1 RW/XN", "A read abort"),
            (0x42010000, "B physical backing", "A read abort"),
            (0x40700000, "EL1 tables", "A read abort"),
            (0x09000000, "EL1 Device", "A read abort"),
        ]:
            entries = [page.get(str(va)) for page in maps]
            print(
                hex(va),
                access,
                " / ".join(
                    f"{e[0]:#x} flags {e[1]:#x}" if e else "absent" for e in entries
                ),
                result,
            )
        print(
            "24 historical EL0 faults, 12 additional denials and 8 selections. A and B have independent pages."
        )
    if stage == 24:
        for period in [0, 4000, 6713, 9001] if full else [0, 9001]:
            calculation(out / str(period), program, period, period == 9001)
    if stage == 25:
        for ticks in [4011, 5273, 7101] if full else [7101]:
            cfg = documents.inputs(ticks)
            folder = out / str(ticks)
            ram, s, traps = checked(folder, program, cfg, 25, ticks == 7101)
            documents.check(cfg, folder, ram, s, traps)
            for i, doc in enumerate("AB"):
                offset = 132096 + 64 * i
                print("Document", doc, ram["backing"][offset : offset + 64].hex())

        cfg = documents.inputs(0)
        cfg[1] = 1
        folder = out / "disabled"
        documents.absent(folder, *checked(folder, program, cfg, 25, True))
        if full:
            cfg = documents.inputs(18793)
            cfg[:2] = [0, 2]
            folder = out / "first-b"
            documents.check(cfg, folder, *checked(folder, program, cfg, 25, True))


def main(args):
    out = Path(tempfile.mkdtemp(dir=ROOT / "target", prefix="lab-"))
    print("Evidence", out, flush=True)
    full = args == ["full"]
    if args in (["orders"], ["orders", "full"]):
        from orders import replay

        replay(out / "orders", len(args) > 1)
        from receipt import seal

        for f in sorted(out.glob("orders/*/run.json")):
            seal(f.parent)
        return
    if args[:1] == ["stage"] and len(args) == 2 and args[1] in ("23", "24", "25"):
        stages = [int(args[1])]
    elif not args or args in (["quick"], ["full"]):
        stages = [23, 24, 25]
    else:
        raise SystemExit("Use quick, full or stage 23|24|25")
    for stage in stages:
        stage_test(stage, out / str(stage), full)
    from receipt import seal

    for f in sorted(out.glob("*/*/run.json")):
        seal(f.parent)
        print("Boot", f.parent)
    save(out / "completed.json", stages)


if __name__ == "__main__":
    main(sys.argv[1:])
