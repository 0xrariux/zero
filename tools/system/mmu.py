# SPDX-License-Identifier: GPL-3.0-only
"""Walk RAM without using the guest table builder or compiler layout."""

import struct

from link import rejects, save


def walk(raw, task):
    base = 0x40700000 + task * 65536
    used = set()
    pages = {}

    def table(addr, shift, va):
        assert addr not in used and base <= addr < base + 65536 and addr % 4096 == 0
        used.add(addr)
        for i, d in enumerate(struct.unpack_from("<512Q", raw, addr - 0x40700000)):
            if not d:
                continue
            assert d & 3 == 3
            virtual = va | (i << shift)
            pa = d & 0x0000FFFFFFFFF000
            if shift > 12:
                assert d == pa + 3
                table(pa, shift - 9, virtual)
            else:
                pages[virtual] = (pa, d ^ pa)

    table(base, 30, 0)
    return pages


def expected(task):
    pages = {}

    def region(start, n, flags, phys=None):
        for i in range(0, n * 4096, 4096):
            pages[start + i] = ((phys or start) + i, flags)

    for port in (0x08000000, 0x08010000, 0x09000000):
        region(port, 1, 0x60000000000607)
    region(0x40200000, 17, 0x40000000000783)
    for a in (0x40211000, 0x40600000):
        region(a, 1, 0x60000000000783)
    for a, n in [
        (0x40212000, 2),
        (0x40400000, 4),
        (0x40500000, 18),
        (0x40700000, 48),
        (0x42000000, 48),
    ]:
        region(a, n, 0x60000000000703)
    region(0x41000000 + task * 4096, 1, 0x200000000007C3)
    origin = 0x42000000 + 65536 * task
    region(0x41010000, 2, 0x60000000000743, origin)
    region(0x41020000, 1, 0x60000000000743, origin + 8192)
    if task == 1:
        region(0x41030000, 1, 0x60000000000743, origin + 12288)
    return pages


def policy(maps):
    writable = set()
    executable = set()
    user = set()
    for pages in maps:
        for pa, flags in pages.values():
            if flags & 64:
                assert pa not in user
                assert 0x41000000 <= pa < 0x41003000 or 0x42000000 <= pa < 0x42030000
                user.add(pa)
        for pa, flags in pages.values():
            if not flags & 128:
                writable.add(pa)
            if not flags & (1 << 53) or (flags & 64 and not flags & (1 << 54)):
                executable.add(pa)
    assert not writable & executable
    assert maps == [expected(i) for i in range(len(maps))]


def check(stage, folder, ram, s, trace):
    assert s[7:9] == (0x4FF, 0x200803519), s[7:9]
    assert s[12] & 1 and not s[13] and s[14] == (3 if stage == 25 else 2)
    maps = [walk(ram["tables"], i) for i in range(s[14])]
    policy(maps)
    # Hierarchical table flags are zero in this profile. A parent UXNTable
    # restriction would change effective access even with unchanged leaves.
    parent = bytearray(ram["tables"])
    parent[15] |= 1 << 4
    rejects(lambda: walk(parent, 0))
    illegal = bytearray(ram["tables"])
    struct.pack_into("<Q", illegal, 0x8000 + 16 * 8, 0x60000041000743)
    rejects(lambda: policy([walk(illegal, 0), *maps[1:]]))
    # A different valid L3 table location gives identical permissions.
    moved = bytearray(ram["tables"])
    moved[0xB000:0xC000] = moved[0x8000:0x9000]
    struct.pack_into("<Q", moved, 0x2000 + 8 * 8, 0x4070B003)
    policy([walk(moved, 0), *maps[1:]])
    save(folder / "pages.json", maps)
    traps = [s[i : i + 6] for i in range(5120, 5120 + s[3] * 6, 6)]
    obs = [
        v for v in trace.split("Taking exception ")[1:] if not v.startswith("5 [IRQ]")
    ]
    assert len(traps) == len(obs)
    for (task, esr, far, pc, ps, sp), record in zip(traps, obs):
        assert "from EL0 to EL1" in record and "to EL1 PC 0x40210400" in record
        assert (
            ps & 15 == 0
            and sp == 0x41021000
            and f"/{esr:#x}" in record
            and f"ELR {pc:#x}" in record
        )
        if esr >> 26 in [32, 36]:
            assert f"FAR {far:#x}" in record
            target = maps[task].get(far & ~4095)
            if target:
                perm = target[1]
                assert esr & 63 == 15 and (
                    not perm & 64
                    or (perm & 128 and esr & 64)
                    or (esr >> 26 == 32 and perm & (1 << 54))
                )
            else:
                assert esr & 63 == 7
    if stage == 23:
        extra = int.from_bytes((folder / "input.bin").read_bytes(), "little")
        assert extra in (0, 1)
        size = 7 + 3 * extra
        assert len(traps) == 4 * size and s[4] == 8
        for seq in range(0, len(traps), size):
            assert [v[:2] for v in traps[seq : seq + size]] == [
                (0, 0x92000007),
                (0, 0x9200000F),
                (0, 0x9200000F),
                (0, 0x9200004F),
                (0, 0x1FE00000),
                *([(0, 0x9200000F)] * (size - 7)),
                (0, 0x8200000F),
                (1, 0x56000001),
            ]
            assert [v[2] for v in traps[seq : seq + 4]] == [
                0x41030000,
                0x40200000,
                0x42000000,
                0x41000000,
            ]
            assert [v[2] for v in traps[seq + 5 : seq + size - 2]] == [
                0x42010000,
                0x40700000,
                0x09000000,
            ][: size - 7]
            assert traps[seq + size - 2][2] == 0x41010000
        expected_ram = bytearray(196608)
        for addr, v in [(0, 44), (8, extra), (65536, 92), (77824, 100)]:
            struct.pack_into("<Q", expected_ram, addr, v)
        assert ram["backing"] == expected_ram
    from user_trace import inspect

    inspect(folder, ram, stage)
    return traps
