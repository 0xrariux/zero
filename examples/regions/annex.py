# SPDX-License-Identifier: GPL-3.0-only
"""Independent reference and the twenty supplied examples."""
if not __debug__:
    raise SystemExit("Enable Python assertions")

from struct import pack, unpack

def oracle(before, descriptor, src, dst):
    # src and dst are trusted (start, length) windows in one byte arena.
    # None means the caller supplied no writable window.
    for window in (src, dst):
        if window is not None:
            base, size = window
            assert 0 <= base <= len(before) and 0 <= size <= len(before) - base
    if len(descriptor) < 16:
        return 2, bytes(before)
    off, count, kind, flags = unpack("<QIHH", descriptor[:16])
    if dst is None or kind != 1 or flags != 0:
        return 0, bytes(before)
    s, r = src
    d, w = dst
    if count > 64 or count > r or off + count > w:
        return 0, bytes(before)
    p = d + off
    if max(s, p) < min(s + r, p + count):
        return 0, bytes(before)
    after = bytearray(before)
    after[p:p+count] = before[s:s+count]
    return 1, bytes(after)

def msg(off=56, n=8, kind=1, flags=0):
    return pack("<QIHH", off, n, kind, flags)

base = bytearray([0xA5] * 128)
base[8:16] = bytes.fromhex("00 11 22 33 80 fe ff 00")
base = bytes(base)
S, D = (8, 8), (32, 64)
cases = [
    (msg(), D, 1),
    (msg(), (32, 63), 0),
    (msg()[:15], D, 2),
    (msg()[:15], None, 2),
    (msg(), None, 0),
    (msg(64, 0), D, 1),
    (msg(65, 0), D, 0),
    (msg(64, 0), None, 0),
    (msg(0, 9), D, 0),
    (msg(2**64 - 1, 1), D, 0),
    (msg(0, 8), (8, 8), 0),
    (msg(0, 8), (12, 8), 0),
    (msg(0, 8), (4, 8), 0),
    (msg(0, 1), (15, 1), 0),
    (msg(0, 8), (16, 8), 1),
    (msg(0, 8), (0, 8), 1),
    (msg(0, 3), (33, 3), 1),
    (msg(0, 0), (12, 0), 1),
    (msg(kind=2), D, 0),
    (msg(flags=1), D, 0),
]
for desc, dst, expected in cases:
    rc, final = oracle(base, desc, S, dst)
    assert rc == expected and len(final) == len(base)
    if rc != 1:
        assert final == base
assert oracle(base, msg(), S, D)[1] == base[:88] + base[8:16] + base[96:]
