# SPDX-License-Identifier: GPL-3.0-only
"""Host-only reference. No compiler layout, decoder or emitter is imported."""
import random
import struct
from pathlib import Path

if not __debug__:
    raise SystemExit("Enable Python assertions")

MAX = 2**64 - 1
MESSAGE = bytes.fromhex("3800000000000000 0800000001000000")
SAMPLE = bytes.fromhex("3800000000000000 4000000000000000 0014000000000000 0014000000000000")
assert MESSAGE[-1] == SAMPLE[-1] == 0


def message(data, capacity):
    if len(data) < 16:
        return 2
    offset, count, kind, flags = struct.unpack_from("<QIHH", data)
    return int(kind == 1 and flags == 0 and offset + count <= capacity)


def sample(data):
    if len(data) < 32:
        return 2
    start, capacity, score, threshold = struct.unpack_from("<4Q", data)
    return int(start + 8 <= capacity and 0 < threshold <= score <= 65280)


def messages():
    yield MESSAGE, 16, 64
    yield MESSAGE, 15, 64
    yield MESSAGE, 16, 63
    yield struct.pack("<QIHH", 64, 0, 1, 0), 16, 64
    yield struct.pack("<QIHH", MAX, 1, 1, 0), 16, MAX
    yield MESSAGE, 0, 64
    yield MESSAGE + bytes(range(32)), 48, 64
    yield struct.pack("<QIHH", 56, 8, 0, 0), 16, 64
    yield struct.pack("<QIHH", 56, 8, 1, 0x8000), 16, 64


def vectors():
    for data, n, cap in messages():
        yield "m", data, n, cap
    yield "s", SAMPLE, 32, None
    yield "s", SAMPLE, 31, None
    for score, threshold in [(5119, 5120), (5120, 0), (5121, 5120), (65280, 65280),
                             (65281, 5120), (1, 1), (MAX, MAX), (1 << 63, 5120)]:
        yield "s", struct.pack("<4Q", 56, 64, score, threshold), 32, None
    for tag, ref, cap in [("m", MESSAGE, 64), ("s", SAMPLE, None)]:
        for n in [*range(41), 63, 64, 95, 128]:
            for pad in [0x00, 0xa5]:
                yield tag, ref.ljust(128, bytes([pad])), n, cap
        yield tag, b"", 0, cap
    for offset in [0, 0x0102030405060708, 2**63, MAX-8, MAX-7, MAX]:
        for count in [0, 1, 0x01020304, 2**31, 2**32-1]:
            for cap in [MAX, min(MAX, offset+count), max(0, min(MAX, offset+count-1))]:
                yield "m", struct.pack("<QIHH", offset, count, 1, 0), 16, cap
        yield "s", struct.pack("<4Q", offset, MAX, 0x2312, 0x1201), 32, None
    for half in [0x0100, 0x8001, 0xffff]:
        yield "m", struct.pack("<QIHH", 56, 8, half, 0), 16, 64
        yield "m", struct.pack("<QIHH", 56, 8, 1, half), 16, 64
    rng = random.Random(17017)
    for i in range(512):
        n = rng.randrange(129)
        off, count = rng.getrandbits(64), rng.getrandbits(32)
        cap = min(MAX, off + count) if i % 2 else rng.getrandbits(64)
        msg = struct.pack("<QIHH", off, count, 1, 0) if i % 3 else rng.randbytes(16)
        sample_bytes = struct.pack("<4Q", off, cap, rng.randrange(70000), rng.randrange(70000))
        yield "m", msg + rng.randbytes(112), n, cap
        yield "s", sample_bytes + rng.randbytes(96), n, None


def frames():
    for line in Path("tests/data/grid.tsv").read_text().splitlines()[1:]:
        frame, count, delta, *_ = line.split()
        yield int(frame), int(count), int(delta)


def grid(count, delta):
    for k in range(4096):
        yield struct.pack("<4Q", 8*k, 32768, 256*delta if k < count else 0, 5120)
