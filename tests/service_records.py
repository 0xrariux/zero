# SPDX-License-Identifier: GPL-3.0-only
"""Offline client and server evidence for two isolated word documents."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools/system"))
from services import Service  # noqa: E402

runner = Service(ROOT / "systems/records.json")
handoff = (0, 0, 9, 0)
for first, v in enumerate((0x1122334455667788, 0xFFEEDDCCBBAA0099)):
    w = v ^ 0x1234
    a = [
        (0, 1, 2, 16, 0, v),
        handoff,
        (0, 1, 2, 16, 0, 5),
        (1, 2, 2, 16, 1, 6),
        (2, 2, 2, 16, 0, 7),
        (0, 2, 2, 16, 1, 8),
        (0, 2, 1, 0),
        (2, 2, 1, 0),
        (0, 2, 2, 33),
    ]
    b = [(1, 1, 2, 16, 1, w), handoff, (1, 1, 1, 0)]
    replies, mem, state, traps = runner.case(
        "order" + str(first), a, b, first=first, recycle=1, observe=True
    )
    assert replies == [
        [(0, v), (0, 0), (2, 0), (1, 0), (3, 0), (16, 0), (0, v), (0, v), (7, 0)],
        [(0, w), (0, 0), (0, w)],
    ], replies
    assert mem[128:130] == (v, w) and state[20:22] == (2, 1) and state[29] == 6
replies, mem, state, _ = runner.case("offline", a, b, enabled=False, observe=True)
assert all(
    pair == ((0, 0) if req[2] == 9 else (8, 0))
    for batch, ans in zip((a, b), replies)
    for req, pair in zip(batch, ans)
)
assert not any(mem)
replies, mem, state, traps = runner.case(
    "restart", [a[0], (0, 0, 10, 0)], b, recycle=1, observe=True
)
assert [t[:3] for t in traps if t[1] >> 26 == 36] == [(0, 0x9200004F, 0x42020000)]
assert state[11] == 1 and state[20:22] == (0, 1) and replies[0][0] == (2, 0)
assert replies[1][-1] == (0, w) and mem[128:130] == (v, w)
print(
    "Word documents: target tag, authenticated slot, pending snapshot, offline and restart passed"
)
runner.finish(__file__)
