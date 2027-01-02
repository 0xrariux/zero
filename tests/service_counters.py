# SPDX-License-Identifier: GPL-3.0-only
"""Arbitrary precision oracle. Only configuration and requests enter the VM."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools/system"))
from link import load, save  # noqa: E402
from services import Service  # noqa: E402

MAX = 2**64 - 1
runner = Service(ROOT / "systems/counters.json")


def check(name, config, a, b, *, first=0, recycle=0):
    answers, storage, state, _ = runner.case(
        name, a, b, config=config, first=first, recycle=recycle, observe=True
    )
    limits = config[0::2]
    values = list(config[1::2])
    valid = all(v <= cap for v, cap in zip(values, limits))
    deliveries = 0
    expected = [[], []]
    epochs = [1, 1]
    commits = [[], []]
    if valid:
        for i, v in enumerate(values):
            commits[i].append(v)
    # Objects are disjoint, so the two client histories commute.
    for i, batch in enumerate((a, b)):
        accepted = 0
        for slot, generation, method, n, *payload in batch:
            if method == 9:
                pair = (0, 0)
            elif generation != epochs[i]:
                pair = (2, 0)
            elif slot not in (i, i + 2):
                pair = (1, 0)
            elif slot == i + 2 and method != 1:
                pair = (3, 0)
            else:
                deliveries += 1
                accepted += 1
                if i == 0 and accepted == recycle:
                    epochs[0] += 1
                if not valid:
                    pair = (18, 0)
                elif method == 1 and not n:
                    pair = (0, values[i])
                elif method == 2 and n == 8:
                    total = values[i] + payload[0]
                    if total > limits[i]:
                        pair = (16, values[i])
                    else:
                        values[i] = total
                        commits[i].append(total)
                        pair = (0, total)
                else:
                    pair = (17, 0)
            expected[i].append(pair)
    assert answers == expected, (answers, expected)
    assert storage[:4] == config and storage[128:130] == (
        tuple(values) if valid else (0, 0)
    )
    assert state[29] == deliveries and state[20:22] == tuple(epochs)
    trace = load(runner.image.parent / name / "switches.json")
    stores = [[], []]
    for event in trace:
        if event["stop"] == "store":
            assert event["width"] == 8 and event["offset"] in (1024, 1032)
            stores[(event["offset"] - 1024) // 8].append(event["value"])
    assert stores == commits, (stores, commits)
    save(
        runner.image.parent / name / "oracle.json",
        dict(expected=expected, commits=commits, storage=storage[128:130]),
    )
    print(name, "client replies", answers, "server state", storage[128:130], flush=True)
    return answers


handoff = (0, 0, 9, 0)
a = [
    (0, 1, 2, 8, 7),
    (0, 1, 2, 8, 4),
    (0, 1, 2, 8, 3),
    (0, 1, 2, 8, 1),
    (0, 1, 1, 0),
    (0, 1, 2, 8, 0),
    (2, 2, 2, 8, 0),
    (2, 2, 1, 0),
    (1, 2, 1, 0),
    handoff,
    (0, 2, 1, 0),
]
b = [(1, 1, 2, 8, 8), handoff, (1, 1, 1, 0), (1, 1, 2, 8, 1), (3, 1, 1, 0)]
normal = check("ceiling", (10, 0, 25, 11), a, b, recycle=4)
assert normal[0][:4] == [(0, 7), (16, 7), (0, 10), (16, 10)]
assert normal[0][4:8] == [(2, 0), (2, 0), (3, 0), (0, 10)]
assert normal[1][-1] == (0, 20)

overflow = check(
    "overflow",
    (MAX, MAX - 2, 15, 4),
    [(0, 1, 2, 8, 3), (0, 1, 1, 0), (2, 1, 2, 8, 1), (0, 1, 1, 0)],
    [(1, 1, 2, 8, 9), (1, 1, 1, 0)],
    first=1,
)
assert overflow[0] == [(16, MAX - 2), (0, MAX - 2), (3, 0), (0, MAX - 2)]
check(
    "exact",
    (MAX, MAX - 2, 0, 0),
    [(0, 1, 2, 8, 2), (0, 1, 2, 8, 1), (0, 1, 2, 16, 1, 9)],
    [(1, 1, 2, 8, 1)],
)
check("invalid", (4, 5, 0, 0), [(0, 1, 1, 0)], [(1, 1, 2, 8, 1)])
print("Bounded counters passed on one linked ELF", runner.digest)
runner.finish(__file__)
