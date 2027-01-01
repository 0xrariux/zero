# SPDX-License-Identifier: GPL-3.0-only
"""After-freeze consumer, with a 12-byte grant inside a larger allocation."""
from itertools import product
from build import load, save


def test(b, image):
    out = image.parent
    cert = load(out/"audit.json")
    assert cert["max_stack"] == 16 and cert["linked"]["write_slot"]["frame"] == 16
    assert cert["linked"]["write_slot"]["proof"]["sites"][-1]["callee"] == "copy_checked"
    rows = b.run("exercise-"+out.name, [image], out=out/"run.log").decode().splitlines()
    slide = int(rows[0].split()[1]) - cert["linked"]["write_slot"]["body"]["start"]
    assert slide % 4096 == 0
    cases = product([(1, 18, 24), (12, 16, 5), (21, 16, 8), (27, 12, 16)],
                    [18, 19, 20, 32], range(2), range(14), range(14))
    total = written = 0
    examples = []
    for line, ((s, r, d), w, grant, off, count) in zip(rows[1:], cases, strict=True):
        before = bytes((i*29+count) % 256 for i in range(64))
        p = d+7+off
        valid = bool(grant and w >= 19 and off+count <= 12 and count <= r
                     and set(range(s, s+r)).isdisjoint(range(p, p+count)))
        final = before[:p]+before[s:s+count]+before[p+count:] if valid else before
        result, raw = line.split()
        observed = bytes.fromhex(raw)
        assert int(result) == valid and observed == final
        assert observed[:d+7] == before[:d+7] and observed[d+19:] == before[d+19:]
        total += 1
        written += valid
        if d == 24 and w in (18, 20) and (off, count) in [(0, 12), (0, 13), (1, 11), (1, 12), (12, 0)]:
            examples.append(dict(parent=w, present=grant, offset=off, n=count, status=int(result),
                                 guards=observed[d+6:d+20].hex()))
    assert total == 6272
    save(out/"results.json", dict(cases=total, successes=written, refused=total-written, examples=examples))
    print(total, "delegated slots · 12-byte band and both guards checked")
