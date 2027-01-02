# SPDX-License-Identifier: GPL-3.0-only
"""Inspect the actual argument clamps at every linked call to the J19 leaf."""

from profile_data import MAP, require

# Encodings from the A64 register fields, independent of the object comparison.
CLAMP = (0xEB01013F, 0x9A813121, 0xEB03013F, 0x9A833123, 0xD2800024, 0xD2800005)


def literal(words):
    assert words and words[0] & 0xFFE0001F == 0xD280000A
    value = words[0] >> 5 & 65535
    for w in words[1:]:
        assert w & 0xFF80001F == 0xF280000A
        shift = (w >> 21 & 3) * 16
        value = (value & ~(65535 << shift)) | ((w >> 5 & 65535) << shift)
    return value


def inspect(sources):
    rows = []
    line = []
    prev = None
    for pc, (loc, op, raw) in sources.items():
        if loc != prev:
            line = []
            prev = loc
        line.append(int.from_bytes(bytes.fromhex(raw), "little"))
        if op != "bl copy_checked":
            continue
        assert line[-1] >> 26 == 37 and line[-2] == 0xAA0903E6
        # The request expression is evaluated twice in stable RAM. Locate
        # the two address additions and the exact six-word ABI clamp.
        p = line.index(0x8B090140)
        q = line.index(0x8B090142, p + 1)
        banks = []
        for reg, finish in [(1, p), (3, q)]:
            k = line.index(0xCB090140 | reg)
            assert line[k - 2] == 0xEB0A013F and line[k - 1] & 0xFF00001F == 0x54000008
            start = k - 3
            while start > 0 and line[start] & 0xFF80001F == 0xF280000A:
                start -= 1
            base = literal(line[k + 1 : finish])
            cap = literal(line[start : k - 2])
            choices = dict(MAP, frame=(sum(MAP["stack"]) - 288, 288))
            for key in ("rodata", "data"):
                choices[key] = (MAP[key][0], 8)
            (bank,) = [name for name, area in choices.items() if area == (base, cap)]
            banks.append(bank)
        assert banks[0] != banks[1]
        args = line[q + 1 : -2]
        n = (len(args) - len(CLAMP)) // 2
        require(
            n > 0 and tuple(args[n : n + len(CLAMP)]) == CLAMP, "altered transfer width"
        )
        assert args[:n] == args[n + len(CLAMP) :]
        rows.append(dict(pc=pc, source=loc, banks=banks, request_words=n))
        line = []
    return rows
