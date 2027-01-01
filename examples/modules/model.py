# SPDX-License-Identifier: GPL-3.0-only
"""Independent static counterexample evaluator. It cannot certify code."""
from struct import unpack_from


def words(data, unit):
    body = unit["body"]
    return unpack_from(f'<{body["size"]//4}I', data, body["offset"])


def signed(n, width):
    return n - (1 << width) if n >> (width-1) else n


def transfer(code, args, before):
    # Integers are coordinates in the same mathematical arena. Follow
    # only the register and branch subset of the forward counterexamples.
    x = [*args, 0, 0, 0, 0, 0]
    memory = bytearray(before)
    ip = 0
    trace, reads, writes = [], [], []
    lhs = rhs = None
    for _ in range(512):
        assert 0 <= ip < len(code)
        op = code[ip]
        trace.append(ip*4)
        nxt = ip+1
        rd, rn, rm = op & 31, op >> 5 & 31, op >> 16 & 31
        imm = op >> 10 & 4095
        if op == 0xd65f03c0:
            return dict(result=x[0], reads=reads, writes=writes, offsets=trace, after=memory.hex())
        if op == 0xd503201f:
            pass
        elif op & 0xffc0001f == 0xf100001f:
            lhs, rhs = x[rn], imm
        elif op & 0xffe0fc1f == 0xeb00001f:
            lhs, rhs = x[rn], x[rm]
        elif op & 0xffe0fc00 in (0x8b000000, 0xcb000000):
            x[rd] = (x[rn] - x[rm] if op >> 30 == 3 else x[rn] + x[rm]) % (1 << 64)
        elif op & 0xffc00000 == 0x91000000:
            x[rd] = x[rn] + imm
        elif op & 0xffe00000 == 0xd2800000:
            x[rd] = op >> 5 & 65535
        elif op & 0xff000010 == 0x54000000:
            if {1: lhs != rhs, 2: lhs >= rhs, 3: lhs < rhs, 8: lhs > rhs, 9: lhs <= rhs}[rd]:
                nxt = ip + signed(op >> 5 & 0x7ffff, 19)
        elif op >> 24 == 0xb4:
            if not x[rd]:
                nxt = ip + signed(op >> 5 & 0x7ffff, 19)
        elif op >> 26 == 5:
            nxt = ip + signed(op & 0x3ffffff, 26)
        elif op & 0xffe0fc00 == 0x38606800:
            reads.append(x[rn] + x[rm])
            x[rd] = memory[reads[-1]]
        elif op & 0xffe0fc00 == 0x38206800:
            writes.append(x[rn] + x[rm])
            memory[writes[-1]] = x[rd]
        else:
            raise ValueError(f"unmodeled instruction {op:08x} at {ip*4}")
        ip = nxt
    raise ValueError("unmodeled transfer path")


def widened(image, linked):
    # Model the real register saves, validator call and transfer call.
    # Both callees retain their previously proved, byte-identical bodies.
    caller = linked["copy_message"]
    code = words(image, caller)
    x = [0, 16, 8, 8, 32, 63, 1, None]
    stack = {}
    descriptor = {0: 56, 8: 8}
    assert code[:2] == (0xa9bc7bfd, 0x910003fd)
    start = caller["body"]["start"]
    sites = {s["pc"]: s for s in caller["proof"]["sites"]}
    for index, op in enumerate(code[2:], 2):
        pc = start + index*4
        rd, rn = op & 31, op >> 5 & 31
        if op & 0xffc003e0 == 0xf90003e0:
            stack[op >> 10 & 4095] = x[rd]
        elif op & 0xffc003e0 == 0xf94003e0:
            x[rd] = stack[op >> 10 & 4095]
        elif op & 0xffe00000 == 0xd2800000:
            x[rd] = op >> 5 & 65535
        elif op >> 26 == 37:
            key = sites[pc]["callee"]
            assert pc + 4*signed(op & 0x3ffffff, 26) == linked[key]["body"]["start"]
            if key == "copy_checked":
                assert x[:7] == [8, 8, 32, 64, 1, 56, 8]
                post = transfer(words(image, linked[key]), x[:7], bytes(range(128)))
                assert post["result"] == 1 and post["writes"] == list(range(88, 96))
                return dict(site=hex(pc), validator_width=width, initial_width=63, sent_width=x[3],
                            allocation=128, unauthorized_index=95, destination_relative=63, transfer=post,
                            expected=0, provider="proved on received arguments", caller="refuted")
            # The validator was proved for this complete kind=1, flags=0 record.
            assert x[:2] == [0, 16]
            width = x[2]
            x = [int(descriptor[0]+descriptor[8] <= width)] + [None]*7
        elif op in (0xf100041f, 0x54000141):
            assert x[0] == 1
        elif op in (0xf94000e5, 0xb94008e6):
            assert rn == 7 and x[rn] == 0
            x[rd] = descriptor[(op >> 10 & 4095)*(8 if op >> 30 == 3 else 4)]
        else:
            raise ValueError(f"unmodeled setup {op:08x}")
    raise ValueError("missing import")


def classify(s, r, d, w, off, n):
    if n > 64 or n > r or off+n > w:
        return False, False, False
    protected = set(range(s, s+r))
    consumed = set(range(s, s+n))
    granted = set(range(d, d+w))
    written = set(range(d+off, d+off+n))
    return (protected.isdisjoint(written), consumed.isdisjoint(written),
            protected.isdisjoint(granted))


def enumerate_arena(c, d):
    windows = [(a, b) for a in range(9) for b in range(9-a)]
    total = valid = weak = strict = empty = 0
    for s, r in windows:
        for dst, w in windows:
            for off in range(w+2):
                for n in range(10):
                    ok, prefix, parent = classify(s, r, dst, w, off, n)
                    args = [s, r, dst, w, 1, off, n]
                    assert transfer(c, args, bytes(range(8)))["result"] == prefix
                    assert transfer(d, args, bytes(range(8)))["result"] == parent
                    total += 1
                    valid += ok
                    weak += prefix and not ok
                    strict += ok and not parent
                    empty += n == 0 and ok and not parent
    assert (total, valid, weak, strict, empty) == (94500, 10699, 2286, 6326, 4272)
    return dict(cases=total, accepted=valid, prefix_false_accepts=weak,
                parent_false_refusals=strict, empty_false_refusals=empty)
