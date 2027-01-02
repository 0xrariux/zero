# SPDX-License-Identifier: GPL-3.0-only
"""Separate system object, link and check the actual ELF, including J19 imports."""

import re
import struct
import subprocess
import sys
from types import SimpleNamespace

from profile_data import MAP, ROOT, SRC, require

sys.path.insert(0, str(ROOT / "examples/modules"))
from build import ZERO, load, save, sha


def section_headers(raw):
    assert raw[:6] == b"\x7fELF\x02\x01" and raw[18:20] == b"\xb7\x00"
    (off,) = struct.unpack_from("<Q", raw, 40)
    size, n, names = struct.unpack_from("<HHH", raw, 58)
    assert size == 64
    rows = [struct.unpack_from("<IIQQQQIIQQ", raw, off + i * size) for i in range(n)]
    start = rows[names][4]
    return {
        raw[start + r[0] :].split(b"\0", 1)[0].decode(): (off + i * size, r)
        for i, r in enumerate(rows)
    }


def read_sections(raw):
    return {
        name: (r[3], raw[r[4] : r[4] + r[5]])
        for name, (_, r) in section_headers(raw).items()
        if r[1] == 1
    }


def segments(raw, sizes):
    entry, off = struct.unpack_from("<QQ", raw, 24)
    width, n = struct.unpack_from("<HH", raw, 54)
    assert (
        raw[16:18] == b"\x02\0"
        and entry == MAP["kernel"][0]
        and width == 56
        and n == len(sizes)
    )
    for i, sec in enumerate(sorted(sizes, key=lambda x: MAP[x])):
        ty, flags, pos, va, pa, fs, ms, align = struct.unpack_from(
            "<IIQQQQQQ", raw, off + i * width
        )
        start, cap = MAP[sec]
        expected = {"rodata": 4, "data": 6, "bss": 6}.get(sec, 5)
        require(
            ty == 1
            and flags == expected
            and va == pa == start
            and align == 4096
            and pos % 4096 == 0
            and ms == sizes[sec] <= cap
            and fs == (0 if sec == "bss" else ms)
            and pos + fs <= len(raw),
            "unexpected PT_LOAD " + sec,
        )
        yield sec, pa, raw[pos : pos + fs] + bytes(ms - fs)


def branch(pc, w):
    bits = 26 if w >> 26 in (5, 37) else 19
    x = (w if bits == 26 else w >> 5) & ((1 << bits) - 1)
    return pc + 4 * (x - (1 << bits) if x >> (bits - 1) else x)


def rejects(f, pattern=""):
    try:
        f()
    except (ValueError, AssertionError) as e:
        assert pattern in str(e), str(e)
        return
    raise AssertionError("invalid input accepted")


def audit(raw, comp, sizes, obj, provider):
    loads = {n: b for n, _, b in segments(raw, sizes)}
    sections = obj
    syms = {k: MAP[s][0] + i for k, (s, i, _) in comp.symbols.items()}
    syms["copy_checked"] = MAP["kernel"][0] + comp.sections["kernel"]
    offset = dict.fromkeys(comp.sections, 0)
    sources = {}
    for sec, fn, where, op in comp.lines:
        i = offset[sec]
        pc = MAP[sec][0] + i
        original = sections[".text." + sec][1][i : i + 4]
        actual = loads[sec][i : i + 4]
        w = int.from_bytes(actual, "little")
        m = op.split()[0]
        if m in ("bl", "b") or m.startswith("b."):
            dest = op.split()[1]
            if dest in syms:
                mask = 0xFC000000 if m in ("b", "bl") else 0xFF00001F
                require(
                    w & mask == int.from_bytes(original, "little") & mask
                    and branch(pc, w) == syms[dest],
                    "wrong branch",
                )
            else:
                require(actual == original, "changed local branch")
            assert MAP[sec][0] <= branch(pc, w) < MAP[sec][0] + sizes[sec]
        else:
            require(actual == original, "changed instruction " + where)
        if m in ("stp", "ldp"):
            r, s, slot = map(int, re.findall(r"\d+", op))
            assert (
                w & 31,
                w >> 10 & 31,
                w >> 5 & 31,
                (w >> 15 & 127) * 8,
                w >> 22 & 1,
            ) == (r, s, 31, slot, int(m == "ldp"))
        if m in ("isb", "dsb", "eret", "tlbi", "wfi"):
            assert (
                w
                == dict(
                    isb=0xD5033FDF,
                    dsb=0xD5033F9F,
                    eret=0xD69F03E0,
                    tlbi=0xD508871F,
                    wfi=0xD503207F,
                )[m]
            )
        if m in ("mrs", "msr"):
            assert w >> 22 == 0x354 and w >> 21 & 1 == int(m == "mrs")
        if op in ("str w9, [x16]", "ldr w9, [x16]"):
            assert w >> 30 == 2 and w >> 5 & 31 == 16 and w >> 22 & 1 == int(m == "ldr")
        sources[hex(pc)] = [where, op, actual.hex()]
        offset[sec] += 4
    assert offset == comp.sections
    assert loads["kernel"][offset["kernel"] :] == provider
    for i, dest in enumerate(comp.vectors):
        p = i * 128
        block = loads["vectors"][p : p + 128]
        w = int.from_bytes(block[:4], "little")
        assert (
            w >> 26 == 5
            and branch(MAP["vectors"][0] + p, w) == syms[dest]
            and block[4:] == bytes(124)
        )
    for key, n in comp.data.items():
        assert loads[key] == (bytes(n) if key == "bss" else struct.pack("<Q", n))
    return sources


def build(stage, out, manifest=None):
    """Only the Rust CLI parses, lowers, assembles and links the image."""
    manifest = manifest or SRC / f"{stage}.json"

    def rust(verb):
        record = subprocess.run(
            [ZERO, "system", verb, manifest, out],
            check=True,
            stdout=subprocess.PIPE,
            text=True,
            timeout=60,
        )
        import json

        return json.loads(record.stdout)

    record = rust("build")
    if record != rust("audit"):
        raise ValueError("inconsistent reopening")
    meta = load(out / "units.json")
    c = SimpleNamespace(**meta["object"], **meta["checked"], spec=meta["spec"])
    c.effects = {k: set(v) for k, v in c.effects.items()}
    sizes = meta["sizes"]
    image = out / "image.elf"
    raw = image.read_bytes()
    obj = {}
    for key in record["objects"]:
        obj.update(read_sections((out / (key + ".o")).read_bytes()))
    provider = b""
    if c.calls:
        provider = read_sections((out / "provider/copy_checked.o").read_bytes())[
            ".text"
        ][1]
    save(out / "layout.json", MAP)

    def check(v):
        return audit(v, c, sizes, obj, provider)

    sources = check(raw)
    headers = section_headers(raw)
    if c.vectors:
        assert headers[".vectors"][1][8] == 2048
    for role in ("a", "b", "service"):
        if role in sizes:
            assert headers["." + role][1][8] == 4, role
    spans = load(out / "origins.json")
    assert sha(out / "origins.json") == record["origins"]
    # Cover every loaded byte exactly once, including NOLOAD and vector padding.
    for name, address, data in segments(raw, sizes):
        end = address + len(data)
        for span in sorted(
            (s for s in spans if address <= s["pc"] < end), key=lambda x: x["pc"]
        ):
            assert span["pc"] == address and span["bytes"] > 0
            address += span["bytes"]
        assert address == end, name
    from transfer import inspect

    grants = inspect(sources)
    assert len(grants) == len(c.calls)
    save(out / "grants.json", grants)
    flow = load(out / "flow.json")
    assert record["flow"] == flow
    assert {pc for pc, _ in flow["calls_and_live_bytes"]} == {
        int(g["pc"], 0) for g in grants
    }
    save(out / "instructions.json", sources)
    dump = ["xcrun", "llvm-objdump"] if sys.platform == "darwin" else ["llvm-objdump"]
    dis = subprocess.check_output([*dump, "-d", image], text=True, timeout=30)
    (out / "decoded.txt").write_text(dis)
    assert "<unknown>" not in dis
    assert not re.search(
        r"\b(?:[vqdshb][0-9]+|z[0-9]+)\b",
        "\n".join(
            line.split("\t", 1)[-1].split("//")[0]
            for line in dis.splitlines()
            if re.match(r"^\s*[0-9a-f]+:", line)
            and not (
                re.search(r"\bfmov\s+d0,\s*xzr", line)
                and sources[hex(int(line.split(":")[0], 16))][1] == "fmov d0, xzr"
            )
        ),
    )
    details = {
        int(a, 16): line.lower()
        for a, line in re.findall(
            r"^\s*([0-9a-f]+):\s+[0-9a-f]{8}[ \t]+(.+)$", dis, re.M
        )
    }
    for pc, (_, op, _) in sources.items():
        if op.startswith(("mrs ", "msr ")) and "DAIF" not in op:
            assert details[int(pc, 0)].split() == op.lower().split()
    decoded = {
        int(a, 16): int(w, 16)
        for a, w in re.findall(r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s", dis, re.M)
    }
    assert all(
        decoded[int(a, 0)] == int.from_bytes(bytes.fromhex(r[2]), "little")
        for a, r in sources.items()
    )
    # No mutant ever reaches the loader.
    text_pos = struct.unpack_from("<Q", raw, 72)[0]
    for op in ["isb", "str w9", "ldp", "msr", "bl", "eret", "dsb", "tlbi"]:
        for pc, (_, line, _) in sources.items():
            if line.split()[0] == op or line.startswith(op + " "):
                pos = text_pos + int(pc, 0) - MAP["kernel"][0]
                v = bytearray(raw)
                v[pos] ^= 1
                rejects(lambda: check(v))
                break
    if provider:
        # Force X3=64 in place of min(remaining, requested). This would grant
        # one byte too many for a destination with exactly 63 bytes left.
        bad_grant = {pc: list(row) for pc, row in sources.items()}
        for pc, row in bad_grant.items():
            if row[1] == "csel x3, x9, x3, lo":
                row[2] = struct.pack("<I", 0xD2800803).hex()
                damaged = bytearray(raw)
                pos = text_pos + int(pc, 0) - MAP["kernel"][0]
                damaged[pos : pos + 4] = bytes.fromhex(row[2])
                rejects(lambda: check(damaged))
                break
        rejects(lambda: inspect(bad_grant), "altered transfer width")
        v = bytearray(raw)
        v[text_pos + c.sections["kernel"]] ^= 1
        rejects(lambda: check(v))
    bad = bytearray(raw)
    struct.pack_into("<Q", bad, 64 + 16, MAP["input"][0])
    rejects(lambda: check(bad), "PT_LOAD")
    if c.vectors:
        i = list(k for k, _, _ in segments(raw, sizes)).index("vectors")
        pos = struct.unpack_from("<Q", raw, 64 + 56 * i + 8)[0]
        v = bytearray(raw)
        v[pos] ^= 1
        rejects(lambda: check(v))

    def verify():
        require(
            load(out / "binding.json") == record and sha(image) == record["binary"],
            "stale binding",
        )
        require(
            load(out / "flow.json") == record["flow"]
            and sha(out / "units.json") == record["units"],
            "stale analysis",
        )
        return list(segments(raw, sizes))

    save(
        out / "sizes.json",
        dict(
            filesize=len(raw),
            sizes=sizes,
            words=len(sources) + len(provider) // 4 + len(c.vectors),
        ),
    )
    print("audited", stage, sha(image), sizes, flush=True)
    return image, verify
