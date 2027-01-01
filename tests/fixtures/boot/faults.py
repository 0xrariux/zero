# SPDX-License-Identifier: GPL-3.0-only
"""Faults are read only as data. Never pass a modified copy to QEMU."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

if not __debug__:
    raise SystemExit("Require Python assertions")
build, out, zero = map(Path, sys.argv[1:])
out.mkdir()
source = [Path("examples/boot/start.zero")]
source += [Path("examples/rules", k+".zero") for k in ("range_fits", "tile_changed", "sample_event")]
report = json.loads((build/"audit.json").read_text())
raw = (build/"image.elf").read_bytes()
assert report["certified"] and report["image"]["sha256"] == hashlib.sha256(raw).hexdigest()
original = build/"obj"
index = []


def reject(case, data, expected, *, obj=None):
    if obj:
        folder = out/case
        shutil.copytree(original, folder)
        path = folder/obj
        args = ["audit-objects", folder]
        before = (original/obj).read_bytes()
    else:
        path = out/(case+".bin")
        args = ["audit", original, path]
        before = raw
    path.write_bytes(data)
    path.chmod(0o644)
    result = subprocess.run([zero, "boot", *args, *source], capture_output=True)
    parsed = json.loads(result.stdout)
    assert result.returncode == 1 and parsed["certified"] is False, case
    assert expected in parsed["issue"], (case, expected, parsed["issue"][:200])
    (out/(case+".json")).write_bytes(result.stdout)
    changes = [[i, x, y] for i, (x, y) in enumerate(zip(before, data)) if x != y]
    index.append(dict(case=case, file=str(path.relative_to(out)), issue=parsed["issue"],
                      sha256=hashlib.sha256(data).hexdigest(), differences=changes,
                      size_delta=len(data)-len(before)))


def put(data, offset, n, size=4):
    return data[:offset]+n.to_bytes(size, "little")+data[offset+size:]


def flip(case, pos, mask, expected):
    w = int.from_bytes(raw[pos:pos+4], "little")
    reject(case, put(raw, pos, w ^ mask), expected)


linked = report["linked"]
rx, = report["image"]["container"]["segments"]
entry = linked["_start"]["proof"]


def offset(pc):
    return pc - rx["va"] + rx["off"]


def action(text):
    return offset(next(x["pc"] for x in entry["words"] if x["action"] == text))


# Invert the CSEL output of an actual verified leaf on disk.
leaf = linked["range_fits"]["body"]
flip("inverse", leaf["offset"]+leaf["size"]-8, 1 << 12, "leaf rejected")
site = entry["sites"][0]
dest = linked["tile_changed"]["body"]["start"]
delta = dest - site["pc"]
assert delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27)
reject("redirect", put(raw, offset(site["pc"]), 0x94000000 | ((delta // 4) & 0x3ffffff)), "direct BL")

# Include four formerly non-loaded alignment bytes in RX and .text, with
# valid lengths and no change to function extents. They have no owner.
assert raw[rx["off"]+rx["filesz"]:][:4] == bytes(4)
section_table = int.from_bytes(raw[40:48], "little")
bad = raw
for i in [64+32, 64+40, section_table+64+32]:
    assert int.from_bytes(raw[i:i+8], "little") == rx["filesz"]
    bad = put(bad, i, rx["filesz"]+4, 8)
reject("unowned", bad, "without provenance")
reject("wrong_entry", put(raw, 24, rx["va"]+4, 8), "entry point")
reject("truncated", raw[:-9], "truncated")
reject("extra_load", put(raw, 64+40, rx["filesz"]+32, 8), "unattributed")
reject("rx_writable", put(raw, 68, 7), "W+X")
reject("unexplained", put(raw, 120, 1), "unexplained")
flip("wrong_top", rx["off"], 1 << 5, "constant")
flip("before_sp", action("MOV SP, X9"), 1 << 5, "MOV SP")
flip("wrong_level", action("MRS X0, CurrentEL"), 1 << 5, "CurrentEL")
flip("input", action("LDR X0, [X12, input offset]"), 4 << 10, "input offset")
flip("serial_address", action("STR W9, [X12, UART register]"), 1 << 10, "UART register")
flip("serial_width", action("LDR W10, [X12, FR]"), 1 << 30, "LDR W10")
flip("barrier", action("DSB SY"), 1 << 5, "DSB SY")
flip("poll_forever", action("SUBS X11, X11, 1"), 1 << 10, "SUBS")
flip("error_branch", action("B error"), 1, "B error")
flip("final", action("WFI"), 1 << 5, "WFI")
flip("ascii", action("ADD X0, X0, imm8"), 1 << 10, "ADD X0")
tab = next(x for x in report["image"]["container"]["sections"] if x["name"] == ".symtab")
i, = [i for i in range(tab["file_offset"], tab["file_offset"]+tab["size"], 24)
      if int.from_bytes(raw[i+8:i+16], "little") == 0x40600000]
reject("placement", put(raw, i+8, 0x40403fa0, 8), "placement")
reject("extra_object", (original/"sample_event.o").read_bytes()+b"unattributed", "unexplained", obj="sample_event.o")

# The original graph now lacks a definition. This must fail at link time.
sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
lld = Path(sysroot, "lib/rustlib/aarch64-apple-darwin/bin/rust-lld")
cmd = [str(lld), "-flavor", "gnu", "-m", "aarch64elf", "-T", str(build/"virt.ld"), "--no-undefined",
       "--fatal-warnings", "--no-relax", "--build-id=none", str(original/"_start.o"),
       str(original/"range_fits.o"), str(original/"sample_event.o"), "-o", str(out/"missing.elf")]
run = subprocess.run(cmd, capture_output=True, text=True)
assert run.returncode != 0 and "undefined symbol: tile_changed" in run.stderr
assert not (out/"missing.elf").exists()
(out/"link.json").write_text(json.dumps(dict(command=cmd, exit=run.returncode, stderr=run.stderr), indent=2)+"\n")
(out/"index.json").write_text(json.dumps(index, indent=2, ensure_ascii=False)+"\n")
assert hashlib.sha256((build/"image.elf").read_bytes()).hexdigest() == report["image"]["sha256"]
print(len(index), "rejected copies and one failed link")
