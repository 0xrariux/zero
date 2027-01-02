# SPDX-License-Identifier: GPL-3.0-only
"""Standalone CLI plus declared inputs only. Never boot corrupted images."""

import json
import os
import shlex
import shutil
import stat
import struct
import sys
import tempfile
from pathlib import Path

from system_profile import ROOT, SRC, ZERO, command

sys.path.insert(0, str(ROOT / "tools/system"))
from link import build, load, save, segments


def main():
    assert not (ROOT / "tools/system/compiler.py").exists()
    root = Path(tempfile.mkdtemp(dir=ROOT / "target", prefix="fresh-"))
    print("fresh evidence", root, flush=True)
    spec = load(SRC / "records.json")
    for name in ("left", "right"):
        d = root / name
        sources = d / "systems"
        sources.mkdir(parents=True)
        for f in [
            "platform.json",
            "records.json",
            *spec["transfer"],
            *(n + ".zero" for n in spec["order"]),
        ]:
            (sources / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SRC / f, sources / f)
        shutil.copy2(ZERO, d / "zero")
        assert not any(p.suffix in (".py", ".elf", ".o", ".s") for p in d.rglob("*"))
        trace = d / "invoked"
        shim = d / "tools"
        shim.mkdir()
        for tool in ["rustc", "clang"] + (
            ["xcrun"] if sys.platform == "darwin" else []
        ):
            path = shutil.which(tool)
            assert path
            exe = shim / tool
            exe.write_text(
                "#!/bin/sh\n"
                + f'echo "{tool} $*" >> {shlex.quote(str(trace))}\nexec {shlex.quote(path)} "$@"\n'
            )
            exe.chmod(stat.S_IRWXU)
        env = dict(os.environ, PATH=str(shim) + os.pathsep + os.environ["PATH"])

        def call(*args, why=None, environment=env, work=d):
            return command(
                *args, why=why, env=environment, cwd=work, zero=work / "zero"
            )

        image = sources / "records.json"
        out = d / "build"
        record = call("build", image, out)
        actual = trace.read_text()
        assert (
            "rustc --print sysroot" in actual
            and "clang -target" in actual
            and "copy_checked.s" in actual
        ), actual
        tools = [
            Path(json.loads(s)["program"]).name
            for s in (out / "commands.jsonl").read_text().splitlines()
        ]
        assert tools == ["rustc", "rustc", "rust-lld", *["clang"] * 4, "rust-lld"]
        assert call("audit", image, out) == record
    for f in (
        "image.elf",
        "binding.json",
        "units.json",
        "system.o",
        "service.o",
        "provider/copy_checked.o",
        "verified.json",
    ):
        assert (root / "left/build" / f).read_bytes() == (out / f).read_bytes(), f
    call("build", image, out, why="fresh output")
    call(
        "build",
        image,
        d / "missing",
        environment=dict(env, PATH=str(d / "absent")),
        why="rustc",
    )
    service = sources / "records.zero"
    good = service.read_text()
    service.write_text(good.replace("svc(41)", "unmask()"))
    call("build", image, d / "invalid", why="EL1 required")
    assert all(not (d / n / "image.elf").exists() for n in ("invalid", "missing"))
    service.write_text(good + "// Reopen against changed source, same instructions.\n")
    call("audit", image, out, why="stale or modified binding.json")
    service.write_text(good)
    for artifact in ("image.elf", "provider/proof.json", "service.o"):
        f = out / artifact
        raw = f.read_bytes()
        f.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        call("audit", image, out, why="stale or modified " + artifact)
        f.write_bytes(raw)
    # Use a different module name, stage metadata.
    service.rename(sources / "library.zero")
    spec["stage"] = "independent"
    spec["order"][-1] = "library"
    spec["imports"]["library"] = spec["imports"].pop("records")
    save(image, spec)
    alt, _ = build("independent", d / "other", image)

    def loads(f):
        return list(segments(f.read_bytes(), load(f.parent / "units.json")["sizes"]))

    assert loads(out / "image.elf") == loads(alt)
    # At the end of the arena the remainder is 63. Force an unconditional
    # 64-byte grant into this linked caller and demand a fresh rejection.
    rpc = sources / "rpc.zero"
    rpc.write_text(
        rpc.read_text().replace("backing, 131072, 64", "backing, 196545, 64")
    )
    example = d / "short"
    elf, _ = build("short", example, image)
    instructions = load(example / "instructions.json")
    pc = next(
        int(pc, 0)
        for pc, (_, op, _) in instructions.items()
        if op == "csel x3, x9, x3, lo"
    )
    raw = bytearray(elf.read_bytes())
    pos = 4096 + pc - 0x40200000
    assert struct.unpack_from("<I", raw, pos)[0] == 0x9A833123
    struct.pack_into("<I", raw, pos, 0xD2800803)
    elf.write_bytes(raw)
    call("audit", image, example, why="stale or modified image.elf")
    print(
        "Two clean CLI builds match. Tool failure, source, grant, stale proof, modified objects and renamed service checked."
    )


if __name__ == "__main__":
    main()
