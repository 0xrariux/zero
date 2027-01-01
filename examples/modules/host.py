# SPDX-License-Identifier: GPL-3.0-only
"""Capture one Rust host link and replace only the chosen Zero object."""
from build import BASE, REGION, REPO, RULES, VIEWS, load, save, sha
import json
import os
import shutil
import sys


def corpus(b):
    w = b.root/"corpus"
    w.mkdir()
    args = [REGION/(k+".zero") for k in ("copy_checked", "copy_message", "record_sample")]
    args += [VIEWS/"check_message.zero", VIEWS/"check_sample.zero"]
    args += [RULES/(k+".zero") for k in ("range_fits", "tile_changed", "sample_event")]
    b.run("oracle", [sys.executable, "-B", REGION/"verify.py", w, "prepare", *args],
          cwd=REPO, out=w/"oracle.log")
    assert sum(load(w/"counts.json")["counts"].values()) == 190234


def link(b, names, out):
    if out.name == "A":
        mac = b.t == "macos"
        wrapper = b.linker/("clang" if mac else "rust-lld")
        shutil.copyfile(BASE/"capture.py", wrapper)
        wrapper.chmod(0o755)
        env = dict(os.environ, LINK_CACHE=str(b.linker), REAL_LINKER=shutil.which("clang") if mac else str(b.lld),
                   VECTORS=str(b.root/"corpus/vectors.txt"))
        opts = ["-Clink-arg=-Wl,-map,"+str(out/"host.map")] if mac else [
            "--target", "aarch64-unknown-linux-musl", "-Ctarget-feature=+crt-static",
            "-Crelocation-model=static", "-Clink-arg=-Map="+str(out/"host.map")]
        source = BASE/"band/driver.rs" if b.mode == "band" else REGION/"consumer.rs"
        b.run("rust-host-with-link", ["rustc", "--edition", "2024", "-Dwarnings", "-O", "-Cpanic=abort",
              "-Cstrip=debuginfo", "-Clinker="+str(wrapper), *opts, source,
              *["-Clink-arg="+str(p) for p in b.files(names)], "-o", out/"host"], cwd=b.linker, env=env)
        argv = load(b.linker/"arguments.json")
        row, = [v for v in map(json.loads, (b.root/"commands.jsonl").read_text().splitlines()) if v["stage"] == "link-A"]
        b.log.append(row)
        assert all(str(p) in argv for p in b.files(names))
        b.host_objects = {p: sha(p) for p in b.linker.glob("rust-*.o")}
        assert b.host_objects
    else:
        argv = load(b.linker/"arguments.json")
        old, = b.files(["forward"])
        new, = b.files(["reverse"])
        assert names[-1] == "reverse" and argv.count(str(old)) == 1
        args = [str(new) if a == str(old) else a.replace(str(b.root/"A")+"/", str(out)+"/") for a in argv]
        assert all(str(p) in args for p in b.files(names)) and str(out/"host") in args
        assert b.host_objects == {p: sha(p) for p in b.linker.glob("rust-*.o")}
        b.run("link-B", args, cwd=b.linker)
    save(out/"rust-objects.json", {p.name: h for p, h in b.host_objects.items()})


def run(b, image, proof):
    out = image.parent
    assert proof["image"]["sha256"] == sha(image)
    if b.mode == "emulated":
        args = [sys.executable, "-B", RULES/"linux_guest.py", image, out/"audit.json"]
    else:
        args = [image]
    b.run("execute-"+out.name, args, out=out/"run.log")


def verify(b, image):
    out = image.parent
    for name in ("oracle.txt", "counts.json", "S.actual"):
        shutil.copy2(b.root/"corpus"/name, out)
    b.run("compare-"+out.name, [sys.executable, "-B", REGION/"verify.py", out, b.mode, "modules"],
          cwd=REPO, out=out/"results.log")
    print((out/"results.log").read_text(), end="")
