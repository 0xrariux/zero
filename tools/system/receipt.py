# SPDX-License-Identifier: GPL-3.0-only
"""Reopen an actual boot without starting Cargo, the compiler, or QEMU.

The receipt detects stale or mixed evidence. It is not a signature.
"""

import sys
from pathlib import Path
from types import SimpleNamespace

from link import (
    ROOT,
    SRC,
    ZERO,
    audit,
    load,
    read_sections,
    require,
    save,
    segments,
    sha,
)

if not __debug__:
    raise SystemExit("Enable assertions")


def tools():
    files = [
        ROOT / "examples/boot/run.py",
        ROOT / "examples/modules/build.py",
        *sorted((ROOT / "tools/system").glob("*.py")),
    ]
    return {str(p.relative_to(ROOT)): sha(p) for p in files}


def sources(build):
    meta = load(build / "units.json")
    record = load(build / "binding.json")
    inputs = record["inputs"]
    (manifest,) = [p for p in SRC.glob("*.json") if sha(p) == inputs["manifest"]]
    require(load(manifest)["order"] == meta["spec"]["order"], "wrong manifest")
    files = [manifest, SRC / "platform.json"]
    require(sha(files[1]) == inputs["platform"], "platform changed")
    for unit in meta["spec"]["order"]:
        name = unit + ".zero"
        require(sha(SRC / name) == inputs[name], "unit changed " + unit)
        files.append(SRC / name)
    for rel in meta["spec"]["transfer"]:
        path = (SRC / rel).resolve()
        require(
            path.is_relative_to(ROOT)
            and sha(path) == record["transfer"]["inputs"][path.name],
            "contract changed",
        )
        files.append(path)
    return {str(p.relative_to(ROOT)): sha(p) for p in files}


def inputs(folder):
    build = folder.parent
    record = load(build / "binding.json")
    require(sha(ZERO) == record["compiler"], "different compiler or auditor")
    return dict(
        compiler=record["compiler"],
        verifier=tools(),
        sources=sources(build),
        products={
            str(f.relative_to(build)): sha(f)
            for f in [*build.glob("*"), *build.glob("provider/*")]
            if f.is_file()
        },
        evidence={
            f.name: sha(f)
            for f in folder.iterdir()
            if f.is_file() and f.name != "receipt.json"
        },
    )


def seal(folder, test=None):
    dest = folder / "receipt.json"
    assert not dest.exists()
    record = inputs(folder)
    if test:
        record["test"] = [str(test.relative_to(ROOT)), sha(test)]
    save(dest, record)


def reopen(folder):
    from events import words
    from mmu import policy, walk
    from user_trace import compare_live, records

    folder = folder.resolve()
    receipt = load(folder / "receipt.json")
    if "test" in receipt:
        name, digest = receipt.pop("test")
        test = (ROOT / name).resolve()
        require(test.parent == ROOT / "tests" and sha(test) == digest, "test changed")
    require(receipt == inputs(folder), "changed run, verifier or build")
    build = folder.parent
    run = load(folder / "run.json")
    record = load(build / "binding.json")
    require(run["binding"] == sha(build / "binding.json"), "binding changed")
    require(
        run["elf"]
        == record["binary"]
        == sha(folder / "guest.elf")
        == sha(build / "image.elf"),
        "wrong ELF",
    )
    assert run["verifier"] == tools() and run["input"] == sha(folder / "input.bin")
    for key, file in [
        ("units", "units.json"),
        ("origins", "origins.json"),
        ("linker_script", "layout.ld"),
    ]:
        assert sha(build / file) == record[key]
    assert load(build / "flow.json") == record["flow"]
    meta = load(build / "units.json")
    code = SimpleNamespace(**meta["object"], **meta["checked"], spec=meta["spec"])
    obj = {}
    for name, digest in record["objects"].items():
        path = build / (name + ".o")
        assert sha(path) == digest
        obj.update(read_sections(path.read_bytes()))
    leaf = b""
    if record["transfer"]:
        path = build / "provider/copy_checked.o"
        assert sha(path) == record["transfer"]["object"]
        leaf = read_sections(path.read_bytes())[".text"][1]
    raw = (folder / "guest.elf").read_bytes()
    lines = audit(raw, code, meta["sizes"], obj, leaf)
    assert lines == load(build / "instructions.json")
    for key, _, data in segments(raw, meta["sizes"]):
        assert (folder / ("initial." + key)).read_bytes() == data
        if key not in ("data", "bss"):
            assert (folder / ("post." + key)).read_bytes() == data
    assert (
        (folder / "post.input").read_bytes()
        == (folder / "input.bin").read_bytes()
        == (folder / "initial.input").read_bytes()
    )
    assert (folder / "uart.out").read_bytes() == b"1\n"
    s = words((folder / "state").read_bytes())
    policy([walk((folder / "tables").read_bytes(), t) for t in range(s[14])])
    traps = [s[i : i + 6] for i in range(5120, 5120 + s[3] * 6, 6)]
    ev = records((folder / "interrupts.log").read_text(), s, traps, lines)
    assert ev == load(folder / "events.json")
    if (folder / "switches.json").exists():
        compare_live(load(folder / "switches.json"), ev, sha(folder / "tables"))
    print("Verified boot", folder, run["elf"], len(ev), "EL0 exceptions")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Supply an exact boot directory")
    reopen(Path(sys.argv[1]))
