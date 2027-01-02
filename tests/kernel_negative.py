# SPDX-License-Identifier: GPL-3.0-only
"""Offline mutations, failed boots and observer loss must not produce evidence."""

import json
import shutil
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from system_profile import ROOT, SRC, command

sys.path.insert(0, str(ROOT / "tools/system"))
import machine
import switches
from lab import checked
from link import build, load, rejects, sha
from receipt import reopen, seal
from user_trace import interrupts


def test():
    # The EL0 trace crosses the old EL1 limit without overwriting documents.
    state = [0] * 8192
    state[2] = 640
    state[79] = state[2700] = 1
    state[2684:2688] = [9, 0x41000000, 0, 1]
    samples = interrupts(state)
    assert len(samples) == 640 and samples[-1] == [9, 0x41000000, 0, 1]
    state[2] = 639
    rejects(lambda: interrupts(state))
    state[2] = 641
    rejects(lambda: interrupts(state))

    out = Path(tempfile.mkdtemp(dir=ROOT / "target", prefix="negative-"))
    print("Negative tests", out)
    sources = out / "systems"
    shutil.copytree(SRC, sources)
    shutil.copytree(ROOT / "examples/modules", out / "examples/modules")
    shutil.copytree(ROOT / "examples/regions", out / "examples/regions")
    for name in ("23", "24", "25", "orders"):
        m = sources / (name + ".json")
        d = load(m)
        d["stack_bytes"] = 288
        m.write_text(json.dumps(d))
        v = command("build", m, out / name)
        assert v["flow"]["bound"] == 288
        d["stack_bytes"] = 272
        m.write_text(json.dumps(d))
        command("audit", m, out / name, why="needs 288 bytes")
    m = sources / "24.json"
    d = load(m)
    d["stack_bytes"] = 16384
    m.write_text(json.dumps(d))
    dispatch = sources / "dispatch.zero"
    original = dispatch.read_text()
    dispatch.write_text(
        original.replace(
            "vectors failed failed failed failed failed",
            "vectors failed failed failed failed trap",
        )
    )
    command("build", m, out / "nested", why="unmodeled vector")
    dispatch.write_text(
        original.replace("release_frame()", "release_frame()\n    release_frame()")
    )
    command("build", m, out / "release", why="release without")
    dispatch.write_text(original)
    program = build(23, out / "expected")
    assert sha(program[0]) == sha(out / "23/image.elf")
    ok = out / "expected/live"
    checked(ok, program, [0], 23, True)
    seal(ok)
    reopen(ok)
    rejects(lambda: machine.run(ok, *program, bytes(8)), "empty run directory")
    for f in (
        "guest.elf",
        "input.bin",
        "interrupts.log",
        "switches.json",
        "state",
        "tables",
    ):
        file = ok / f
        raw = file.read_bytes()
        file.write_bytes(raw[:-1])
        rejects(lambda: reopen(ok), "changed run")
        file.write_bytes(raw)
    reopen(ok)

    def interrupted(*args):
        vm = args[1]
        vm.command("quit")
        raise InterruptedError("QEMU interrupted during observation")

    for key, callback, error in [
        ("interrupted", interrupted, InterruptedError),
        (
            "observer",
            lambda *a: (_ for _ in ()).throw(EOFError("observer lost")),
            EOFError,
        ),
    ]:
        dest = out / "expected" / key
        with patch.object(switches, "observe", callback):
            try:
                checked(dest, program, [0], 23, True)
            except error as e:
                print(key, str(e))
            else:
                raise AssertionError("partial boot accepted")
        assert (
            not (dest / "receipt.json").exists() and not (dest / "events.json").exists()
        )
    with patch.object(machine, "QEMU", str(out / "absent")):
        try:
            checked(out / "expected/missing", program, [0], 23, True)
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("missing emulator accepted")
    print(
        "Frame budgets, EL1 terminal vectors, freshness, trace and tool failures passed"
    )


if __name__ == "__main__":
    test()
