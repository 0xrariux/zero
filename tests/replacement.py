# SPDX-License-Identifier: GPL-3.0-only
"""Compare the actual products of the two service regressions."""

import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools/system"))
from link import read_sections, sha

if not __debug__:
    raise SystemExit("Enable assertions")


def example(name):
    trace = runpy.run_path(str(ROOT / f"tests/service_{name}.py"))
    return trace["runner"].image.parent


before, after = example("records"), example("counters")
for path in [
    "system.o",
    "system.s",
    "a.o",
    "b.o",
    "provider/copy_checked.o",
    "layout.ld",
]:
    assert sha(before / path) == sha(after / path), path
    print("Unchanged", path, sha(after / path))

old, new = (read_sections((d / "image.elf").read_bytes()) for d in (before, after))
for name in (".kernel", ".vectors", ".a", ".b"):
    assert old[name] == new[name], name
assert old[".service"][0] == new[".service"][0]
assert old[".service"][1] != new[".service"][1]
assert sha(before / "service.o") != sha(after / "service.o")
print("Changed only .service in the loadable sections")
