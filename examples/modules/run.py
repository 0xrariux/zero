# SPDX-License-Identifier: GPL-3.0-only
"""Only run images that have passed the complete composition audit."""
from pathlib import Path
import sys
import host
from build import Build, REGION, load, save, sha
from faults import Faults


def main():
    mode, root = sys.argv[1:]
    b = Build(mode, Path(root))
    b.prepare()
    if mode in ("macos", "native", "emulated"):
        host.corpus(b)
    a = b.build("forward", "A")
    c = b.build("reverse", "B")
    b.compare(a, c)
    if mode == "quick":
        b.build("forward", "permuted", permute=True)
    for name, (image, proof) in zip(["forward", "reverse"], [a, c], strict=True):
        assert sha(image) == proof["image"]["sha256"]
        if mode == "boot":
            driver = [sys.executable, "-B", REGION/"boot.py", image.parent]
            b.run("boots-"+name, driver, out=image.parent/"run.log")
            b.reopen(name, image)
            b.run("observations-"+name, [*driver, "verify"], out=image.parent/"check.log")
            results = load(image.parent/"results.json")
            print(len(results), "boots ·", proof["autonomy"]["code_bytes"]//4, "Zero instructions")
        elif mode == "quick":
            b.reopen(name, image)
        elif mode == "band":
            from band.check import test
            test(b, image)
            b.reopen(name, image)
        else:
            host.run(b, image, proof)
            b.reopen(name, image)
            host.verify(b, image)
    if mode == "boot":
        def comparable(p):
            return [[r[k] for k in ("policy", "serial", "before", "after", "reads", "stores")]
                    for r in load(p.parent/"results.json")]
        assert comparable(a[0]) == comparable(c[0])
    if mode != "band":
        Faults(b, a, c).check()
    save(b.root/"finished.json", b.snapshot())
    assert b.snapshot() == load(b.root/"frozen.json")
    print("Both linked images audited · caller objects, proofs, inodes and timestamps unchanged")


if __name__ == "__main__":
    main()
