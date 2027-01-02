# SPDX-License-Identifier: GPL-3.0-only
"""Separate build inputs, read-only products and a source-free linker directory."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import shutil
import subprocess
import sys
import time

if not __debug__:
    raise SystemExit("Enable Python assertions")

BASE = Path(__file__).resolve().parent
REPO = BASE.parents[1]
REGION = REPO / "examples/regions"
VIEWS = REPO / "examples/views"
RULES = REPO / "examples/rules"
ZERO = REPO / "target/release/zero"


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load(p):
    return json.loads(p.read_bytes())


def save(p, v):
    p.write_text(json.dumps(v, indent=2, sort_keys=True) + "\n")


def materialize(name, dst):
    shutil.copytree(BASE/name, dst)
    spec = load(dst/"module.json")
    for sym in [spec["export"], *spec["imports"]]:
        shutil.copy2(BASE/"interfaces"/(sym+".zmi"), dst)
    if name == "boot":
        shutil.copy2(REGION/"start.zero", dst)
    else:
        stem = spec["export"].split(".")[1]
        if not (dst/(stem+".json")).exists():
            shutil.copy2(REGION/(stem+".json"), dst)
    helpers = {"messages": ["check_message", "range_fits"],
               "samples": ["check_sample", "sample_event", "range_fits", "tile_changed"]}
    for unit in helpers.get(name, []):
        src = VIEWS if unit.startswith("check_") else RULES
        for ext in [".zero", ".json"]:
            if (src/(unit+ext)).exists():
                shutil.copy2(src/(unit+ext), dst)


class Build:
    def __init__(self, mode, root):
        self.mode = mode
        self.t = {"quick": "bare", "emulated": "linux", "native": "linux", "band": "macos"}.get(mode, mode)
        self.root = root.resolve()
        self.reserve = load(BASE/"budgets.json")[self.t]
        self.linker = self.root/"link"
        self.src = self.root/"sources"
        self.obj = self.root/"objects"
        for p in (self.linker, self.src, self.obj):
            p.mkdir()
        self.log = []
        self.products = {}
        self.clients = {"boot": ["boot", "messages"], "band": ["band"]}.get(mode, ["messages", "samples"])
        host = subprocess.check_output(["rustc", "-vV"], text=True).split("host: ")[1].splitlines()[0]
        self.lld = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())/"lib/rustlib"/host/"bin/rust-lld"

    def run(self, stage, args, *, cwd=None, out=None, fail=False, env=None):
        cwd = cwd or self.root
        row = dict(stage=stage, utc=datetime.now(timezone.utc).isoformat(),
                   argv=list(map(str, args)), cwd=str(cwd))
        start = time.perf_counter_ns()
        p = subprocess.run(row["argv"], cwd=cwd, env=env, capture_output=True)
        row.update(ns=time.perf_counter_ns()-start, code=p.returncode)
        if p.stderr:
            (self.root/f"stderr-{len(self.log)}.txt").write_bytes(p.stderr)
        if out:
            out.write_bytes(p.stdout)
        self.log.append(row)
        with (self.root/"commands.jsonl").open("a") as f:
            print(json.dumps(row), file=f)
        if p.returncode != int(fail):
            raise SystemExit(f"{stage} failed ({p.returncode})\n{p.stderr.decode()[-1500:]}\n{p.stdout.decode()[-1450:]}")
        return p.stdout

    def arguments(self, names):
        return [v for k in names for v in [self.src/k, self.obj/k]]

    def snapshot(self):
        return {str(p.relative_to(self.obj)): [sha(p), p.stat().st_ino, p.stat().st_mtime_ns]
                for k in self.clients for p in sorted((self.obj/k).iterdir())}

    def compile(self, name):
        src, obj = self.src/name, self.obj/name
        materialize(name, src)
        if name in self.clients:
            assert not list(self.src.rglob("copy_checked.zero"))
        record = self.run("compile-"+name, [ZERO, "module", "emit", self.t, obj, src],
                          cwd=src, out=self.root/(name+".json"))
        self.products[name] = json.loads(record)
        assert load(obj/"proof.json") == self.products[name]
        for p in obj.iterdir():
            p.chmod(0o444)

    def prepare(self):
        for file in sorted((BASE/"interfaces").glob("*.zmi")):
            self.run("interface", [ZERO, "module", "describe", self.t, file], out=self.root/(file.stem+".canonical.json"))
        for name in self.clients:
            self.compile(name)  # No provider source exists in this build yet.
            assert self.products[name]["status"] == "conditional"
        self.lock = self.snapshot()
        save(self.root/"frozen.json", self.lock)
        for name in ["forward", "reverse"]:
            self.compile(name)
            assert self.products[name]["status"] == "provider proved"
        if sys.platform == "darwin":
            for p in self.files([*self.clients, "forward", "reverse"]):
                self.run("object-dump", ["xcrun", "llvm-objdump", "-dhtr", p],
                         out=self.root/(p.parent.name+"-"+p.stem+".dump"))
        a, b = [self.products[k]["export"] for k in ["forward", "reverse"]]
        assert a == b
        assert self.lock == self.snapshot()

    def files(self, names):
        return [p for k in names for p in sorted((self.obj/k).glob("*.o"))]

    def bare(self, names, out, permute=False):
        args = [self.lld, "-flavor", "gnu", "-m", "aarch64elf", "--no-undefined", "--no-relax",
                "--build-id=none", "--fatal-warnings", "-Map="+str(out/"image.map"), "-T"]
        args += [REGION/"virt.ld"] if self.t == "boot" else [VIEWS/"library.ld", "--entry=0"]
        files = self.files(names)
        self.run("link-"+out.name, [*args, *(files[::-1] if permute else files), "-o", out/"image.elf"], cwd=self.linker)
        (out/"image.elf").chmod(0o644)

    def command(self, names, image, prior=None):
        return [ZERO, "module", "audit", self.t, self.reserve, image,
                *(["--against", prior] if prior else []), *self.arguments(names)]

    def build(self, provider, label, permute=False):
        names = [*self.clients, provider]
        out = self.root/label
        out.mkdir()
        assert self.snapshot() == self.lock and not list(self.linker.rglob("*.zero"))
        if self.t in ("bare", "boot"):
            self.bare(names, out, permute)
            image = out/"image.elf"
        else:
            from host import link
            link(self, names, out)
            image = out/"host"
        proof = json.loads(self.run("audit-"+label, self.command(names, image), out=out/"audit.json"))
        assert proof["certified"] and proof["image"]["sha256"] == sha(image)
        assert self.snapshot() == self.lock
        for k in self.clients:
            u = self.products[k]
            binding, = [b for b in proof["modules"]["bindings"] if b["export"] == u["module"]["export"]]
            assert binding["proof_sha256"] == u["proof_sha256"]
            sym = binding["symbol"]
            if k != "boot":
                assert proof["linked"][sym]["proof"]["transported_from"] == u["objects"][sym]["summary_sha256"]
        if sys.platform == "darwin":
            syms = ",".join(f["symbol"] for f in proof["linked"].values())
            self.run("disassembly", ["xcrun", "llvm-objdump", "--disassemble-symbols="+syms, image], out=out/"linked.dump")
        print(label, self.t, proof["image"]["sha256"], "stack", proof["max_stack"], flush=True)
        return image, proof

    def reopen(self, provider, image):
        out = image.parent
        self.run("reopen-"+out.name, self.command([*self.clients, provider], image, out/"audit.json"), out=out/"reopened.json")
        assert self.snapshot() == self.lock

    def compare(self, a, b):
        (ia, ca), (ib, cb) = a, b
        diff = {}
        for name, u in ca["linked"].items():
            v = cb["linked"][name]
            def words(image, rec):
                body = rec["body"]
                buf = image.read_bytes()[body["offset"]:][:body["size"]]
                assert hashlib.sha256(buf).hexdigest() == rec["sha256"]
                return [buf[i:i+4].hex() for i in range(0, len(buf), 4)]
            x, y = words(ia, u), words(ib, v)
            from itertools import zip_longest
            changes = [[i*4, l, r] for i, (l, r) in enumerate(zip_longest(x, y)) if l != r]
            diff[name] = {"words": changes, "sizes": [len(x)*4, len(y)*4],
                          "addresses": [u["body"]["start"], v["body"]["start"]]}
            if name != "copy_checked":
                rel = ca["objects"][name]["body"]["relocations"]
                assert len(x) == len(y) and all(str(delta[0]) in rel for delta in changes)
        assert diff["copy_checked"]["words"] and sha(ia) != sha(ib)
        for proof, order in [(ca, "increasing"), (cb, "decreasing")]:
            assert proof["linked"]["copy_checked"]["proof"]["induction"]["order"] == order
        save(self.root/"changed-words.json", diff)
        save(self.root/"unchanged.json", self.snapshot())
        save(self.root/"measurements.json", {v["stage"]: v["ns"] for v in self.log
                                            if v["stage"].startswith(("compile-", "link-", "audit-"))})
        assert self.snapshot() == self.lock and not list(self.linker.rglob("*.zero"))
