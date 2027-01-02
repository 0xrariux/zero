# SPDX-License-Identifier: GPL-3.0-only
"""Noninteractive ARM64 system tests. No expected result is placed in guest memory."""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import struct
import subprocess
import sys
import time

if not __debug__:
    raise SystemExit("Enable Python assertions")

QEMU = os.environ.get("QEMU", "qemu-system-aarch64")
MACHINE = "virt-11.1,secure=off,virtualization=off,gic-version=3,dtb-randomness=off"
BASE = [QEMU, "-machine", MACHINE, "-cpu", "cortex-a72", "-smp", "1", "-m", "128M",
        "-accel", "tcg,one-insn-per-tb=on", "-nodefaults", "-display", "none",
        "-nic", "none", "-monitor", "none", "-no-reboot"]
REFERENCE = Path("tests/data")
MAX = (1 << 64) - 1
CASES = [
    (56, 64, 5120, 5120, 1, 1, 1),
    (57, 64, 5120, 5120, 0, 1, 0),
    (MAX, 64, 5120, 5120, 0, 1, 0),
    (56, 64, 5119, 5120, 1, 0, 0),
    (56, 64, 65280, 65280, 1, 1, 1),
    (56, 64, 65281, 5120, 1, 0, 0),
    (56, 64, 5120, 0, 1, 0, 0),
    (0, 7, 0, 1, 0, 0, 0),
]
EXTRA = [
    (MAX - 8, MAX, 1, 1), (MAX - 7, MAX, 1, 1), (MAX - 9, MAX - 1, MAX, 1),
    (MAX - 8, MAX - 1, 65280, 1), (0, 8, MAX, MAX), (0, 9, 1, 2),
    (0, 8, 5120, 5121), (7, 15, 5120, 5119), (1 << 63, (1 << 63) + 8, 65280, 65281),
    (1 << 32, (1 << 32) + 7, 65535, MAX), (32760, 32768, 0, 0), (32761, 32768, 1, 0),
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(file, value):
    file.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def oracle(values):
    start, capacity, score, threshold = values
    fits = start + 8 <= capacity
    changed = 0 < threshold <= score <= 255 * 256
    return tuple(map(int, (fits, changed, fits and changed)))


def fixtures(extra):
    linux = [tuple(map(int, line.split())) for line in (REFERENCE / "case.tsv").read_text().splitlines()[1:]]
    assert linux == CASES
    for row in CASES:
        assert oracle(row[:4]) == row[4:]
        yield "reference", row[:4]
    if extra:
        for values in EXTRA:
            yield "edge", values
        # Probe one real position of each synthetic frame. The reference
        # counts are checked independently, using that frame's two possible scores.
        frames = (REFERENCE / "grid.tsv").read_text().splitlines()[1:]
        assert len(frames) == 13
        for line in frames:
            frame, n, delta, active = map(int, line.split()[:4])
            assert active == sum(oracle((8*k, 32768, 256*delta if k < n else 0, 5120))[2]
                                 for k in range(4096))
            k = 6 if frame in (2, 3, 5) else 7
            yield "frame-%02d" % frame, (8*k, 32768, 256*delta if k < n else 0, 5120)


def machine(out):
    command = BASE + ["-serial", "null"]
    command[2] += ",dumpdtb=virt.dtb"
    subprocess.run(command, cwd=out, check=True, timeout=12)
    dtb = (out / "virt.dtb").read_bytes()
    magic, size, pos, strings = struct.unpack_from(">4I", dtb)
    assert magic == 0xd00dfeed and size <= len(dtb)
    nodes, stack = {}, []
    while True:
        kind, = struct.unpack_from(">I", dtb, pos)
        pos += 4
        if kind == 1:
            end = dtb.index(0, pos)
            stack.append(dtb[pos:end].decode())
            pos = (end + 4) & ~3
            nodes["/".join(stack)] = {}
        elif kind == 2:
            stack.pop()
        elif kind == 3:
            length, key = struct.unpack_from(">II", dtb, pos)
            pos += 8
            i = strings + key
            nodes["/".join(stack)][dtb[i:dtb.index(0, i)].decode()] = dtb[pos:pos+length]
            pos = (pos + length + 3) & ~3
        elif kind == 9:
            break
        else:
            assert kind == 4
    cpus = [n for n in nodes if n.startswith("/cpus/cpu@")]
    assert len(cpus) == 1 and b"arm,cortex-a72" in nodes[cpus[0]]["compatible"]
    ram = struct.unpack(">QQ", nodes["/memory@40000000"]["reg"])
    uart = nodes["/pl011@9000000"]
    mmio = struct.unpack(">QQ", uart["reg"])
    assert ram == (0x40000000, 128 << 20) and mmio == (0x9000000, 4096)
    assert b"arm,pl011" in uart["compatible"] and uart["clock-names"].startswith(b"uartclk\x00")
    clock, = [v for v in nodes.values() if v.get("phandle") == uart["clocks"][:4]]
    hz, = struct.unpack(">I", clock["clock-frequency"])
    assert hz == 24000000
    save(out / "machine.json", dict(command=command, dtb_sha256=sha(dtb), cpu=cpus, ram=ram,
        uart=mmio, hz=hz, version=subprocess.check_output([QEMU, "--version"], text=True).splitlines()[0]))


def remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("deadline exceeded")
    return left


class Monitor:
    """QMP on anonymous pipes. No sockets or host devices."""
    def __init__(self, process):
        self.p = process
        self.buf = b""
        self.log = []
        self.deadline = time.monotonic() + 10
        assert "QMP" in self.receive()
        self.command("qmp_capabilities")

    def receive(self):
        while b"\n" not in self.buf:
            if not select.select([self.p.stdout], [], [], remaining(self.deadline))[0]:
                raise TimeoutError("QMP deadline")
            data = os.read(self.p.stdout.fileno(), 65536)
            if not data:
                raise RuntimeError("QEMU exited early")
            self.buf += data
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line)

    def command(self, name, **args):
        msg = dict(execute=name, arguments=args)
        self.log.append(msg)
        self.p.stdin.write(json.dumps(msg).encode() + b"\n")
        self.p.stdin.flush()
        while True:
            result = self.receive()
            if "event" not in result:
                if "return" not in result:
                    raise RuntimeError(result)
                return result["return"]

    def hmp(self, text):
        return self.command("human-monitor-command", **{"command-line": text}).replace("\r", "")


def validate(line, expected):
    if not re.fullmatch(rb"ZERO [01] [01] [01] END\n", line):
        raise ValueError("one complete line with END and LF required")
    if tuple(map(int, line.split()[1:4])) != expected:
        raise ValueError("result differs from host oracle")


def collect(path, deadline, process):
    while True:
        remaining(deadline)
        data = path.read_bytes() if path.exists() else b""
        if len(data) > 15:
            raise ValueError("extra serial output")
        if b"\n" in data:
            return data
        if process.poll() is not None:
            raise RuntimeError("early QEMU exit")
        time.sleep(0.005)


def rejects(out, report):
    line = (out / "01/uart.out").read_bytes()
    pcs = [int(s.split("/")[1], 16) for s in (out / "01/exec.log").read_text().splitlines()]
    match_path(pcs, report, True)
    tests = {
        "changed expected": lambda: validate(line, (1, 1, 0)),
        "missing END": lambda: validate(b"ZERO 1 1 1\n", (1, 1, 1)),
        "truncated": lambda: validate(line[:-2], (1, 1, 1)),
        "duplicate": lambda: validate(line * 2, (1, 1, 1)),
        "truncated PC trace": lambda: match_path(pcs[:-1], report, True),
    }
    rejected = {"paused before first instruction": (out / "01/deadline.txt").read_text().strip()}
    for case, test in tests.items():
        try:
            test()
        except (ValueError, TimeoutError) as err:
            rejected[case] = str(err)
        else:
            raise AssertionError(case)
    assert rejected["changed expected"] == "result differs from host oracle"
    print("Rejected wrong expectation for boot 1 · expected 1 1 0, observed 1 1 1")
    save(out / "negative.json", rejected)


def match_path(pcs, report, fits=None, *, expansions=None, error_edge=None):
    """Expand the checked path at each call and each observed polling retry."""
    linked = report["linked"]
    proof = linked["_start"]["proof"]
    pos = 0

    def consume(seq):
        nonlocal pos
        for pc in seq:
            if pos >= len(pcs) or pcs[pos] != pc:
                raise ValueError(f"missing or incorrect PC at position {pos}, expected {pc:#x}")
            pos += 1

    def visit(name):
        if expansions is not None:
            consume(expansions[name])
            return
        if name == "sample_event":
            arm = linked[name]["proof"]["paths"][0 if fits else 1]
            for ins in arm["instructions"]:
                consume([ins["pc"]])
                if "bl" in ins:
                    visit(ins["bl"]["callee"])
        else:
            body = linked[name]["body"]
            consume(range(body["start"], body["start"]+body["size"], 4))

    sites = {s["pc"]: s["callee"] for s in proof["sites"]}
    for step in proof["steps"]:
        fx = step["effects"]
        if "loop" in fx:
            head = fx["loop"]
            consume(range(step["start"], head, 4))
            for _ in range(fx["max_reads"]):
                consume(range(head, head+16, 4))
                if pos < len(pcs) and pcs[pos] == fx["ready"]:
                    break
                consume([head+16, head+20])
            else:
                raise ValueError("poll exceeded bound")
        elif step["op"] == {"Halt": 0}:
            consume(range(step["start"], step["end"]-4, 4))
            break
        else:
            for pc in range(step["start"], step["end"], 4):
                consume([pc])
                if pc == error_edge:
                    last = proof["terminals"][1]
                    consume(range(last["start"], last["wfi"]+4, 4))
                    if pos != len(pcs):
                        raise ValueError("PC trace continues after error WFI")
                    return
                if pc in sites:
                    visit(sites[pc])
    if pos != len(pcs):
        raise ValueError("PC trace continues after WFI")


def registers(monitor, dest):
    text = monitor.hmp("info registers")
    dest.write_text(text)
    regs = {k: int(v, 16) for k, v in re.findall(r"\b(PC|SP|PSTATE|X00)=([0-9a-fA-F]+)", text)}
    assert "EL1h" in text and regs["PSTATE"] & 0x3cf == 0x3c5
    return regs


def observe(vm, work, stage, rx, code, payload):
    regs = registers(vm, work / (stage + ".regs"))
    for name, addr, expected in (("text", rx["va"], code), ("input", 0x40600000, payload)):
        file = stage + "." + name
        vm.command("pmemsave", val=addr, size=len(expected), filename=file)
        assert (work / file).read_bytes() == expected, (file, "RAM mismatch")
    return regs


def check_trace(work, report, fits):
    raw = (work / "exec.log").read_text().splitlines()
    pcs = [int(m[1], 16) for line in raw
           if (m := re.match(r"^Trace 0: \S+ \[[0-9a-f]+/([0-9a-f]+)/", line))]
    assert len(pcs) == len(raw) and pcs
    linked = report["linked"]
    entry = linked["_start"]["proof"]
    functions = {v["body"]["start"]: k for k, v in linked.items()}
    rx, = report["image"]["container"]["segments"]
    assert all(pc % 4 == 0 and rx["va"] <= pc < rx["va"] + rx["filesz"] for pc in pcs)
    match_path(pcs, report, fits)
    calls = [functions[pc] for pc in pcs if pc in functions]
    assert calls == ["_start", "range_fits", "tile_changed", "sample_event", "range_fits"] + (
        ["tile_changed"] if fits else [])
    end = entry["terminals"][0]
    assert pcs[0] == rx["va"] and pcs[-1] == end["wfi"]
    assert not set(entry["failure_edges"][1:]).intersection(pcs)
    assert entry["failure_target"] not in pcs
    return dict(instructions=len(pcs), functions=calls, last_pc=pcs[-1])


def drive(work, image, report, payload, test_deadline=False, exit_code=0, expected_final=None):
    (work / "input.bin").write_bytes(payload)
    rx, = report["image"]["container"]["segments"]
    raw = image.read_bytes()
    code = raw[rx["off"]:rx["off"]+rx["filesz"]]
    entry = report["linked"]["_start"]["proof"]
    cmd = BASE + ["-serial", "file:uart.out", "-S", "-qmp", "stdio",
                  "-device", f"loader,file={image},cpu-num=0",
                  "-device", "loader,file=input.bin,addr=0x40600000,force-raw=on",
                  "-d", "exec,nochain", "-D", "exec.log"]
    save(work / "argv.json", cmd)
    assert sha(raw) == report["image"]["sha256"]
    with (work / "stderr.log").open("wb") as errors, subprocess.Popen(
            cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors) as p:
        try:
            vm = Monitor(p)
            assert not vm.command("query-status")["running"]
            roms = vm.hmp("info roms")
            tree = vm.hmp("info mtree")
            (work / "roms.txt").write_text(roms)
            assert "0000000009000000-0000000009000fff (prio 0, i/o): pl011" in tree
            assert "0000000040000000-0000000047ffffff (prio 0, ram): mach-virt.ram" in tree
            assert [(int(a, 16), int(n, 16)) for a, n in re.findall(
                r"addr=([0-9a-f]+) size=0x([0-9a-f]+) mem=ram", roms)] == [
                (0x40000000, 0x100000), (rx["va"], len(code)), (0x40600000, len(payload))]
            physical = {}
            for addr in [rx["va"], entry["sp"], 0x40600000, 0x9000000]:
                mapping = vm.hmp(f"gva2gpa {addr:#x}").strip()
                assert mapping == f"gpa: {addr:#x}", mapping
                physical[hex(addr)] = mapping
            pre = observe(vm, work, "initial", rx, code, payload)
            assert pre["PC"] == report["autonomy"]["entry"] == rx["va"]
            if test_deadline:
                # The guest is intentionally still paused. A silent UART must fail.
                try:
                    collect(work / "uart.out", time.monotonic() + 0.03, p)
                except TimeoutError as error:
                    (work / "deadline.txt").write_text(str(error)+"\n")
                else:
                    raise AssertionError("accepted stalled guest")
            vm.command("cont")
            if exit_code == 0:
                collect(work / "uart.out", time.monotonic() + 5, p)
            else:
                while registers(vm, work / "poll.regs")["PC"] != entry["terminals"][exit_code]["resume"]:
                    remaining(vm.deadline)
                    time.sleep(0.005)
            time.sleep(0.025)  # allow the final drain and WFI, then verify both
            vm.command("stop")
            post = observe(vm, work, "final", rx, code, payload if expected_final is None else expected_final)
            assert post["PC"] == entry["terminals"][exit_code]["resume"] and post["X00"] == exit_code
            assert post["SP"] == entry["sp"]
            vm.command("pmemsave", val=post["SP"], size=entry["frame"], filename="frame.bin")
            vm.command("quit")
            assert p.wait(timeout=3) == 0
            save(work / "qmp.json", vm.log)
        finally:
            if p.poll() is None:
                p.kill()
    assert image.read_bytes() == raw and (work / "input.bin").read_bytes() == payload
    return raw, pre, post, physical


def trial(work, image, report, values, test_deadline=False):
    expected = oracle(values)
    payload = struct.pack("<4Q", *values)
    raw, pre, post, physical = drive(work, image, report, payload, test_deadline)
    line = (work / "uart.out").read_bytes()
    validate(line, expected)
    frame = struct.unpack_from("<11Q", (work / "frame.bin").read_bytes())
    assert frame == (1, *values, *expected, *(48+n for n in expected))
    trace = check_trace(work, report, expected[0])
    return dict(input=values, oracle=expected, serial=line.decode(), before=pre, after=post,
                sha256=sha(raw), input_sha256=sha(payload), physical=physical, trace=trace)


def main():
    if len(sys.argv) != 4 or sys.argv[3] not in ("eight", "all"):
        raise SystemExit("run.py BUILD_DIR NEW_RESULTS_DIR eight|all")
    build, out = map(Path, sys.argv[1:3])
    out.mkdir()
    image = (build / "image.elf").resolve()
    report = json.loads((build / "audit.json").read_text())
    manifest = json.loads((build / "manifest.json").read_text())
    assert report["certified"] and report["autonomy"]["certified"]
    assert manifest["image_sha256"] == sha(image.read_bytes()) == report["image"]["sha256"]
    assert manifest["certificate_sha256"] == sha((build / "audit.json").read_bytes())
    assert report["schema"] == "zero.boot/1"
    machine(out)
    results = []
    for i, (origin, values) in enumerate(fixtures(sys.argv[3] == "all"), 1):
        work = out / f"{i:02d}"
        work.mkdir()
        result = trial(work, image, report, values, test_deadline=i == 1)
        results.append(dict(id=i, origin=origin, **result))
        print(i, origin, result["serial"].strip(), flush=True)
    rejects(out, report)
    after = sha(image.read_bytes())
    assert all(x["sha256"] == after for x in results)
    save(out / "results.json", dict(elf_sha256_after=after, trials=results,
         cases_sha256=sha((REFERENCE / "case.tsv").read_bytes()),
         grid_sha256=sha((REFERENCE / "grid.tsv").read_bytes())))
    print(len(results), "direct boots with one audited ELF", after)


if __name__ == "__main__":
    main()
