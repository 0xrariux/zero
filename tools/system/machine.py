# SPDX-License-Identifier: GPL-3.0-only
"""Read back QEMU's actual memory and device tree over private QMP pipes."""

import re
import struct
import subprocess
import sys
import time

from link import load, save, sha
from profile_data import MAP, ROOT

sys.path.insert(0, str(ROOT / "examples/boot"))
from run import QEMU, Monitor

MACHINE = "virt-11.1,secure=off,virtualization=off,gic-version=2,dtb-randomness=off"
BASE = [
    QEMU,
    "-machine",
    MACHINE,
    "-cpu",
    "cortex-a72",
    "-smp",
    "1",
    "-m",
    "128M",
    "-accel",
    "tcg",
    "-icount",
    "shift=3,align=off,sleep=off",
    "-nodefaults",
    "-display",
    "none",
    "-nic",
    "none",
    "-monitor",
    "none",
    "-no-reboot",
]


def dtb(data):
    magic, size, i, names = struct.unpack_from(">4I", data)
    assert magic == 0xD00DFEED and size <= len(data)
    stack = []
    props = {}
    while i < size:
        (k,) = struct.unpack_from(">I", data, i)
        i += 4
        if k == 1:
            end = data.index(0, i)
            stack.append(data[i:end].decode())
            i = (end + 4) & ~3
        elif k == 2:
            stack.pop()
        elif k == 3:
            n, off = struct.unpack_from(">II", data, i)
            key = data[names + off : data.index(0, names + off)].decode()
            props["/".join(stack) + "/" + key] = data[i + 8 : i + 8 + n]
            i = (i + n + 11) & ~3
        elif k == 9:
            break
        else:
            assert k == 4

    def cells(path):
        b = props["/" + path]
        return struct.unpack(">" + str(len(b) // 4) + "I", b)

    assert cells("memory@40000000/reg") == (0, 0x40000000, 0, 0x8000000)
    assert cells("pl011@9000000/reg") == (0, 0x9000000, 0, 4096)
    assert cells("intc@8000000/reg") == (0, 0x8000000, 0, 65536, 0, 0x8010000, 0, 65536)
    assert b"arm,cortex-a15-gic" in props["/intc@8000000/compatible"]
    assert cells("timer/interrupts")[3:6] == (1, 14, 0x104)
    assert b"arm,pl011" in props["/pl011@9000000/compatible"]
    ref = cells("pl011@9000000/clocks")[0]
    (clock,) = [
        k[:-8]
        for k, v in props.items()
        if k.endswith("/phandle") and v == struct.pack(">I", ref)
    ]
    assert props[clock + "/clock-frequency"] == struct.pack(">I", 24000000)
    assert [
        v
        for k, v in props.items()
        if k.startswith("/cpus/") and k.endswith("/compatible") and b"cortex" in v
    ] == [b"arm,cortex-a72\0"]
    return {
        k: v.hex()
        for k, v in props.items()
        if k.startswith(("/pl011", "/intc", "/timer", "/memory@", clock))
    }


def run(folder, image, verify, payload, *, observe=False, terminal=None, timeout=5):
    if any(folder.iterdir()):
        raise ValueError("use an empty run directory")
    loads = verify()
    assert 0 < len(payload) <= 4096
    import shutil

    binding = load(image.parent / "binding.json")
    # Keep commas and host directories out of QEMU's device option grammar.
    dest = folder / "guest.elf"
    shutil.copyfile(image, dest)
    assert sha(dest) == binding["binary"]
    import hashlib

    from receipt import tools

    save(
        folder / "run.json",
        dict(
            elf=sha(dest),
            verifier=tools(),
            input=hashlib.sha256(payload).hexdigest(),
            binding=sha(image.parent / "binding.json"),
            qemu=subprocess.check_output(
                [QEMU, "--version"], text=True, timeout=5
            ).splitlines()[0],
        ),
    )
    (folder / "input.bin").write_bytes(payload)
    args = BASE + [
        "-serial",
        "file:uart.out",
        "-S",
        "-qmp",
        "stdio",
        "-device",
        "loader,file=guest.elf,cpu-num=0",
        "-device",
        "loader,file=input.bin,addr=0x40600000,force-raw=on",
        "-d",
        "int",
        "-D",
        "interrupts.log",
    ]
    users = "a" in binding["objects"]
    if users:
        import switches as inspector
    else:
        import observe as inspector
    banks = ("contexts", "tables", "backing") if users else ()

    with (
        inspector.channel(observe, args) as (sock, fds),
        (folder / "errors").open("wb") as err,
        subprocess.Popen(
            args,
            cwd=folder,
            pass_fds=fds,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=err,
        ) as p,
    ):
        try:
            save(folder / "args.json", args)
            vm = Monitor(p)

            def mem(key, base, n):
                vm.command("pmemsave", val=base, size=n, filename=key)
                return (folder / key).read_bytes()

            def registers(stage):
                regs = vm.hmp("info registers")
                (folder / (stage + ".regs")).write_text(regs)
                assert "EL1h" in regs
                return {
                    k: int(v, 16)
                    for k, v in re.findall(r"\b(PC|SP|PSTATE)=([0-9a-fA-F]+)", regs)
                }

            pre = registers("pre")
            assert "version 11." in load(folder / "run.json")["qemu"]
            assert pre["PC"] == MAP["kernel"][0] and pre["PSTATE"] & 0x3CF == 0x3C5
            assert mem("initial.stack", *MAP["stack"]) == bytes(MAP["stack"][1])
            assert len(vm.command("query-cpus-fast")) == 1
            roms = vm.hmp("info roms")
            (folder / "roms").write_text(roms)
            expected = [(addr, len(data)) for _, addr, data in loads] + [
                (0x40000000, 0x100000),
                (0x40600000, len(payload)),
            ]
            actual = [
                (int(a, 16), int(n, 16))
                for a, n in re.findall(
                    r"addr=([0-9a-f]+) size=0x([0-9a-f]+) mem=ram", roms
                )
            ]
            ordered = sorted(expected)
            assert all(a + n <= b for (a, n), (b, _) in zip(ordered, ordered[1:]))
            assert mem("initial.input", MAP["input"][0], len(payload)) == payload
            assert sorted(actual) == sorted(expected), (actual, expected)
            save(folder / "devices.json", dtb(mem("virt.dtb", 0x40000000, 0x100000)))
            for key in ("state", "arena") + banks:
                assert mem("initial." + key, *MAP[key]) == bytes(MAP[key][1])
            for key, base, data in loads:
                assert mem("initial." + key, base, len(data)) == data
            if sock is not None:
                inspector.observe(sock, vm, mem, folder, image, observe)
            if terminal is None:
                vm.command("cont")
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    assert p.poll() is None
                    if (folder / "uart.out").read_bytes() == b"1\n":
                        break
                    time.sleep(0.005)
                else:
                    raise TimeoutError("no complete guest result")
                time.sleep(0.01)
                vm.command("stop")
            else:
                assert observe == "nested"
            regs = registers("post")
            assert regs["PSTATE"] & 0x3CF == 0x3C5
            if binding["flow"]["capture"]:
                assert "FPU disabled" in (folder / "post.regs").read_text()
            for key, base, data in loads:
                if key not in ("data", "bss"):
                    assert mem("post." + key, base, len(data)) == data
            assert mem("post.input", MAP["input"][0], len(payload)) == payload
            ram = {
                key: mem(key, *MAP[key])
                for key in ("state", "data", "bss", "arena", "stack") + banks
            }
            vm.command("quit")
            assert p.wait(timeout=2) == 0
            save(folder / "qmp.json", vm.log)
            if terminal is None:
                assert (folder / "uart.out").read_bytes() == b"1\n", regs
                assert regs["SP"] == sum(MAP["stack"]), regs
            else:
                assert (folder / "uart.out").read_bytes() == b"1"
                assert regs["PC"] == terminal and regs["SP"] == sum(MAP["stack"]) - 288
            pc = regs["PC"] - MAP["kernel"][0] + (4 if terminal is not None else 0)
            assert loads[0][2][pc - 4 : pc] == bytes.fromhex("7f2003d5")
            assert sha(dest) == sha(image) == binding["binary"]
            bound = binding["flow"]["bound"]
            assert ram["stack"][: MAP["stack"][1] - bound] == bytes(
                MAP["stack"][1] - bound
            )
            return ram
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=3)
