# SPDX-License-Identifier: GPL-3.0-only
"""Read live TCG state over an inherited, anonymous socket. No target writes."""

import socket
import struct
import time
from contextlib import contextmanager

from link import load, save
from profile_data import MAP, FRAME


@contextmanager
def channel(enabled, argv):
    if not enabled:
        yield None, ()
        return
    argv[argv.index("shift=3,align=off,sleep=off")] = "shift=3,align=off,sleep=on"
    host, guest = socket.socketpair()
    with host, guest:
        host.settimeout(4)
        argv.extend(
            ["-chardev", f"socket,id=dbg,fd={guest.fileno()}", "-gdb", "chardev:dbg"]
        )
        yield host, (guest.fileno(),)


def observe(sock, vm, mem, folder, image, mode):
    """Stop at actual vector entry, before ERET and after a hardware single step."""
    instructions = load(image.parent / "instructions.json")
    ops = {int(pc, 0): row[1] for pc, row in instructions.items()}
    stops = {pc: op for pc, op in ops.items() if op in ("eret", "wfi")}
    top = sum(MAP["stack"])
    if mode == "bss":
        assert "reservation.zero" in load(image.parent / "binding.json")["inputs"]
        from profile_data import SRC

        lines = (SRC / "reservation.zero").read_text().splitlines()
        for marker, kind in [
            ("put(bss, i, 0)", "dirty"),
            ("count = get(input, 0)", "cleared"),
        ]:
            location = f"reservation.zero:{lines.index('    ' + marker) + 1}"
            pc = next(
                int(a, 0) for a, row in instructions.items() if row[0] == location
            )
            stops[pc] = kind
    else:
        assert mode in ("irq", "nested")
        for slot, kind in [(4, "sync"), (5, "irq")]:
            stops[MAP["vectors"][0] + 128 * slot] = kind
        for pc, op in ops.items():
            if op == "str x9, [sp, #280]":
                stops[pc + 4] = "saved"

    def read(n=1):
        block = sock.recv(n)
        if not block:
            raise EOFError("short debugger stream")
        return block

    def packet(command):
        data = command.encode()
        sock.sendall(b"$" + data + b"#" + ("%02x" % (sum(data) & 255)).encode())
        assert read() == b"+" and read() == b"$"
        response = bytearray()
        while (v := read()) != b"#":
            response += v
            assert len(response) <= 4096
        assert int(read() + read(), 16) == sum(response) & 255
        sock.sendall(b"+")
        return response.decode()

    def regs():
        return struct.unpack("<33QI", bytes.fromhex(packet("g")))

    def watch(pc, on):
        assert packet(("Z" if on else "z") + f"1,{pc:x},4") == "OK"

    def advance(cmd):
        reason = packet(cmd)
        assert reason.startswith(("T05", "S05")), reason
        return regs()

    vm.deadline = time.monotonic() + 60
    assert packet("?").startswith(("T05", "S05"))
    for pc in stops:
        watch(pc, True)
    log = []
    pending = None
    snapshot = None
    for _ in range(1600):
        before = advance("c")
        pc = before[32]
        kind = stops[pc]
        if kind == "wfi":
            if mode == "nested":
                assert pending and pending["kind"] == "irq" and "nested" in pending
                assert before[31] == top - FRAME
                assert snapshot == struct.unpack(
                    "<36Q", mem("stopped.frame", top - FRAME, FRAME)
                )
                pending["halt"] = before
                log.append(pending)
            else:
                assert pending is None and before[31] == top
            break
        watch(pc, False)
        if kind in ("dirty", "cleared"):
            data = mem(kind, *MAP["bss"])
            poison = (folder / "input.bin").read_bytes()[8:16]
            assert any(poison)
            assert data == (poison * 512 if kind == "dirty" else bytes(4096))
            log.append(kind)
            del stops[pc]
            continue
        if kind == "sync" and pending:
            assert (
                mode == "nested"
                and "nested" not in pending
                and before[31] == top - FRAME
            )
            assert snapshot == struct.unpack(
                "<36Q", mem("nested.frame", top - FRAME, FRAME)
            )
            pending["nested"] = before
        elif kind in ("sync", "irq"):
            assert pending is None and before[31] == top and before[33] & 0x3CF == 0x3C5
            pending = dict(kind=kind, entry=before)
        elif kind == "saved":
            assert pending and snapshot is None and before[31] == top - FRAME
            snapshot = struct.unpack("<36Q", mem("live.frame", top - FRAME, FRAME))
            assert pending["entry"][:31] == snapshot[:31]
            assert snapshot[33] & 15 == 5
            assert bool(snapshot[33] & 128) == (pending["kind"] == "sync")
            pending["frame"] = snapshot
        else:
            assert kind == "eret" and pending and snapshot is not None
            assert snapshot == struct.unpack(
                "<36Q", mem("live.frame", top - FRAME, FRAME)
            )
            assert before[:31] == snapshot[:31] and before[31] == top
            pending["eret"] = before
        after = advance("s")
        if kind == "eret":
            assert (
                after[:31] == snapshot[:31]
                and after[31] == top
                and after[32] == snapshot[32]
            )
            assert (after[33] ^ snapshot[33]) & 0xF00003CF == 0
            pending["after"] = after
            log.append(pending)
            pending = snapshot = None
        watch(pc, True)
    else:
        raise AssertionError("debugger stop budget exhausted")
    for pc in stops:
        watch(pc, False)
    if mode == "bss":
        assert log == ["dirty", "cleared"]
    else:
        assert log and log[0]["kind"] == "sync" and any(v["kind"] == "irq" for v in log)
    save(folder / "live.json", log)
