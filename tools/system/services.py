# SPDX-License-Identifier: GPL-3.0-only
"""Load only input bytes. Read replies, service RAM and traps from a stopped VM."""

import struct
import tempfile
from pathlib import Path

import mmu
from lab import words
from link import ROOT, build, save, sha
from machine import run
from receipt import seal


class Service:
    def __init__(self, manifest):
        self.root = Path(tempfile.mkdtemp(dir=ROOT / "target", prefix="service-"))
        print("evidence", self.root, flush=True)
        self.image, self.verify = build(manifest.stem, self.root / "build", manifest)
        self.digest = sha(self.image)

    def case(
        self, name, a, b, *, config=(), enabled=True, first=0, recycle=0, observe=False
    ):
        assert len(config) <= 8 and len(a) <= 16 and len(b) <= 16
        data = [0] * 272
        data[:6] = [9001, int(enabled), first, recycle, len(a), len(b)]
        data[8 : 8 + len(config)] = config
        for client, requests in enumerate((a, b)):
            for i, record in enumerate(requests):
                assert 4 <= len(record) <= 8
                off = 16 + client * 128 + i * 8
                data[off : off + len(record)] = record
        folder = self.image.parent / name
        folder.mkdir()
        payload = struct.pack("<272Q", *data)
        assert sha(self.image) == self.digest
        ram = run(folder, self.image, self.verify, payload, observe=observe)
        s = words(ram["state"])
        tape = (folder / "interrupts.log").read_text()
        traps = mmu.check(25, folder, ram, s, tape)
        assert s[1] and s[16:19] == (2, 2, 2) and s[24] == 0
        assert s[2] == tape.count("[IRQ]") and traps and traps[0][0] == first
        events = [(who, esr) for who, esr, *_ in traps]
        assert [code for who, code in events if who == 2] == [
            0x56000029,
            0x5600002A,
        ] * s[29]
        # Each successful delivery has its own preceding request and reply.
        for i, (who, esr) in enumerate(events):
            if who == 2 and esr == 0x56000029:
                assert events[i - 1][1] == 0x56000028 and events[i - 1][0] < 2
                assert events[i + 1] == (2, 0x5600002A)
        if not enabled:
            assert s[29] == 0 and "to AArch64 EL0 PC 0x41002" not in tape
        backing = words(ram["backing"])

        def replies(client, n):
            base = client * 8192 + 200
            return [backing[j : j + 2] for j in range(base, base + 2 * n, 2)]

        answers = [replies(0, len(a)), replies(1, len(b))]
        storage = backing[16384 : 16384 + 1024]
        save(
            folder / "observations.json",
            dict(
                events=events,
                replies=answers,
                delivered=s[29],
                generations=s[20:22],
                elf=self.digest,
            ),
        )
        print(name, "deliveries", s[29], "generations", s[20:22], flush=True)
        return answers, storage, s, traps

    def finish(self, test):
        for log in sorted(self.image.parent.glob("*/run.json")):
            seal(log.parent, Path(test).resolve())
            print("Boot", log.parent)
