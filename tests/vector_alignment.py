# SPDX-License-Identifier: GPL-3.0-only
"""Offline links with the two effective input alignments seen for .vectors."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from link import section_headers
from profile_data import MAP
from system_profile import command


def check_vector_alignment(image, manifest):
    out = image.parent
    raw = image.read_bytes()
    offset, header = section_headers(raw)[".vectors"]
    address = MAP["vectors"][0]
    assert header[3] == address and header[5] == header[8] == 2048
    assert address % 2048 == 0
    field = offset + 48  # ELF64 sh_addralign
    obj = section_headers((out / "system.o").read_bytes())[".vectors"][1]
    print(out.name, ".vectors alignment in object and ELF", obj[8], header[8])

    # Reuse the fresh build's objects and exact linker invocation. Never boot
    # these copies, including the two links without the output constraint.
    link = json.loads((out / "commands.jsonl").read_text().splitlines()[-1])
    assert Path(link["program"]).name == "rust-lld"
    script = (out / "layout.ld").read_text()
    prefix = f".vectors {address:#x} : "
    assert script.count(prefix + "ALIGN(2048) {") == 1
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        work = Path(tmp) / "offline"
        shutil.copytree(out, work)
        for alignment in (1, 4):
            for fixed in (True, False):
                constraint = "ALIGN(2048) " if fixed else ""
                variant = script.replace(
                    prefix + "ALIGN(2048) {",
                    prefix + constraint + f"SUBALIGN({alignment}) {{",
                )
                (work / "layout.ld").write_text(variant)
                subprocess.run(
                    [link["program"], *link["arguments"]],
                    cwd=work,
                    check=True,
                    timeout=30,
                )
                other = (work / "image.elf").read_bytes()
                if fixed:
                    assert other == raw
                else:
                    assert section_headers(other)[".vectors"][1][8] == alignment
                    assert other[:field] == raw[:field]
                    assert other[field + 8 :] == raw[field + 8 :]
            # Only the ELF now differs among the certificate inputs.
            (work / "layout.ld").write_text(script)
            command("audit", manifest, work, why="stale or modified image.elf")
    print(out.name, "input alignments 1 and 4 matched, stale ELF rejected")
