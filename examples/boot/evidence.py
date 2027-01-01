# SPDX-License-Identifier: GPL-3.0-only
"""Independent checks for this application. The compiler does not know the protocol."""
import hashlib
import json
from pathlib import Path
import re
import sys

if not __debug__:
    raise SystemExit("Enable Python assertions")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path):
    return json.loads(path.read_text())


def stable(value):
    if isinstance(value, dict):
        return {k: stable(v) for k, v in value.items() if k != "audit_ns"}
    if isinstance(value, list):
        return list(map(stable, value))
    return value


def slot(i):
    return {"Slot": i}


def imm(n):
    return {"Literal": n}


def application(report, ir):
    linked = report["linked"]
    entry = linked["_start"]["proof"]
    steps = entry["steps"]
    assert ir["slots"] == 11
    assert [{k: s[k] for k in ("op", "binding", "line")} for s in steps] == ir["steps"]
    assert [s["effects"]["defined_slot"] for s in steps if s["binding"]] == list(range(11))
    assert entry["sp_set_at"] == 0x40200008 and entry["frame"] == 96
    assert entry["max_stack"] == report["max_stack"] == 160
    assert entry["lowest_sp"] == 0x40404000 - 160
    assert entry["max_status_reads"] == 17 * 4096
    ops = [s["op"] for s in steps]
    assert ops[:3] == ["Stack", "CurrentEl", {"Require": [slot(0), 1]}]
    assert ops[3:7] == [{"Load": i} for i in range(0, 32, 8)]
    calls = [
        ("range_fits", [slot(1), imm(8), slot(2)]),
        ("tile_changed", [slot(3), slot(4)]),
        ("sample_event", [slot(i) for i in range(1, 5)]),
    ]
    assert [(s["Call"]["name"], s["Call"]["args"]) for s in ops[7:10]] == calls
    assert [(s["callee"], s["arguments"]) for s in entry["sites"]] == calls
    assert ops[10:13] == [{"Add8": [slot(i), 48]} for i in range(5, 8)]
    def poll(bit):
        return {"Wait": dict(bit=bit, offset=24, limit=4096)}
    expected = [{"Write": [48, imm(0)]}, poll(3)]
    expected.extend({"Write": [reg, imm(value)]} for reg, value in
                    [(56, 0), (36, 13), (40, 1), (44, 96), (48, 257)])
    for byte in b"ZERO A B C END\n":
        value = slot(8 + byte - 65) if byte in b"ABC" else imm(byte)
        expected.extend([poll(5), {"Write": [0, value]}])
    assert ops[13:] == expected + [poll(3), {"Halt": 0}, {"Halt": 1}]
    assert len(entry["failure_edges"]) == 18
    assert [x["status_x0"] for x in entry["terminals"]] == [0, 1]
    assert entry["failure_target"] == entry["terminals"][1]["start"]
    paths = linked["sample_event"]["proof"]["paths"]
    assert len(paths) == 2 and all(p["source"] == p["machine"] for p in paths)
    for i, p in enumerate(paths):
        trace = p["machine"]
        assert trace["condition"] == [slot(4), imm(1), i == 0]
        assert trace["result"] == (slot(5) if i == 0 else imm(0))
        assert trace["calls"] == [
            dict(callee="range_fits", arguments=[slot(0), imm(8), slot(1)]),
            dict(callee="tile_changed", arguments=[slot(2), slot(3)])][:2-i]
    for key in ["range_fits", "tile_changed"]:
        proof = linked[key]["proof"]
        assert proof["contract_sha256"] == sha(Path("examples/rules", key+".json").read_bytes())
        assert all(proof["properties"][k] == "proved" for k in
                   ("no_stack", "no_memory", "no_calls", "machine_contract", "normalized"))


def manifest(root, tool):
    audit = read(root / "audit.json")
    assert audit["certified"] and audit["autonomy"]["certified"]
    assert audit["rules_sha256"] == (root / "rules.sha256").read_text().strip()
    for stage in ["emit", "objects"]:
        obj = read(root / (stage+".json"))
        assert obj["certified"] and stable(obj["objects"]) == stable(audit["objects"])
    application(audit, read(root / "check.json")["ir"])
    raw = (root / "image.elf").read_bytes()
    assert sha(raw) == audit["image"]["sha256"]
    elf = audit["image"]["container"]
    rx, = elf["segments"]
    assert rx["va"] == elf["entry"] == 0x40200000
    assert rx["flags"] == 5 and rx["filesz"] == rx["memsz"] == audit["autonomy"]["code_bytes"]
    assert not elf["undefined"] and not elf["host_optional"]
    linkmap = (root / "image.map").read_bytes()
    objects = re.findall(rb"^\s*([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+(\d+)\s+obj/(\w+)\.o:\(\.text\)$",
                         linkmap, re.M)
    names = [name.decode() for *_, name in objects]
    assert names == ["_start", "range_fits", "tile_changed", "sample_event"]
    listing = (root / "image.dump").read_text()
    words = {int(pc, 16): int(w, 16) for pc, w in
             re.findall(r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s", listing, re.M)}
    pos = rx["va"]
    origins = []
    for (va, physical, length, align, _), name in zip(objects, names):
        proof = audit["linked"][name]
        section = proof["body"]
        pc, size = section["start"], section["size"]
        assert proof["proof"]["certified"]
        assert pos == pc == int(va, 16) == int(physical, 16)
        assert size == int(length, 16) and int(align) == 4
        assert section["offset"] == rx["off"] + pos - rx["va"]
        body = raw[section["offset"]:section["offset"]+size]
        assert sha(body) == proof["sha256"]
        assert all(words[pc+i] == int.from_bytes(body[i:i+4], "little") for i in range(0, size, 4))
        obj = audit["objects"][name]
        path = Path(proof["source"])
        assert sha(path.read_bytes()) == proof["source_sha256"]
        assert (root / "sources" / path.name).read_bytes() == path.read_bytes()
        data = (root / "obj" / (name+".o")).read_bytes()
        assert sha(data) == obj["object_sha256"]
        assert data == (root / "repeated" / (name+".o")).read_bytes()
        assert sha((root / "obj" / (name+".s")).read_bytes()) == obj["assembly_sha256"]
        start = obj["body"]["offset"]
        rebuilt = bytearray(data[start:start+size])
        reloc = obj["body"]["relocations"]
        sites = proof["proof"].get("sites", [])
        assert {str(s["offset"]): s["callee"] for s in sites} == reloc
        for site in sites:
            i = site["offset"]
            callee = audit["linked"][site["callee"]]
            assert site["target"] == callee["body"]["start"] and not site["relays"]
            assert site["summary_sha256"] == callee["summary_sha256"]
            delta = site["target"] - (pc+i)
            assert -(1<<27) <= delta < (1<<27) and delta % 4 == 0
            old = int.from_bytes(rebuilt[i:i+4], "little")
            assert old == 0x94000000
            rebuilt[i:i+4] = (old | ((delta//4) & 0x3ffffff)).to_bytes(4, "little")
        assert rebuilt == body
        origin, = [v for v in audit["provenance"] if v["symbol"] == name]
        assert origin["padding"] == 0
        if name == "_start":
            origin["steps"] = proof["proof"]["steps"]
            assert [x["pc"] for x in proof["proof"]["words"]] == list(range(pc, pc+size, 4))
            assert all(int(x["word"], 16) == words[x["pc"]] for x in proof["proof"]["words"])
        origins.append(origin)
        pos += size
    assert pos == rx["va"] + rx["filesz"] and len(words)*4 == rx["filesz"]
    spans = [(0, 120, "ELF and program headers"), (int.from_bytes(raw[40:48], "little"), len(raw), "section headers")]
    spans.extend((s["file_offset"], s["file_offset"]+s["size"], s["name"]) for s in elf["sections"][1:])
    layout = []
    previous = 0
    for a, b, label in sorted(spans):
        assert previous <= a
        if a != previous:
            assert not any(raw[previous:a])
            layout.append(dict(start=previous, end=a, loaded=False, kind="zero alignment"))
        layout.append(dict(start=a, end=b, loaded=label==".text", kind=label, sha256=sha(raw[a:b])))
        previous = b
    assert previous == len(raw)
    return dict(image_sha256=sha(raw), compiler_sha256=sha(tool.read_bytes()), map_sha256=sha(linkmap),
        certificate_sha256=sha((root/"audit.json").read_bytes()), linker_script_sha256=sha((root/"virt.ld").read_bytes()),
        command=["rust-lld","-flavor","gnu","-m","aarch64elf","-T","virt.ld","--no-undefined",
                 "--fatal-warnings","--no-relax","--build-id=none","-Map=image.map",
                 *("obj/"+name+".o" for name in names),"-o","image.elf"],
        layout=layout, regions=elf["placement"], code=origins, unresolved=[], libraries=[], relays=[],
        instructions=len(words), application_checked=True, autonomy=audit["autonomy"])


if __name__ == "__main__":
    folder, zero = map(Path, sys.argv[1:])
    value = manifest(folder, zero)
    (folder/"manifest.json").write_text(json.dumps(value, indent=2, ensure_ascii=False)+"\n")
    print(value["instructions"], "instructions", value["image_sha256"])
