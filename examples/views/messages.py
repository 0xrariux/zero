# SPDX-License-Identifier: GPL-3.0-only
"""One immutable bare image. Compare QMP memory, the serial stream and every PC."""
import json
from pathlib import Path
import re
import struct
import sys

from oracle import MESSAGE, message, messages

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "boot"))
from run import drive, machine, match_path, save, sha


def expansion(linked, data, n):
    # Choose the path independently of the observed PC stream.
    view = linked["check_message"]["proof"]
    rule = linked["range_fits"]["body"]
    addresses = []
    for ins in view["instructions"]:
        addresses.append(ins["pc"])
        if ins["op"] == "B.LO short" and n < 16:
            return addresses + [ins["target"], ins["target"]+4]
        if ins["op"] == "B.NE reject":
            offset = ins["compare"][0]["Load"]["offset"]
            assert offset in (12, 14)
            if int.from_bytes(data[offset:offset+2], "little") != int(offset == 12):
                return addresses + [ins["target"], ins["target"]+4]
        if ins["op"] == "BL":
            addresses.extend(range(rule["start"], rule["start"]+rule["size"], 4))
        if ins["op"] == "RET with scalar result":
            return addresses
    raise ValueError("no returning path")


def check_serial(line, status):
    expected = [b" REJECTED END\n", b" ACCEPTED END\n", b"TRUNCATED END\n", b""]
    if line != expected[status]:
        raise ValueError(f"incomplete or wrong serial trace {line!r}")


def must_fail(check, *args, **kwargs):
    try:
        check(*args, **kwargs)
    except ValueError:
        return
    raise AssertionError("accepted a truncated trace")


def run(work, report, image, data, n, capacity):
    assert len(data) <= 48
    payload = struct.pack("<QQ", n, capacity) + data.ljust(48, b"\x95")
    invalid = n > 48  # Invalid metadata must never be passed as a slice.
    expected = 3 if invalid else message(payload[16:16+n], capacity)
    raw, _, post, _ = drive(work, image, report, payload, exit_code=int(invalid))
    serial = (work / "uart.out").read_bytes()
    check_serial(serial, expected)
    if serial:
        must_fail(check_serial, serial[:-1], expected)
        must_fail(check_serial, serial + serial, expected)
    slots = struct.unpack_from("<4Q", (work / "frame.bin").read_bytes())
    assert slots[:3] == (1, n, capacity)
    if not invalid:
        assert slots[3] == expected
    trace = (work / "exec.log").read_text().splitlines()
    pcs = [int(re.match(r"^Trace 0: \S+ \[[0-9a-f]+/([0-9a-f]+)/", s)[1], 16) for s in trace]
    linked = report["linked"]
    entry = linked["_start"]["proof"]
    edge, = [step["effects"]["guard_pc"] for step in entry["steps"] if step["binding"] == "result"]
    assert edge in entry["failure_edges"]
    options = dict(expansions={} if invalid else {"check_message": expansion(linked, data, n)},
                   error_edge=edge if invalid else None)
    match_path(pcs, report, **options)
    must_fail(match_path, pcs[:-1], report, **options)
    reads = [ins["pc"] for ins in linked["check_message"]["proof"]["instructions"]
             if ins["op"] == "scaled load from view" and ins["pc"] in pcs]
    assert len(reads) == (0 if invalid or n < 16 else 4)
    if invalid or n < 16:
        assert linked["range_fits"]["body"]["start"] not in pcs
    print(f"{n:2} bytes  {serial.decode().strip() or 'METADATA ERROR'}  reads={len(reads)}")
    return dict(sha256=sha(raw), payload_sha256=sha(payload), available=n, capacity=capacity,
                status=expected, serial=serial.decode(), reads=reads, instructions=len(pcs), post=post)


def main():
    out = Path(sys.argv[1])
    image = (out / "image.elf").resolve()
    report = json.loads((out / "audit.json").read_text())
    assert report["certified"] and report["autonomy"]["unattributed_rx_bytes"] == 0
    assert {row["symbol"] for row in report["provenance"]} == {"_start", "check_message", "range_fits"}
    assert report["image"]["sha256"] == sha(image.read_bytes())
    if sys.argv[2:] == ["verify"]:
        second = json.loads((out / "reopened.json").read_text())
        assert second["certified"] and second["image"] == report["image"]
        assert second["provenance"] == report["provenance"]
        print(report["autonomy"]["code_bytes"] // 4, "Zero instructions · reaudited", sha(image.read_bytes()))
        return
    machine(out)
    results = []
    for i, args in enumerate([*messages(), (MESSAGE, 49, 64), (MESSAGE, 2**64-1, 64)]):
        work = out / f"boot-{i}"
        work.mkdir()
        results.append(run(work, report, image, *args))
    assert len({r["sha256"] for r in results}) == 1
    assert (out / "boot-0/initial.input").read_bytes()[8:] == (out / "boot-1/initial.input").read_bytes()[8:]
    save(out / "results.json", results)


if __name__ == "__main__":
    main()
