# SPDX-License-Identifier: GPL-3.0-only
"""Verify the executed consumer using independent text fixtures and runtime addresses."""
from pathlib import Path
import hashlib
import json
import sys

if not __debug__:
    raise SystemExit("Enable Python assertions")

root = Path(sys.argv[1])
mode = sys.argv[2]
target = "macos" if mode == "macos" else "linux"
log = (root / "run.log").read_text().splitlines()


def records(tag):
    return [s[len(tag)+1:] for s in log if s.startswith(tag + "\t")]


def normalized(value):
    if isinstance(value, dict):
        return {k: normalized(v) for k, v in value.items() if k != "audit_ns"}
    if isinstance(value, list):
        return list(map(normalized, value))
    return value


cert = json.loads((root / "audit.json").read_text())
assert cert["certified"] and cert["max_stack"] == 64
assert cert["image"]["sha256"] == hashlib.sha256((root / "host").read_bytes()).hexdigest()
for stage in ("objects", "emission"):
    objects = json.loads((root / (stage+".json")).read_text())
    assert objects["certified"] and normalized(objects["objects"]) == normalized(cert["objects"])
    assert objects["rules_sha256"] == cert["rules_sha256"]
assert set(cert["linked"]) == {"sample_event", "tile_changed", "range_fits"}
for name, entry in cert["linked"].items():
    source = Path("examples/rules", name+".zero")
    assert entry["proof"]["certified"]
    assert entry["source_sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
    if name != "sample_event":
        contract = source.with_suffix(".json").read_bytes()
        assert entry["proof"]["contract_sha256"] == hashlib.sha256(contract).hexdigest()
        assert entry["proof"]["properties"]["machine_contract"] == "proved"
sites = cert["linked"]["sample_event"]["proof"]["sites"]
assert [site["callee"] for site in sites] == ["range_fits", "tile_changed"]
for site in sites:
    body = cert["linked"][site["callee"]]
    assert site["target"] == body["body"]["start"]
    assert site["summary_sha256"] == body["summary_sha256"]
assert len(records("HOST")) == 1 and records("HOST")[0].split()[:2] == [target, "aarch64"]
assert records("SCALARS") == ["4913\t225\t5138"]
assert records("ALERTS") == ["6\t13"] and log.count("ZERO_SENSOR_OK") == 1
for key, count in (("case", 8), ("grid", 13)):
    ref = Path("tests/data", key+".tsv").read_text().splitlines()
    actual = records(key.upper())
    assert len(actual) == count and actual == ref[1:], key
    (root / (key+".tsv")).write_text("\n".join([ref[0], *actual])+"\n")
observed = {n: int(v) for n, v in (r.split() for r in records("ADDRESS"))}
assert set(observed) == set(cert["linked"])
slide, = {v - cert["linked"][n]["body"]["start"] for n, v in observed.items()}
assert slide % 4096 == 0
if target == "linux":
    elf = cert["image"]["container"]
    phdr, page, entry = map(int, records("AUXV")[0].split())
    assert elf["format"] == "ET_EXEC" and slide == 0 == elf["load_bias"]
    assert phdr == elf["segments"][0]["va"] + 64 and entry == elf["entry"]
    assert elf["segments"][0]["align"] % page == 0
if mode == "emulated":
    assert log[0].startswith("KERNEL_SHA256 ")
    assert any("Linux version 6.18.60-0-virt " in line for line in log)
    assert log[-1] == "ZERO_LINUX_OK" and records("CHILD_EXIT") == ["exit status: 0"]
summary = dict(mode=mode, target=target, sha256=cert["image"]["sha256"], slide=slide,
               addresses=observed, scalar_cases=5138, diagnostic_rows=8, frames=13,
               tile_decisions=53248, alerts=[6, 13], camera=False, mqtt=False)
(root/"results.json").write_text(json.dumps(summary, indent=2)+"\n")
print(f"{target} ({mode}) · 5,138 scalar cases · 13 frames · alerts 6 and 13")
