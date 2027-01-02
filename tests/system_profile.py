# SPDX-License-Identifier: GPL-3.0-only
"""Host-only checks of authority, syntax and the RAM profile."""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ZERO = ROOT / "target/release/zero"
SRC = ROOT / "systems"
if not __debug__:
    raise SystemExit("Enable assertions")


def command(*args, why=None, env=None, cwd=None, zero=ZERO):
    r = subprocess.run(
        [zero, "system", *args],
        cwd=cwd,
        capture_output=True,
        env=env,
        text=True,
        timeout=45,
    )
    if why is not None:
        assert r.returncode > 0 and why in r.stderr and "panicked" not in r.stderr, (
            args,
            why,
            r.stderr,
        )
        return
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def main():
    for path in SRC.glob("*.json"):
        if path.name == "platform.json":
            continue
        spec = json.loads(path.read_text())
        result = command("check", path)
        assert result["effects"] == {k: sorted(v) for k, v in spec["imports"].items()}
        assert result["owners"].keys() == spec["domains"].keys()
        if path.stem == "22":
            assert "mmio32.r:ack" in result["closure"]["guard"]
            assert "resume" in result["functions"]["tick"]
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp) / "source"
        shutil.copytree(SRC, d)
        m = d / "20.json"
        spec = json.loads(m.read_text())
        f = d / "context.zero"

        def denied(line, why):
            f.write_text(f"system fn begin kernel {{\n{line}\ngoto begin\n}}\n")
            command("check", m, why=why)

        for line, reason in [
            ("device32(uart_ctrl,2)", "reserved MMIO"),
            ("device64(uart_data,1)", "unsupported effect"),
            ("device32(uart_flags,0)", "MMIO direction"),
            ("device32(other,0)", "unknown peripheral"),
            ("put(state,0,read32(uart_data))", "MMIO direction"),
            ("wait_clear(uart_flags,32,0)", "polling bound"),
            ("wait_clear(uart_flags,8,65536)", "polling bound"),
            ("put(state,0,7)", "undeclared effect"),
            ("put(input,0,7)", "read-only"),
            ("put(frame,0,7)", "read-only"),
            ("put8(arena,4096,0)", "outside fixed"),
            ("put(state,0,get(input,512))", "outside fixed"),
            ("put(state,0,get8(arena,4096))", "outside fixed"),
            ("set_sys(CurrentEL,0)", "unsupported register"),
            ("set_sys(VBAR_EL1,1)", "unsupported register"),
            ("set_sys(CPACR_EL1,1)", "unsupported register"),
            ("set_sys(CNTP_TVAL_EL0,0)", "unsupported register"),
            ("set_sys(CNTP_CTL_EL0,2)", "unsupported register"),
            ("set_sys(CNTP_TVAL_EL0,1)", "missing ISB"),
            ("set_sys(TTBR0_EL1,0)", "unsupported register"),
            ("put(state,0,sys(TTBR0_EL1))", "invalid u64"),
            ("copy(state,0,state,10,4)", "disjoint"),
            ("copy(input,0,state,0,read32(ack))", "saved operands"),
            ("put(state,0,argument(8))", "invalid u64"),
            ("put(state,0,18446744073709551616)", "expected unsigned"),
            ("locals a,a", "duplicate"),
            ("svc(65536)", "unsupported effect"),
            ("goto unknown", "unresolved"),
        ]:
            denied(line, reason)
        for op in (
            "guard_frame",
            "capture",
            "resume",
            "stack",
            "mask",
            "unmask",
            "dsb",
            "isb",
            "halt",
        ):
            denied(op + "(1)", "unsupported effect")
        for op in (
            "fp_probe",
            "asm",
            "invalidate",
            "new_frame",
            "enable_mmu",
            "release_frame",
            "invoke",
        ):
            denied(op + "()", "unsupported effect")
        f.write_text((SRC / "context.zero").read_text())
        for unit, target in [("plain", "relay"), ("relay", "begin")]:
            spec["domains"][unit] = "kernel"
            spec["imports"][unit] = ["tail:" + target]
            spec["order"].append(unit)
            (d / (unit + ".zero")).write_text(
                f"system fn {unit} kernel {{\ngoto {target}\n}}\n"
            )
        m.write_text(json.dumps(spec))
        assert "msr:VBAR_EL1" in command("check", m)["functions"]["plain"]
        spec["ordinary"] = ["plain"]
        m.write_text(json.dumps(spec))
        command("check", m, why="privileged import")
        (d / "relay.zero").write_text("system fn relay kernel {\ngoto relay\n}\n")
        spec["imports"]["relay"] = []
        m.write_text(json.dumps(spec))
        command("check", m)
        spec["domains"]["relay"] = "service"
        m.write_text(json.dumps(spec))
        command("check", m, why="domain contract")
        cfg = d / "platform.json"
        for addr in ("0x40000000", "0x40213000", "0xfffffffffffff000"):
            cfg.write_text(
                (SRC / "platform.json").read_text().replace("0x40600000", addr)
            )
            command(
                "check",
                m,
                why="invalid RAM layout"
                if addr.endswith("f000")
                else "overlapping RAM layout",
            )
        cfg.write_text(
            (SRC / "platform.json").read_text().replace("0x09000000", "0x09000004")
        )
        command("check", m, why="unsupported platform")
        r = subprocess.run(
            [ZERO, "check", SRC / "context.zero"], capture_output=True, timeout=10
        )
        assert r.returncode > 0
    print(
        "System profiles, indirect authority, storage, ports, bounds and barriers passed"
    )


if __name__ == "__main__":
    main()
