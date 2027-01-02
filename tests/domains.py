# SPDX-License-Identifier: GPL-3.0-only
"""Host-only negative tests for the EL0 subset, including indirect imports."""

import json
import shutil
import tempfile
from pathlib import Path

from system_profile import SRC, command


def main():
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp) / "systems"
        shutil.copytree(SRC, d)
        m = d / "records.json"
        spec = json.loads(m.read_bytes())
        service = d / "records.zero"
        original = service.read_text()
        for change, why in [
            ("put(state, 1, 0)", "denied"),
            ("put(local, 1024, 0)", "outside"),
            ("put(extra, 0, 0)", "denied"),
            ("put(tables, 0, 0)", "denied"),
            ("put(backing, 0, 0)", "denied"),
            ("put(frame, 0, 1)", "denied"),
            ("goto trap", "cross-domain"),
            ("goto first", "cross-domain"),
            ("new_frame()", "EL1 required"),
            ("enable_mmu()", "EL1 required"),
            ("put(local, 0, sys(TTBR0_EL1))", "EL1 required"),
            ("device32(uart_data,1)", "EL1 required"),
            ("probe(123, read)", "invalid exception probe"),
            ("invoke(12, 0, argument(0), 0, 0, 0)", "save incoming"),
        ]:
            service.write_text(original.replace("svc(41)", change))
            command("check", m, why=why)
        service.write_text(original.replace("svc(41)", "goto helper"))
        spec["order"].append("helper")
        spec["imports"]["records"].append("tail:helper")
        spec["imports"]["helper"] = []
        spec["domains"]["helper"] = "service"
        m.write_text(json.dumps(spec))
        (d / "helper.zero").write_text("system fn helper service {\ngoto trap\n}\n")
        command("check", m, why="cross-domain")
        (d / "helper.zero").write_text(
            "system fn helper service {\nunmask()\ngoto records\n}\n"
        )
        command("check", m, why="EL1 required")
        d.joinpath("dispatch.zero").write_text(
            (SRC / "dispatch.zero").read_text().replace("invalidate()", "isb()")
        )
        command("check", d / "23.json", why="synchronization")
        d.joinpath("dispatch.zero").write_text((SRC / "dispatch.zero").read_text())
        d.joinpath("translation.zero").write_text(
            (SRC / "translation.zero").read_text().replace("0x4ff", "0xff")
        )
        command("check", d / "23.json", why="unsupported register")
    print("EL0 banks, indirect privilege, effects, translation and ABI refusals passed")


if __name__ == "__main__":
    main()
