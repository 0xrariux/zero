# SPDX-License-Identifier: GPL-3.0-only
"""Static addresses used by the independent host observer."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "systems"
FRAME = 288
MAP = {
    name: (int(base, 0), size)
    for name, (base, size) in json.loads((SRC / "platform.json").read_bytes())[
        "sections"
    ].items()
}


def require(ok, why):
    if not ok:
        raise ValueError(why)
