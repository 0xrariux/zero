#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Capture rustc's host objects once, while its temporary directory exists."""
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import subprocess
import sys
import time

root = Path(os.environ["LINK_CACHE"])
args = [os.environ["REAL_LINKER"]]
for i, arg in enumerate(sys.argv[1:]):
    # Keep Rust's own transient objects, never the Zero inputs. The same
    # native startup files and libraries are available to both link steps.
    path = Path(arg)
    if arg.endswith(".o") and not path.is_relative_to(root.parent/"objects") and path.is_file():
        saved = root/f"rust-{i}.o"
        saved.write_bytes(path.read_bytes())
        saved.chmod(0o444)
        arg = str(saved)
    args.append(arg)
(root/"arguments.json").write_text(json.dumps(args, indent=2))
utc = datetime.now(timezone.utc).isoformat()
start = time.perf_counter_ns()
p = subprocess.run(args)
with (root.parent/"commands.jsonl").open("a") as f:
    print(json.dumps(dict(stage="link-A", utc=utc, argv=args, cwd=os.getcwd(),
                          ns=time.perf_counter_ns()-start, code=p.returncode)), file=f)
sys.exit(p.returncode)
