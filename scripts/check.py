# SPDX-License-Identifier: GPL-3.0-only
"""Check local documentation, examples and test helpers without network access."""
from pathlib import Path
import ast
import re
import subprocess
import sys
import tomllib

root = Path.cwd().resolve()
docs = [Path("README.md"), Path("CONTRIBUTING.md"), Path("design/brand/README.md"),
        *Path("docs").glob("*.md")]
links = 0
for doc in docs:
    text = doc.read_text()
    for ref in re.findall(r"\[[^\]]+\]\(([^)]+)\)", text):
        name = root / doc.parent / ref
        for part in (name, *name.parents):
            if part == root:
                break
            if part.is_symlink():
                raise SystemExit(f"Symlink in link to {ref}")
        if not name.resolve().is_relative_to(root) or not name.is_file():
            raise SystemExit(f"Broken or nonlocal link in {doc} to {ref}")
        links += 1
    for shell in re.findall(r"^```sh\n(.*?)^```$", text, re.S | re.M):
        subprocess.run(["sh", "-n"], input=shell, text=True, check=True)

for doc, stem in [("README.md", "regions/copy_checked"), ("docs/language.md", "rules/range_fits"),
                  ("docs/rust.md", "rules/tile_changed")]:
    snippets = re.findall(r"^```zero\n(.*?)^```$", Path(doc).read_text(), re.S | re.M)
    if snippets != [Path("examples", stem + ".zero").read_text()]:
        raise SystemExit(f"The code in {doc} differs from {stem}.zero")

readme = Path("README.md").read_text()
if re.findall(r"^# .*", readme, re.M) != ["# Zero"]:
    raise SystemExit("Use the stable project title in the README")
version = tomllib.loads(Path("Cargo.toml").read_text())["package"]["version"]
packages = tomllib.loads(Path("Cargo.lock").read_text())["package"]
if [pkg["version"] for pkg in packages if pkg["name"] == "zero"] != [version] or version not in readme:
    raise SystemExit("Check the version in the manifest, lockfile and README")
if sys.argv[1:] == ["--readme"]:
    command, = re.findall(r"^```sh\n(.*?)^```$", readme, re.S | re.M)
    expected, = re.findall(r"^```text\n(.*?)^```$", readme, re.S | re.M)
    demo = subprocess.run(["sh", "-eu"], input=command, text=True, stdout=subprocess.PIPE, check=True)
    if demo.stdout != expected:
        raise SystemExit(f"Unexpected README output {demo.stdout!r}")
    print(demo.stdout, end="")
    for option, line in [("--version", f"zero {version}"), ("--help", f"Zero {version} · AArch64")]:
        output = subprocess.check_output(["target/release/zero", option], text=True)
        if output.splitlines()[0] != line:
            raise SystemExit(f"Wrong version in {option}")
elif sys.argv[1:]:
    raise SystemExit("Usage: python3 -B scripts/check.py [--readme]")
logo = Path("assets/brand/zero.png")
if f'src="{logo}"' not in readme or not logo.is_file():
    raise SystemExit("Missing README logo")
png = logo.read_bytes()
if not png.startswith(b"\x89PNG\r\n\x1a\n") or png[25:26] != b"\x06":
    raise SystemExit("Expected an RGBA PNG for the README")
if b"tEXtFile\0" in png:
    raise SystemExit("Blender embedded the scene path in the logo")

for directory in ("examples", "scripts", "tests", "design", "tools"):
    for path in Path(directory).rglob("*.sh"):
        subprocess.run(["sh", "-n", str(path)], check=True)
    for path in Path(directory).rglob("*.py"):
        ast.parse(path.read_text(), filename=str(path))
print(f"{len(docs)} documents · {links} local links · source snippets and helper syntax checked")
