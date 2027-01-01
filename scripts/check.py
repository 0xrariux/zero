# SPDX-License-Identifier: GPL-3.0-only
"""Check local documentation, examples and test helpers without network access."""
from pathlib import Path
import ast
import re
import subprocess
import tomllib

root = Path.cwd().resolve()
docs = [Path("README.md"), Path("CONTRIBUTING.md"), *Path("docs").glob("*.md")]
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

for doc, stem in [("README.md", "tile_changed"), ("docs/language.md", "range_fits")]:
    snippets = re.findall(r"^```zero\n(.*?)^```$", Path(doc).read_text(), re.S | re.M)
    if snippets != [Path("examples/rules", stem + ".zero").read_text()]:
        raise SystemExit(f"The code in {doc} differs from {stem}.zero")

version = tomllib.loads(Path("Cargo.toml").read_text())["package"]["version"]
if Path("README.md").read_text().splitlines()[0] != f"# Zero · {version}":
    raise SystemExit("README version differs from Cargo.toml")

for directory in ("examples", "scripts", "tests"):
    for path in Path(directory).rglob("*.sh"):
        subprocess.run(["sh", "-n", str(path)], check=True)
    for path in Path(directory).rglob("*.py"):
        ast.parse(path.read_text(), filename=str(path))
print(f"{len(docs)} documents · {links} local links · source snippets and helper syntax checked")
