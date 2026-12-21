#!/usr/bin/env python3
"""Stamp a version into package.json, tauri.conf.json, Cargo.toml.

Used by the debug-channel CI job to build `<base>-debug.<run_number>`
without fragile inline quoting in PowerShell.
"""
import json
import pathlib
import re
import sys


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: stamp_version.py <version>", file=sys.stderr)
        return 1
    version = sys.argv[1]
    for path in ("package.json", "src-tauri/tauri.conf.json"):
        data = json.loads(pathlib.Path(path).read_text())
        data["version"] = version
        pathlib.Path(path).write_text(json.dumps(data, indent=2) + "\n")
    cargo = pathlib.Path("src-tauri/Cargo.toml")
    text = cargo.read_text()
    text, n = re.subn(
        r'^version = ".*"$', f'version = "{version}"', text, count=1, flags=re.M
    )
    if n != 1:
        print("Cargo.toml version line not found", file=sys.stderr)
        return 1
    cargo.write_text(text)
    print(f"stamped {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
