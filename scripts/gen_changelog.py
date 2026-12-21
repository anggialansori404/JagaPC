#!/usr/bin/env python3
"""Generate the bundled changelog for a debug build.

Prepends a per-build section (version, commit, date, commit subjects
since the previous publish) above the milestone-curated CHANGELOG.md,
writing src/changelog.generated.md which the frontend renders. The
repo CHANGELOG.md itself stays curated; this file is build output.
"""
import argparse
import datetime
import re
import subprocess
import sys


def subjects(prev_sha: str, head: str) -> list[str]:
    rng = None
    if prev_sha and set(prev_sha) != {"0"}:
        ok = subprocess.run(
            ["git", "cat-file", "-e", f"{prev_sha}^{{commit}}"],
            capture_output=True,
        ).returncode == 0
        if ok and prev_sha != head:
            rng = f"{prev_sha}..{head}"
    args = ["git", "log", "--no-merges", "--format=%s"]
    args += [rng] if rng else ["-5", head]
    out = subprocess.run(args, capture_output=True, text=True, check=True).stdout
    seen, items = set(), []
    for line in out.splitlines():
        line = re.sub(r"\s*\(0\.\d+\.\d+ debug\)\s*$", "", line.strip())
        if line and line not in seen:
            seen.add(line)
            items.append(line)
    return items[:20] or ["Build debug terbaru."]


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--version", required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--prev-sha", default="")
    p.add_argument("--date", default=datetime.date.today().isoformat())
    p.add_argument("--source", default="CHANGELOG.md")
    p.add_argument("--out", default="src/changelog.generated.md")
    a = p.parse_args()

    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    bullets = "\n".join(f"- {s}" for s in subjects(a.prev_sha, head))
    section = (
        f"## [{a.version}] ({a.commit[:7]}) - {a.date}\n\n"
        f"### Build ini\n{bullets}\n\n"
    )
    src = open(a.source, encoding="utf-8").read()
    idx = src.find("\n## [")
    generated = src[: idx + 1] + section + src[idx + 1 :] if idx >= 0 else section + src
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(generated)
    print(f"wrote {a.out}: section {a.version} ({a.commit[:7]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
