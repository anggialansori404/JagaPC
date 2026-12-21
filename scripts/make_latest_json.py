#!/usr/bin/env python3
"""Emit a Tauri updater latest.json for one channel.

Used by both OTA channels (same signing keypair, signer-matched):
- release: versioned v* GitHub Release, endpoint .../latest/download/latest.json
- debug:   rolling `debug` prerelease, endpoint .../download/debug/latest.json

The signature is the minisign .sig produced by `tauri build` next to
the NSIS installer (createUpdaterArtifacts). The app verifies it
against the public key embedded in tauri.conf.json before installing.
"""
import argparse
import datetime
import json
import pathlib
import sys


def changelog_notes(path: pathlib.Path, version: str, commit: str = "") -> str:
    """Top CHANGELOG.md section as updater notes (bullets, capped)."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return ""
    bullets: list[str] = []
    in_top = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("## "):
            if in_top:
                break
            in_top = True
            continue
        if in_top and line.startswith("- "):
            bullets.append(line[2:])
        elif in_top and bullets and line and not line.startswith("#"):
            bullets[-1] += " " + line
    if not bullets:
        return ""
    notes = f"JagaPC {version}" + (f" ({commit})" if commit else "") + "\n" + "\n".join(f"• {b}" for b in bullets)
    return notes[:900].rstrip() + ("…" if len(notes) > 900 else "")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--sig-file", required=True, help="path to installer .sig")
    ap.add_argument("--url", required=True, help="https download URL of installer")
    ap.add_argument("--notes", default="")
    ap.add_argument("--notes-from-changelog", default="",
                    help="CHANGELOG.md path; notes = top section summary")
    ap.add_argument("--out", default="latest.json")
    ap.add_argument("--commit", default="", help="short commit id for notes")
    args = ap.parse_args()

    if not args.url.startswith("https://"):
        print("url must be https", file=sys.stderr)
        return 1
    sig = pathlib.Path(args.sig_file).read_text().strip()
    if not sig:
        print("empty signature file", file=sys.stderr)
        return 1

    notes = args.notes
    if not notes and args.notes_from_changelog:
        notes = changelog_notes(pathlib.Path(args.notes_from_changelog), args.version, args.commit)
    manifest = {
        "version": args.version,
        "notes": notes or f"JagaPC {args.version}",
        "pub_date": datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "platforms": {
            "windows-x86_64": {
                "signature": sig,
                "url": args.url,
            }
        },
    }
    pathlib.Path(args.out).write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"wrote {args.out} version={args.version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
