#!/usr/bin/env python3
"""Build the JagaPC signature pack from the official ClamAV databases.

Fetches main.cvd + daily.cvd from database.clamav.net (the official
mirror; it requires a ClamAV user-agent, which we send), parses the
CVD containers (512-byte header + gzipped tar), extracts hash
signatures (.hdb/.hsb), merges JagaPC's own signatures
(signatures/own.json), and emits a compact pack:

  manifest.json  version/date/counts + SHA-256 of hashes.bin
  hashes.bin     "JGP1" magic, then per-algorithm sections:
                 u8 algo (1=md5, 2=sha1, 3=sha256), u32 count (LE),
                 sorted raw hash bytes
  manifest.sig   base64 ed25519 signature (only when signing)

Signing: set SIGPACK_SIGNING_KEY to the hex ed25519 seed (32 bytes).
Without it the pack is published unsigned and manifest.signed=false;
the client labels it clearly as an unsigned dev pack.

Run in CI on a schedule only — do not hammer the ClamAV mirror.
Licensing: hash values derived from the ClamAV database; verify
database redistribution terms before commercial release.
"""

import argparse
import base64
import hashlib
import io
import json
import os
import struct
import sys
import tarfile
import time
import urllib.request

CLAMAV_UA = "ClamAV/1.4.2"
DB_BASE = "https://database.clamav.net"
ALGO_BY_HEXLEN = {32: 1, 40: 2, 64: 3}  # md5, sha1, sha256
ALGO_NAME = {1: "md5", 2: "sha1", 3: "sha256"}


def fetch_cvd(name: str, cache_dir: str | None) -> bytes:
    if cache_dir:
        cached = os.path.join(cache_dir, name)
        if os.path.exists(cached):
            print(f"using cached {cached}")
            return open(cached, "rb").read()
    url = f"{DB_BASE}/{name}"
    req = urllib.request.Request(url, headers={"User-Agent": CLAMAV_UA})
    print(f"fetching {url}")
    with urllib.request.urlopen(req, timeout=300) as resp:
        data = resp.read()
    print(f"  {len(data)} bytes")
    if cache_dir:
        os.makedirs(cache_dir, exist_ok=True)
        open(os.path.join(cache_dir, name), "wb").write(data)
    return data


def parse_cvd(data: bytes) -> tuple[dict, dict[int, set[bytes]]]:
    """Return (header fields, {algo: {hash bytes}}) from a CVD blob."""
    header = data[:512].decode("utf-8", "replace").strip().rstrip("\x00").strip()
    parts = header.split(":")
    if len(parts) < 4 or parts[0] != "ClamAV-VDB":
        raise ValueError(f"not a CVD file: {header[:80]!r}")
    info = {"date": parts[1], "version": int(parts[2]), "signatures": int(parts[3])}
    hashes: dict[int, set[bytes]] = {1: set(), 2: set(), 3: set()}
    tar = tarfile.open(fileobj=io.BytesIO(data[512:]), mode="r:gz")
    for member in tar.getmembers():
        if not (member.name.endswith(".hdb") or member.name.endswith(".hsb")):
            continue
        text = tar.extractfile(member).read().decode("utf-8", "replace")
        for line in text.splitlines():
            fields = line.strip().split(":")
            if len(fields) < 3:
                continue
            hexhash = fields[0].strip().lower()
            algo = ALGO_BY_HEXLEN.get(len(hexhash))
            if algo is None:
                continue
            try:
                hashes[algo].add(bytes.fromhex(hexhash))
            except ValueError:
                continue
    return info, hashes


def merge_own(path: str, hashes: dict[int, set[bytes]]) -> int:
    added = 0
    with open(path) as f:
        own = json.load(f)
    for sig in own.get("signatures", []):
        for algo, name in ALGO_NAME.items():
            value = sig.get(name)
            if value:
                hashes[algo].add(bytes.fromhex(value.lower()))
                added += 1
    return added


def build_hashes_bin(hashes: dict[int, set[bytes]]) -> bytes:
    out = io.BytesIO()
    out.write(b"JGP1")
    for algo in (1, 2, 3):
        entries = sorted(hashes[algo])
        out.write(struct.pack("<BI", algo, len(entries)))
        for entry in entries:
            out.write(entry)
    return out.getvalue()


def sign(manifest_bytes: bytes, hashes_bin: bytes, seed_hex: str) -> str:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )

    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex.strip()))
    message = (
        b"JagaPC-sigpack-v1\n"
        + manifest_bytes
        + b"\n"
        + hashlib.sha256(hashes_bin).hexdigest().encode()
    )
    return base64.b64encode(key.sign(message)).decode()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="dist-sigpack")
    ap.add_argument("--cache-dir", default=None, help="reuse downloaded CVDs")
    ap.add_argument("--own", default="signatures/own.json")
    args = ap.parse_args()

    merged: dict[int, set[bytes]] = {1: set(), 2: set(), 3: set()}
    clamav_info = {}
    for name in ("main.cvd", "daily.cvd"):
        info, hashes = parse_cvd(fetch_cvd(name, args.cache_dir))
        clamav_info[name.replace(".cvd", "")] = info
        for algo in merged:
            merged[algo] |= hashes[algo]
        print(f"{name}: version {info['version']} ({info['date']}), "
              + ", ".join(f"{ALGO_NAME[a]}={len(hashes[a])}" for a in (1, 2, 3)))

    own_added = merge_own(args.own, merged)
    hashes_bin = build_hashes_bin(merged)
    counts = {ALGO_NAME[a]: len(merged[a]) for a in (1, 2, 3)}
    counts["total"] = sum(counts.values())

    seed = os.environ.get("SIGPACK_SIGNING_KEY", "").strip()
    now = int(time.time())
    manifest = {
        "format": 1,
        "version": time.strftime("%Y.%m.%d", time.gmtime(now))
        + f"-{clamav_info['daily']['version']}",
        "created_at_unix": now,
        "clamav": clamav_info,
        "counts": counts,
        "own_signatures": own_added,
        "hashes_sha256": hashlib.sha256(hashes_bin).hexdigest(),
        "hashes_size": len(hashes_bin),
        "signed": bool(seed),
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()

    os.makedirs(args.out, exist_ok=True)
    open(os.path.join(args.out, "hashes.bin"), "wb").write(hashes_bin)
    open(os.path.join(args.out, "manifest.json"), "wb").write(manifest_bytes)
    if seed:
        sig = sign(manifest_bytes, hashes_bin, seed)
        open(os.path.join(args.out, "manifest.sig"), "w").write(sig + "\n")
        print("signed with SIGPACK_SIGNING_KEY")
    else:
        print("WARNING: SIGPACK_SIGNING_KEY not set — publishing UNSIGNED dev pack")
    print(f"pack {manifest['version']}: {counts} hashes, "
          f"hashes.bin {len(hashes_bin)} bytes -> {args.out}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
