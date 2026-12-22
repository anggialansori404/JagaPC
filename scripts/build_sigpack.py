#!/usr/bin/env python3
"""Build the JagaPC signature pack from the official ClamAV databases.

Fetches main.cvd + daily.cvd from database.clamav.net (the official
mirror; it requires a ClamAV user-agent, which we send), parses the
CVD containers (512-byte header + gzipped tar), extracts hash
signatures (.hdb/.hsb), merges JagaPC's own signatures
(signatures/own.json), and emits a compact pack:

  manifest.json  version/date/counts + SHA-256 of hashes.bin
                 + ML model entries (name/file/SHA-256/size)
  hashes.bin     "JGP1" magic, then per-algorithm sections:
                 u8 algo (1=md5, 2=sha1, 3=sha256), u32 count (LE),
                 sorted raw hash bytes
  EMBER2024_Win32.model / EMBER2024_Win64.model
                 pretrained LightGBM classifiers for ML shadow
                 scoring, fetched from the EMBER2024 benchmark
                 models on HuggingFace (Apache-2.0; attribution
                 in README + in-app Credits)
  manifest.sig   base64 ed25519 signature (only when signing)

The signature covers the manifest bytes and the manifest carries
each model's SHA-256, so models are authenticated transitively;
the client verifies size + hash before installing a model file.

Signing: set SIGPACK_SIGNING_KEY to the hex ed25519 seed (32 bytes).
Without it the pack is published unsigned and manifest.signed=false;
the client labels it clearly as an unsigned dev pack.

Run in CI on a schedule only — do not hammer the ClamAV mirror.
Extra sources (merged + deduped, per-source counts in manifest):
- Sanesecurity hash signatures (.hdb/.hsb) from the public mirror
  ftp.swin.edu.au — malware-focused, low-FP files only.
- MalwareBazaar (abuse.ch) recent hashes — requires a free Auth-Key
  (auth.abuse.ch) in ABUSECH_AUTH_KEY; skipped with a manifest note
  when unset. Community data: non-commercial/fair-use terms apply.

Licensing: hash values derived from the ClamAV database; verify
database redistribution terms before commercial release. Sanesecurity
and abuse.ch attribution in README/PLAN; verify their terms too.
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


SANESCURITY_BASE = "https://ftp.swin.edu.au/sanesecurity"
SANESCURITY_FILES = (
    "rogue.hdb", "malwarehash.hsb", "winnow_malware.hdb",
    "winnow_extended_malware.hdb", "bofhland_malware_attach.hdb",
    "hackingteam.hsb",
)


def parse_hash_lines(text: str) -> dict[int, set[bytes]]:
    hashes: dict[int, set[bytes]] = {1: set(), 2: set(), 3: set()}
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
    return hashes


def fetch_sanesecurity() -> dict[int, set[bytes]]:
    merged: dict[int, set[bytes]] = {1: set(), 2: set(), 3: set()}
    for name in SANESCURITY_FILES:
        url = f"{SANESCURITY_BASE}/{name}"
        req = urllib.request.Request(url, headers={"User-Agent": "JagaPC-sigpack/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                text = resp.read().decode("utf-8", "replace")
        except Exception as e:  # one dead file must not kill the pack
            print(f"sanesecurity {name}: SKIPPED ({e})")
            continue
        hashes = parse_hash_lines(text)
        for algo in merged:
            merged[algo] |= hashes[algo]
        print(f"sanesecurity {name}: "
              + ", ".join(f"{ALGO_NAME[a]}={len(hashes[a])}" for a in (1, 2, 3)))
    return merged


def fetch_malwarebazaar(auth_key: str) -> dict[int, set[bytes]]:
    """Recent (48h) hashes CSV; sha256/md5/sha1 columns."""
    url = f"https://mb-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"
    req = urllib.request.Request(url, headers={"User-Agent": "JagaPC-sigpack/1.0"})
    with urllib.request.urlopen(req, timeout=300) as resp:
        text = resp.read().decode("utf-8", "replace")
    hashes: dict[int, set[bytes]] = {1: set(), 2: set(), 3: set()}
    for line in text.splitlines():
        line = line.strip().strip('"')
        if not line or line.startswith("#"):
            continue
        for field in line.replace('"', "").split(","):
            field = field.strip().lower()
            algo = ALGO_BY_HEXLEN.get(len(field))
            if algo is None:
                continue
            try:
                hashes[algo].add(bytes.fromhex(field))
            except ValueError:
                pass
    return hashes


EMBER_MODELS_BASE = (
    "https://huggingface.co/joyce8/EMBER2024-benchmark-models/resolve/main"
)
# (manifest name, file name) — file names are whitelisted client-side.
EMBER_MODELS = (
    ("EMBER2024_Win32", "EMBER2024_Win32.model"),
    ("EMBER2024_Win64", "EMBER2024_Win64.model"),
)


def fetch_ml_models(cache_dir: str | None) -> list[dict]:
    """Download the EMBER2024 Win32/Win64 LightGBM models.

    Returns manifest entries plus the raw bytes under "_data"
    (stripped before the manifest is written). A model that fails
    to download or does not look like a LightGBM text model is
    skipped with a print — the hash pack must still publish; ML
    shadow scoring simply stays unavailable until the next pack.
    """
    entries = []
    for name, filename in EMBER_MODELS:
        data = None
        if cache_dir:
            cached = os.path.join(cache_dir, filename)
            if os.path.exists(cached):
                print(f"using cached {cached}")
                data = open(cached, "rb").read()
        if data is None:
            url = f"{EMBER_MODELS_BASE}/{filename}"
            req = urllib.request.Request(
                url, headers={"User-Agent": "JagaPC-sigpack/1.0"}
            )
            try:
                print(f"fetching {url}")
                with urllib.request.urlopen(req, timeout=300) as resp:
                    data = resp.read()
            except Exception as e:
                print(f"ml model {filename}: SKIPPED ({e})")
                continue
            print(f"  {len(data)} bytes")
            if cache_dir:
                os.makedirs(cache_dir, exist_ok=True)
                open(os.path.join(cache_dir, filename), "wb").write(data)
        # Sanity: LightGBM text model with a binary objective.
        head = data[:4096].decode("utf-8", "replace")
        if "Tree=" not in data.decode("utf-8", "replace") or "objective=binary" not in head:
            print(f"ml model {filename}: SKIPPED (not a binary LightGBM text model)")
            continue
        entries.append({
            "name": name,
            "file": filename,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "_data": data,
        })
        print(f"ml model {filename}: {len(data)} bytes, "
              f"sha256 {entries[-1]['sha256'][:16]}...")
    return entries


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
    ap.add_argument("--skip-ml-models", action="store_true",
                    help="do not fetch EMBER2024 models (hash-only pack)")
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

    sources: dict[str, object] = {}
    before = sum(len(merged[a]) for a in merged)
    sane = fetch_sanesecurity()
    for algo in merged:
        merged[algo] |= sane[algo]
    sources["sanesecurity"] = {
        "hashes": sum(len(sane[a]) for a in sane),
        "new": sum(len(merged[a]) for a in merged) - before,
        "files": list(SANESCURITY_FILES),
    }
    auth_key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if auth_key:
        before = sum(len(merged[a]) for a in merged)
        try:
            mb = fetch_malwarebazaar(auth_key)
            for algo in merged:
                merged[algo] |= mb[algo]
            sources["malwarebazaar"] = {
                "hashes": sum(len(mb[a]) for a in mb),
                "new": sum(len(merged[a]) for a in merged) - before,
                "feed": "recent.csv (48h)",
            }
        except Exception as e:
            print(f"malwarebazaar: SKIPPED ({e})")
            sources["malwarebazaar"] = {"skipped": str(e)}
    else:
        print("malwarebazaar: SKIPPED (ABUSECH_AUTH_KEY not set)")
        sources["malwarebazaar"] = {"skipped": "ABUSECH_AUTH_KEY secret not set"}
    ml_models = [] if args.skip_ml_models else fetch_ml_models(args.cache_dir)
    sources["ember2024"] = {
        "models": [m["name"] for m in ml_models],
        "source": EMBER_MODELS_BASE,
        "license": "Apache-2.0",
    } if ml_models else {"skipped": "--skip-ml-models or download failed"}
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
        "sources": sources,
        "hashes_sha256": hashlib.sha256(hashes_bin).hexdigest(),
        "hashes_size": len(hashes_bin),
        "signed": bool(seed),
        "ml_models": [
            {k: m[k] for k in ("name", "file", "sha256", "size")}
            for m in ml_models
        ],
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()

    os.makedirs(args.out, exist_ok=True)
    open(os.path.join(args.out, "hashes.bin"), "wb").write(hashes_bin)
    for m in ml_models:
        open(os.path.join(args.out, m["file"]), "wb").write(m["_data"])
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
