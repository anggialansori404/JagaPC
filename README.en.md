# JagaPC — Second-Layer Antivirus for Windows (USB Flash-Drive & Download Protection)

[Bahasa Indonesia](README.md) · [English](README.en.md)

[![Downloads](https://img.shields.io/github/downloads/anggialansori404/JagaPC/total)](https://github.com/anggialansori404/JagaPC/releases) [![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE) ![Platform](https://img.shields.io/badge/platform-Windows-lightgrey)

![JagaPC — Windows antivirus with USB protection](docs/social-preview.png)

**A second-layer antivirus for every Windows PC** — USB flash-drive
and download protection, with Windows Defender staying the main
antivirus. Born in Indonesia, where shortcut-virus flash drives are
still an everyday problem in internet cafés, schools, and small
offices — but the same threats exist everywhere, so JagaPC is built
for anyone. Bilingual interface: English + Bahasa Indonesia.

A modern Smadav alternative: USB antivirus and shortcut-virus
cleaner for Windows PCs. *Antivirus flashdisk untuk Windows —
proteksi USB dan unduhan, pembersih virus shortcut.*

**[⬇ Download JagaPC](https://github.com/anggialansori404/JagaPC/releases)** — Windows installer, per-user install, no admin needed.

![JagaPC](mockups/icon/jagapc-shield-j-192.png)

| Home | Scan |
|---|---|
| ![JagaPC Home](docs/screenshots/home.png) | ![JagaPC Scan](docs/screenshots/scan.png) |
| **Quarantine** | **Settings** |
| ![JagaPC Quarantine](docs/screenshots/quarantine.png) | ![JagaPC Settings](docs/screenshots/settings.png) |

## Why JagaPC

- **Flash drives are checked the moment they're plugged in** —
  shortcut viruses are cleaned and your hidden real files are
  brought back.
- **Safely eject flash drives** — an eject button after a clean
  scan, on Home, and in the tray menu; if files are still open,
  JagaPC says so plainly instead of forcing the drive out.
- **Downloads are checked before you open them** — dangerous files
  get a quarantine offer; unknown files are explained, not used to
  scare you.
- **Honest verdicts** — Safe / Caution / Dangerous, always with a
  plain-language reason. An unknown file is never labelled "Safe".
- **Fully local** — no cloud, no uploads, no telemetry. The only
  things that leave your PC are signed signature-pack and app-update
  downloads.
- **Lightweight** — ~5.5 MB installer, per-user install with no
  admin prompt, a hash database of ~550 thousand signatures from
  ClamAV, Sanesecurity, and MalwareBazaar.
- **English + Bahasa Indonesia** — follows your Windows language,
  switchable manually in Settings.

## Features

- Quick scan (Downloads + Desktop + Startup), flash-drive scan, and
  folder scan (with the native Windows folder picker), with a
  severity filter and a detection list in a modal
- Local rules: shortcut worm, autorun.inf, hidden/system attribute
  abuse, double extensions (`invoice.pdf.exe`), script droppers,
  document masquerading
- Hash signature pack (md5/sha1/sha256) from ClamAV, Sanesecurity,
  and MalwareBazaar, updated daily and ed25519-verified; a YARA
  pattern layer for variants
- Authenticode publisher recognition: validly signed installers
  (Firefox, Brave, AnyDesk…) don't become "unknown" noise; a broken
  signature is flagged instead
- Per-file **Trust** list (SHA-256 based, revocable) for your own
  unsigned programs
- Encrypted quarantine vault with restore, tamper-evident
  (hash-chained) audit log + CSV export, and a **Copy Scan Log**
  button for debug reports
- Optional full-scan **ClamAV engine** (pinned to the latest
  version, currently 1.5.5): downloaded and managed by JagaPC into
  app data, runs only during a full scan, then stops itself and
  frees the RAM
- Explorer right-click menu **"Scan with JagaPC"** for files/folders
- Headless CLI for integration: `jagapc scan <path> [--json]`,
  exit codes 0/1/2 — contract in [docs/SCAN-API.md](docs/SCAN-API.md);
  MangCopy integration brief in
  [docs/MANGCOPY-INTEGRATION.md](docs/MANGCOPY-INTEGRATION.md)
- Signed OTA app updates, two channels (debug/release), always asks
  first — never downloads silently
- Tray resident, autostart, classic menu bar, About dialog

## Install (debug / beta channel)

**Beta guide: [docs/BETA.md](docs/BETA.md)** (Bahasa Indonesia) —
how to install, what to test, how to report bugs, limitations,
privacy.
**Changelog: [CHANGELOG.md](CHANGELOG.md)** (Bahasa Indonesia) —
also available inside the app via Help → Changelog.

Download `JagaPC_<version>_x64-setup.exe` from the
[`debug` prerelease](https://github.com/anggialansori404/JagaPC/releases/tag/debug)
(per-user install, no admin; SmartScreen may warn because there is
no code-signing certificate yet — *More info → Run anyway*).
There is no official versioned release yet; debug builds update
only from the debug channel.

## Limitations, honestly

- Not a Defender replacement: no real-time kernel interception.
- The hash pack catches exactly-known files; repacked variants need
  the optional ClamAV engine.
- An unsigned unknown program = "Caution", and that is deliberate.
- The ClamAV engine needs a ~215 MB package download + ~110 MB
  engine database on first activation, and ~1.2 GB RAM during a
  full scan; completely off when idle.
- The office console (one screen for many PCs) is not built yet.

## Stack & develop

Tauri v2 (Rust) + React + TypeScript. NSIS per-user installer.

```bash
npm ci
npm run dev          # frontend only (Vite, port 1420)
npm run tauri dev    # full desktop app
npm run build        # typecheck + frontend build
npm run check-i18n   # id/en key parity
```

CI on every push/PR: frontend + i18n, `cargo test` + clippy,
Windows build → debug channel. The signature pack is built daily by
`.github/workflows/sigpack.yml`. Full plan in [PLAN.md](PLAN.md),
locked design in [DESIGN.md](DESIGN.md).

## Credits

JagaPC stands on other people's work — the virus databases and
technology below are not ours:

- **[ClamAV](https://www.clamav.net)** (Cisco) — full-scan engine
  and main virus database, GPLv2-licensed.
- **[Sanesecurity](https://sanesecurity.com)** — extra signatures
  for phishing, scams, and malware.
- **[MalwareBazaar](https://bazaar.abuse.ch)** by
  [abuse.ch](https://abuse.ch) — the newest malware sample hashes.
- **[YARA](https://virustotal.github.io/yara/)** (VirusTotal/Google,
  BSD-3-Clause) — pattern-matching engine; the starter rules in
  `signatures/yara/` are written in-house, starting from threats
  common in Indonesia and relevant anywhere.
- **EMBER2024** (Elastic) — unknown-program pattern-detection
  models (LightGBM, 32/64-bit Windows) for ML shadow mode,
  Apache-2.0 licensed; models are fetched from
  [HuggingFace](https://huggingface.co/joyce8/EMBER2024-benchmark-models)
  and run locally, with no file uploads.
- **[Tauri](https://tauri.app)**, **[Rust](https://www.rust-lang.org)**,
  and **[React](https://react.dev)** — the foundation of this
  desktop app (MIT/Apache-2.0).

Plus JagaPC's own signatures for threats that started out
distinctly Indonesian — the flash-drive shortcut virus, for
example — and have since spread everywhere. The names and marks
above belong to their owners; JagaPC is not affiliated with Cisco,
Sanesecurity, or abuse.ch. The same credits appear inside the app:
Help → Credits & Licenses.

## License & notes

ClamAV is GPLv2-licensed; JagaPC only runs clamd/freshclam as a
separate process and never links libclamav. The signature pack is
derived from the ClamAV database — database redistribution terms
need verification before any commercial release. The official
ClamAV zip publishes no SHA-256 checksum (PGP signature only);
engine provisioning verifies the TLS origin, zip structure, and
clamd's presence.

Signature sources: official ClamAV database hashes, Sanesecurity
hash signatures (ftp.swin.edu.au mirror), MalwareBazaar by abuse.ch
recent hashes (requires free Auth-Key secret `ABUSECH_AUTH_KEY`;
skipped when unset), plus JagaPC own signatures. Verify each
source's redistribution terms before commercial release.

JagaPC source code is [MIT](LICENSE)-licensed.

---

## More from MangDev

- [JagaPC](https://github.com/anggialansori404/JagaPC) — second-layer antivirus for Windows, USB & download protection
- [MangDrive](https://github.com/anggialansori404/MangDrive) — Telegram cloud storage for Android
- [MangArus](https://github.com/anggialansori404/MangArus) — internet speed meter & data-usage monitor for Android
- [MangCopy](https://github.com/anggialansori404/MangCopy) — fast, reliable file copy for Windows, a TeraCopy alternative
