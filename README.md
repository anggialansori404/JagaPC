# JagaPC

Second-layer antivirus for Indonesian PCs: USB + download protection,
Windows Defender stays the main antivirus. Smadav's job, modern
architecture. (Office console is post-MVP; no placeholder tab ships.)

**MVP is local-only:** no VPS, no cloud scan, no uploads, no telemetry.
ClamAV signature hashes ship in a signed local hash/rule pack that the
app downloads and matches on-device. Nothing leaves the PC except
signed signature-pack and app-update downloads.

## Status

Phase 5 (v0.6.0): download watcher (Downloads polled every 3s,
size-stable + partial-extension aware, Ask/Auto-quarantine/Off modes,
optional ClamAV check per download), silent signature-pack updates
(at most every 6h), two-channel signed OTA (debug builds update only
from the rolling `debug` prerelease, release builds only from v*
releases; same updater keypair, channel baked at build time and shown
in Pengaturan → Tentang; prompt-first, never auto-download), NSIS
polish (icon/header/sidebar, per-user), autostart default on with a
settings toggle, first-run welcome.

Phase 4 (v0.5.0): signature pack + optional ClamAV engine, per Sir's
21 Dec decision. A scheduled GitHub Actions job builds a hash pack
(~540k md5/sha1/sha256 hashes extracted from the official ClamAV
database, merged with `signatures/own.json`) and publishes it to the
rolling `sigpack` release; the client downloads it, verifies the
ed25519 signature + manifest, installs atomically to app data, and
matches hashes on-device (Update Database button + daily auto-check;
stale >7 days shows Perlu Perhatian; builtin EICAR fallback). Optional
full engine: Pengaturan can download the official ClamAV Windows x64
package into app data (no admin; per-user install confirmed), write
clamd/freshclam configs, and run deep scans on demand — clamd starts
for the scan, stays warm 5 minutes, then stops and releases its
~1.2 GB RAM. Light mode forces hash-only. Engine runs as a separate
process; no libclamav is linked (GPL hygiene).

Phase 3 (v0.4.0): quarantine vault in app data — dangerous findings are
isolated under randomized `.jagaq` names with a metadata index
(copy + SHA-256 verify + delete, cross-volume safe), restore/delete
from the Karantina tab behind confirm dialogs, clean flow unhides user
files and auto-quarantines danger so the red state clears, caution
findings get a per-item quarantine button, append-only audit log
(JSONL) with CSV export and a recent-log list.

Phase 2 (v0.3.0): USB insertion watch (removable-drive polling,
Ask/Auto/Off prompt modes), Beranda wired to real persisted state
(settings + last scan summary in app config JSON; honest built-in
database / engine-not-installed status), quick scan
(Downloads+Desktop+Startup) and flash-drive scan with live progress
events and cancel, tray tooltip/menu reflecting protection state and
UI language.

Phase 1 (v0.2.0): scanner core in Rust — symlink-safe walker, local
rules (shortcut worm + autorun.inf, hidden/system abuse, double
extensions, script droppers, temp/recycle executables, document-name
masquerade, unknown executable/archive), Aman/Hati-hati/Berbahaya
verdicts with i18n reason codes, SHA-256 hash-lookup stub (EICAR test
vector; signed pack lands Phase 4), unhide/restore with dry-run.
Scan tab runs real scans via Tauri commands. See [PLAN.md](PLAN.md)
for the full phase plan and [DESIGN.md](DESIGN.md) for the locked
classic design.

## Stack

- **Client:** Tauri v2 (Rust) + React + TypeScript + Vite
- **Tray:** close-to-tray, single instance, tray menu
- **Installer:** NSIS, per-user install, no admin prompt
- **i18n:** Bahasa Indonesia + English from day one. Default follows the
  Windows system language; manual override in Pengaturan → Bahasa
  (Ikuti sistem / Bahasa Indonesia / English), instant apply, persisted.
  All UI strings live in `src/i18n/id.json` / `src/i18n/en.json`;
  `npm run check-i18n` enforces key parity in CI.

## Develop

```bash
npm ci
npm run dev          # frontend only (Vite, port 1420)
npm run tauri dev    # full desktop app
npm run build        # typecheck + frontend build
npm run check-i18n   # id/en key parity
npm run tauri build  # Windows NSIS installer (on Windows)
```

## CI / Release (GitHub Actions, phase by phase)

- `.github/workflows/ci.yml` — every push/PR: frontend typecheck+build,
  i18n parity, `cargo test` + clippy on Ubuntu, and a Windows Tauri
  build producing a versioned NSIS installer artifact
  (`JagaPC_<version>_x64-setup.exe`).
- `.github/workflows/release.yml` — on `v*` tags: Windows build +
  GitHub Release with the installer. Updater signing activates when
  `TAURI_SIGNING_PRIVATE_KEY` secret is set; without it the build
  produces an unsigned installer.
- `.github/workflows/sigpack.yml` — daily + manual: builds the hash
  signature pack from database.clamav.net and updates the rolling
  `sigpack` release. Signs with ed25519 when the `SIGPACK_SIGNING_KEY`
  repo secret is set; without it, publishes a clearly-labelled
  unsigned dev pack (`"signed": false` in the manifest, shown honestly
  in the app). The private key is never committed.
- OTA channels: CI main pushes publish a debug-channel installer +
  `latest.json` to the rolling `debug` prerelease; `v*` tags publish
  the release channel. Both sign with the same updater keypair
  (`TAURI_SIGNING_PRIVATE_KEY` secret, added 21 Dec 2026).

## Licensing notes

- ClamAV is GPLv2; JagaPC only runs clamd/freshclam as separate
  processes and never links libclamav.
- The signature pack is derived from the ClamAV database: verify
  ClamAV database redistribution terms before any commercial release.
- The official ClamAV Windows zip publishes no SHA-256 checksum (only
  a PGP signature); engine provisioning verifies TLS origin, zip
  structure, and clamd presence.

## Phases

0. Scaffold + CI + icons ✅ (this)
1. Scanner core: walk, local rules, unhide/restore, synthetic-fixture tests ✅
2. UI shell wired to real state, tray + USB watch, i18n complete ✅
3. Quarantine vault + history/audit export ✅
4. Signature pack pipeline + optional ClamAV engine ✅
5. Download watcher, silent updates, NSIS + signed OTA ✅
6. Hardening: false-positive pass, low-end perf, beta 🔶 (v0.6.2 debug)

## License note

ClamAV is GPLv2; JagaPC uses hash values derived from its signature
database in a data pack and keeps libclamav code out of the client
binary. Database redistribution terms to be verified before public
release.

## Beta testing (debug channel)

**Panduan beta (Bahasa Indonesia): [docs/BETA.md](docs/BETA.md)** —
cara install, daftar yang diuji, cara lapor bug, batasan, privasi.

Install `JagaPC_debug_x64-setup.exe` from the rolling
[`debug` prerelease](https://github.com/anggialansori404/JagaPC/releases/download/debug/JagaPC_debug_x64-setup.exe)
(per-user install, no admin). Debug builds self-update only from
that channel; there is no versioned release yet. Please test: USB
prompt on flashdisk insert, download prompt, quick scan, quarantine
restore, engine download + deep scan (optional, ~160 MB), language
picker. Report bugs with a screenshot + what you clicked — GitHub
Issues on this repo, or straight to the developer.

Known limitations, honestly: unknown executables are "Hati-hati:
belum dikenal", never "Aman"; hash pack catches exact known files,
repacked variants need the optional ClamAV engine; no real-time
kernel interception (Defender stays main); idle RAM on low-end PCs
not yet measured.
