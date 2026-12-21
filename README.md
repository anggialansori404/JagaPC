# JagaPC

Second-layer antivirus for Indonesian PCs: USB + download protection,
Windows Defender stays the main antivirus. Smadav's job, modern
architecture, with an office console Smadav doesn't have.

**MVP is local-only:** no VPS, no cloud scan, no uploads, no telemetry.
ClamAV signature hashes ship in a signed local hash/rule pack that the
app downloads and matches on-device. Nothing leaves the PC except
signed signature-pack and app-update downloads.

## Status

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
- Later phases add: signature-pack pipeline (Phase 4, scheduled),
  signed OTA publishing (Phase 5).

## Phases

0. Scaffold + CI + icons ✅ (this)
1. Scanner core: walk, local rules, unhide/restore, synthetic-fixture tests ✅
2. UI shell wired to real state, tray + USB watch, i18n complete ✅
3. Quarantine vault + history/audit export
4. Signature pack pipeline (ClamAV hashes, signing, publish)
5. Download watcher, silent updates, NSIS + signed OTA
6. Hardening: false-positive pass, low-end perf, beta

## License note

ClamAV is GPLv2; JagaPC uses hash values derived from its signature
database in a data pack and keeps libclamav code out of the client
binary. Database redistribution terms to be verified before public
release.
