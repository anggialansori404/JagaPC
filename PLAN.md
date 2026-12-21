# JagaPC — MVP Plan

Locked direction 21 Dec 2026. Design: see `DESIGN.md` (classic A Klasik
Warnet locked, no mascot, shield-J icon locked 21 Dec evening,
superseding icon B). MVP built Phases 0–6 same day;
shipping on the debug channel only (0.7.0-debug.N), no versioned
release until Sir says so. This plan is the build record + post-MVP list.

## Positioning (one sentence)
Second-layer antivirus for Indonesian PCs: USB + download protection,
Defender stays the main antivirus. Smadav's job, modern architecture,
office console Smadav doesn't have.

**MVP is local-only (Sir's decision, 21 Dec 2026): no VPS, no cloud scan.**
ClamAV is still leveraged offline — its signature hashes are compiled into
a signed local hash/rule pack the app downloads and matches on-device.
Cloud ClamAV may come in phase 2 on a separate VPS, never on the Shield box.

## MVP scope

### In
1. Tray app, autostart, single instance, close-to-tray
2. USB insertion watch → auto-scan prompt/result
3. Manual scan: folder / drive / quick scan (Downloads, Desktop, Startup)
4. Local detection rules (no cloud needed):
   - Shortcut worm: `.lnk` files mirroring hidden folders, autorun.inf
   - Hidden/system attribute abuse → unhide & restore user files
   - Double extension (`invoice.pdf.exe`), script droppers
     (`.vbs/.js/.bat/.ps1/.scr` in user-writable paths)
   - Executable in recycle bin / temp masquerading as document
5. Local hash matching against a signed hash/rule pack derived from
   ClamAV signature hashes + own Indonesian-threat signatures
6. Unknown executable/archive → honest "Hati-hati: belum dikenal"
   verdict with reasons (no upload, no cloud in MVP)
7. Quarantine vault: isolate, restore, delete, audit log + export
8. Download watcher: new files in Downloads checked before open
9. Silent signature/rule updates; app OTA via signed updater
10. Plain-language verdicts: Aman / Hati-hati / Berbahaya + reasons
11. Multi-language (i18n) from day one — not Indonesian-only:
    - MVP ships **Bahasa Indonesia + English**; architecture ready for more
      locales without code changes (one JSON file per language)
    - Default: **follow Windows system language** (id → Indonesia,
      en → English, anything else → English fallback)
    - Manual override in Pengaturan → Bahasa: *Ikuti sistem /
      Bahasa Indonesia / English*; applies instantly, no restart,
      persisted per user
    - Every user-facing string externalized: UI, tray menu, notifications,
      verdict reasons, quarantine/audit export, installer (NSIS multilingual)
    - Dates/numbers formatted per locale; no hardcoded strings in code
    - CI check: missing/extra translation keys fail the build;
      long-text layout test so classic tabs/buttons never clip

### Out (post-MVP)
- Kernel driver / real-time interception (never fight Defender)
- Scan-while-copy MangCopy integration (phase 2 headline feature) — JagaPC side built 21 Dec 2026: headless `jagapc scan` CLI (exit 0/1/2, --json/--stdin-paths/--json-lines, docs/SCAN-API.md), Explorer context menu 'Scan dengan JagaPC' (HKCU, toggle default on); MangCopy side integrated + released v0.11.0/v0.11.1 same day, verified on Sir's ThinkPad (danger refused before landing)
- Office console + Telegram alerts + QRIS licensing (phase 2 revenue)
- Cloud ClamAV scan on a separate VPS (phase 2; never the Shield VPS)
- VirusTotal hash lookup (idea noted 21 Dec 2026, needs deeper thought — NOT built): optional SHA-256 lookup only, never file upload; user-provided API key in Pengaturan; queried only for the unknown-unsigned set; results cached by hash; free-tier limits (4/min, 500/day) and non-commercial-use caveat to verify before any build; verdict enrichment only, never a replacement for local rules/hash pack/engine.
- Browser extension, email scanning, ransomware rollback
- Android companion

## Architecture

### Client (Windows)
- Tauri v2 + Rust backend + React frontend (same stack as MangCopy;
  reuse tray, single-instance, NSIS installer, signed OTA patterns)
- Rust modules: `usb_watch` (device arrival), `scanner` (walk + rules),
  `hash` (SHA-256 streaming + pack matching), `quarantine`
  (vault + metadata DB), `history` (audit log), `updater`
- Local state: SQLite (scan history, quarantine index, hash cache with TTL)
- No admin required for core features; per-user install

### Signature pack pipeline (no server to run)
- Build job (GitHub Actions, scheduled): fetch ClamAV signature DB,
  extract file hashes, merge own Indonesian-threat signatures, compile a
  compact signed pack (hash set + rules + version), publish as a release
  asset. The app downloads it like an update and verifies the signature.
- No VPS, no API, no upload endpoint, nothing to attack or pay for.
- Pack size target: a few MB. Delta updates if it grows.

### Privacy rules (product promise, shown in app)
- Nothing leaves the PC in MVP: no uploads, no hash lookups, no telemetry
- Only network traffic: signed signature-pack + app update downloads

### Licensing note
ClamAV is GPLv2 and its signature database has its own terms. MVP uses
hash values derived from the database in a data pack; verify database
redistribution terms before public release, and keep the client binary
free of libclamav code. Client stays proprietary.

## Detection flow (per file)
1. Local rules (shortcut worm, attributes, extension tricks) → verdict
2. Hash match against signed pack (ClamAV-derived + own signatures)
3. Known-clean allowlist (signed system files, popular installers)
4. Unknown executable/archive → "Hati-hati: belum dikenal" with reasons
   (never silently "Aman")

## Build phases

| Phase | Deliverable | Est. focused days |
|---|---|---|
| 0 | Repo scaffold (Tauri v2 + React), CI Windows build, icon B wired | 1–2 | ✅ done 21 Dec 2026: private repo anggialansori404/JagaPC, classic shell + 4 states, i18n id/en scaffold, CI (frontend/i18n, Rust, Windows NSIS) + release workflow |
| 1 | Scanner core: walk, local rules, unhide/restore, unit tests with synthetic fixtures | 5–7 | ✅ done 21 Dec 2026: scanner module (walker, shortcut-worm/autorun/double-ext/script-dropper/temp-exec/doc-name/unknown rules, verdicts + i18n reason codes, SHA-256 hash stub w/ EICAR, unhide/restore dry-run+apply), scan_path/clean_findings commands, Scan tab wired to real results, 10 unit tests, v0.2.0 |
| 2 | UI shell per DESIGN.md (classic locked): Beranda, Scan, Karantina, Kantor, Pengaturan; tray + USB watch; i18n id/en, follow-system + manual picker | 5–6 | ✅ done 21 Dec 2026: USB insertion watch (2s removable-drive poll, Ask/Auto/Off + Proteksi USB toggle), Beranda wired to real persisted state (demo picker removed; honest "Database: bawaan" / engine belum terpasang), quick scan (Downloads+Desktop+Startup) + flashdisk scan with progress events + cancel, tray tooltip/menu reflect state+language, settings+last-scan JSON persistence, 15 unit tests, v0.3.0 |
| 3 | Quarantine vault + history/audit export | 2–3 | ✅ done 21 Dec 2026: vault in app data (randomized .jagaq names, metadata JSON index atomic + corrupt fallback, copy+hash-verify+delete cross-volume, restore w/ occupied-target suffix, delete behind confirm), clean flow unhides + auto-quarantines danger (Bad clears), caution per-item Karantina button, Karantina tab wired to vault (badge = vault count), append-only audit JSONL + CSV export to Downloads + Catatan Terakhir list, 20 unit tests, v0.4.0 |
| 4 | Signature pack pipeline: ClamAV hash extraction, signing, publish; client pack update + matching | 3–4 | ✅ done 21 Dec 2026: daily sigpack pipeline (~540k hashes, rolling `sigpack` release, ed25519 when secret set), client verified pack install + matching, optional managed ClamAV engine + deep scan, v0.5.0 |
| 5 | Download watcher, silent updates, NSIS installer, signed OTA | 3–4 | ✅ done 21 Dec 2026: download watcher (3s poll, size-stable, partial-ext ignore, Tanya/Auto-karantina/Mati, optional engine check), sigpack silent check ≤6h, two-channel signed OTA (debug/release), NSIS polish + autostart default on, first-run welcome, v0.6.0 |
| 6 | Hardening: false-positive pass, perf on low-end PC, beta with 5–10 users | 4–5 | 🔶 in progress 21 Dec 2026: FP corpus tests + rule tuning, scan yield/below-normal priority, sticky status bar, parallel ranged engine/sigpack download w/ resume+speed/ETA, Office tab + fake title bar removed, v0.6.2 debug; beta users + low-end PC measurement still owed |

Total MVP: ~23–31 focused days (~4–5 weeks part-time). No server to operate.

## Testing
- Synthetic shortcut-worm fixture (safe: creates .lnk + hidden folder,
  no payload) — cleanup must restore 100% of user files
- EICAR test file must match via the local hash pack
- False-positive corpus: clean flashdisk images, office documents,
  installers — zero quarantines allowed
- Offline mode: local rules + cache still protect; UI states it plainly
- Low-end target: 4 GB RAM PC, scan must not freeze Explorer

## Distribution & trust
- GitHub Releases + in-app signed OTA (MangCopy pattern)
- Code signing: start unsigned (SmartScreen warning is a real adoption
  cost); budget for an OV certificate once beta validates demand
- Landing page: one claim — "Flashdisk aman, file kembali" — with the
  cleanup demo as the hero proof

## Risks
- ClamAV detection lags commercial engines → sell workflow + cleanup,
  never "better than Defender"; honest second-layer positioning
- False positives destroy trust faster than missed detections → quarantine
  is always reversible, verdicts explain themselves in plain Indonesian
- Unknown-file verdicts are weaker without cloud scan → honest
  "Hati-hati" labeling; cloud ClamAV is the phase-2 upgrade on its own VPS
- Smadav brand gravity → don't clone; win on dashboard, auto-update,
  modern UI, and scan-while-copy later

## Success criteria (MVP exit)
- Shortcut-worm flashdisk cleaned + files restored in < 60 seconds
- App < 15 MB installed, idle RAM < 60 MB, no admin prompt
- 10 beta users keep it installed after 2 weeks without disabling it
- Zero false-positive quarantines in beta corpus

## ClamAV level — DECIDED 21 Dec 2026: hash pack + optional ClamAV engine
Sir chose **hash pack + optional ClamAV engine** (21 Dec 2026). The hash
pack is the always-on layer; the full engine is an optional managed
download for deep scans (see Optimal engine mode + Engine provisioning
below). Implemented in Phase 4 (v0.5.0).

### Numbers behind the decision (checked 21 Dec 2026)

Sir asked whether the MVP still uses the ClamAV engine/database.
Precise state: **database hashes yes, engine no** in the plan above.
Checked figures for the three levels:

| Level | Download | RAM while scanning | Catches repacked variants? |
|---|---|---|---|
| Hash pack only (current plan) | App <15 MB + pack a few MB | Tens of MB | No — a hash stops matching if one byte changes (ClamAV docs) |
| Optional engine download | ~160 MB total: engine installer ~51.5 MB (official 1.4.0-rc x64 MSI) + signature DB ~110 MB via freshclam | Heavy: ClamAV docs list 3 GiB+ system RAM for Windows 10/11; loading the DB takes >1 GB | Yes — unpacks archives, content/bytecode signatures |
| Bundle full engine | Same ~160 MB in every install | Same heavy load | Yes |

Correction to the in-chat estimate: the optional engine is **not**
~110 MB all-in — that figure is the database alone. Engine + database
is ~160 MB of downloads, and third-party full installers run ~212 MB.

Recommendation stands: hash pack for MVP (light is the Smadav-class
promise), optional engine as a phase-2 settings download running as a
separate process (keeps GPL clean — libclamav must not be linked into
closed-source software, per ClamAV docs). Sources: docs.clamav.net
(hash signatures, libclamav licensing, system requirements),
clamav.net downloads listing.

## Open decisions for Sir
0. ~~ClamAV level~~ DECIDED 21 Dec 2026: hash pack + optional ClamAV engine.
1. ~~Repo~~ Public `JagaPC` repo (21 Dec 2026, Actions storage quota).
2. ~~Signature pack hosting~~ GitHub Releases rolling `sigpack` tag (Phase 4).
3. Name final: JagaPC vs Mang-family name
4. Beta audience first: personal/warnet/sekolah, or BPR office PCs

## Install mode — DECIDED 21 Dec 2026: per-user, no admin
Sir confirmed: keep **per-user install** (NSIS `installMode: currentUser`,
`%LOCALAPPDATA%`, no admin prompt). Do NOT switch to Program
Files/perMachine. The managed ClamAV engine likewise unpacks into app
data, never system-wide.

## Optimal engine mode (if optional ClamAV engine is chosen)
Never resident by default. Tiered:
1. Idle: JagaPC tray only (tens of MB), engine process off.
2. USB/download event: local rules + hash pack instantly.
3. Deep scan: start clamd on demand, scan the queue, keep warm ~5 min
   for follow-up scans, then stop it and release the ~1.2 GB.
4. `ConcurrentDatabaseReload no` + freshclam only while idle/charging,
   so the reload RAM doubling never hits during use.
5. Hash+mtime cache skips unchanged files; engine scans only risky types
   (exe/dll/script/archive/office docs) with size caps and thread limits;
   media files skipped by default.
6. Auto light mode on PCs with <8 GB RAM: hash pack only, engine scan
   offered manually with a plain-language warning.

## Engine provisioning (managed by JagaPC, no manual install)
User never installs ClamAV manually. In Pengaturan: "Mesin scan lengkap
(ClamAV)" with one button. JagaPC then:
1. Detects an existing ClamAV install (Program Files / PATH) and uses it.
2. Otherwise downloads the official ClamAV Windows package, verifies its
   checksum, and unpacks it into JagaPC's own app-data folder (no admin
   prompt, no system-wide install, removable in one click).
3. Writes clamd.conf/freshclam.conf itself (on-demand mode, reload and
   update policy per optimal engine mode), runs freshclam for the first
   database download with progress in the UI.
4. Shows engine + database version and last update in plain Indonesian;
   update/uninstall buttons manage the whole lifecycle.

- Repo: https://github.com/anggialansori404/JagaPC (public since 21 Dec 2026 — private Actions storage quota hit; public = free Actions). Phase 0 pushed f3f716b; CI run 1: frontend/i18n + Rust green, Windows build green, artifact upload blocked by quota while private.

## Phase 4 — signature pack + optional engine (v0.5.0, 21 Dec 2026)
- Pipeline: `scripts/build_sigpack.py` fetches main.cvd/daily.cvd from
  database.clamav.net (CI only, daily schedule), extracts .hdb/.hsb
  hashes, merges `signatures/own.json`, emits manifest.json +
  hashes.bin (sorted binary) + ed25519 manifest.sig when the
  `SIGPACK_SIGNING_KEY` repo secret is set; otherwise publishes a
  clearly-labelled unsigned dev pack. Rolling GitHub Release tag
  `sigpack` via `.github/workflows/sigpack.yml`.
- Signing: ed25519 keypair generated 21 Dec 2026; public key embedded
  in the client (`src-tauri/src/sigpack.rs`), private seed kept OUTSIDE
  the repo (`~/workspace/.jagapc-sigpack.key` on Sir's VM) and must be
  added by Sir as the `SIGPACK_SIGNING_KEY` repo secret. Never commit it.
- Client: downloads the pack from GitHub Releases, verifies signature +
  manifest + hashes SHA-256, atomic install to app data, md5/sha1/sha256
  matched in one streaming pass. Update Database button live; auto-check
  on start max daily; stale >7 days = Perlu Perhatian. Builtin EICAR
  fallback on fresh install.
- Engine: Pengaturan group box manages optional ClamAV 1.4.3 (detect
  system install, else download official win.x64 zip to app data, write
  configs, freshclam first update, one-click removal). No published
  SHA-256 exists for the zip (only PGP .sig), so verification is TLS
  origin + zip structure + clamd presence — documented honestly.
  Deep scan starts clamd on demand (localhost, ConcurrentDatabaseReload
  no), parses FOUND lines into findings, warm 5 min then stops; light
  mode forces hash-only; ~1.2 GB RAM warning shown in UI.
- GPL hygiene: clamd/freshclam run as separate processes; no libclamav
  linking. Licensing: verify ClamAV database redistribution terms
  before any commercial release.

## Phase 5 — download watcher + silent updates + OTA (v0.6.0, 21 Dec 2026)
- Download watcher: polls Downloads every 3s (polling chosen over
  `notify` for identical behavior everywhere), seeds existing files as
  seen, ignores partial extensions (.crdownload/.part/.tmp/...), waits
  for size+mtime stable across 2 checks, dedupes by path+SHA-256.
  Verdict routing: Aman = silent audit only; Hati-hati = prompt with
  reasons; Berbahaya = prompt (Tanya, default) or immediate quarantine
  (Auto-karantina setting). Optional engine check per download is a
  separate toggle, default off (~1.2 GB clamd start). Pending danger
  download forces Bad state until quarantined or explicitly kept.
- Silent updates: signature pack auto-check on start + every 30 min
  while running, actual download at most every 6h, quiet status.
- App OTA, **two signer-matched channels** (Sir's standing pattern):
  channel baked at build time via `JAGAPC_CHANNEL` (build.rs), shown
  in Pengaturan → Tentang, not switchable in-app. Debug builds (CI
  main push, version `<base>-debug.<run_number>`) update only from the
  rolling `debug` prerelease `latest.json`; release builds (v* tags)
  only from `releases/latest/download/latest.json` (GitHub latest
  skips prereleases). Same updater keypair both channels — public key
  in tauri.conf.json, private key OUTSIDE repo
  (`~/workspace/.jagapc-updater.key` on Sir's VM, no password) and must
  be added by Sir as `TAURI_SIGNING_PRIVATE_KEY` repo secret. Until
  then workflows sign with an ephemeral dev key and label it; OTA
  verification will fail honestly rather than install unsigned.
  In-app: check on start + Pengaturan button, classic prompt with
  notes, Download/Later, never auto-download; progress, install,
  restart. Signature verified by tauri-plugin-updater.
- NSIS polish: icon B installer/uninstaller icon, header + sidebar
  bitmaps, Start Menu folder, per-user install confirmed, publisher/
  descriptions. Autostart default ON (HKCU Run key, no admin) with
  Pengaturan toggle "Jalan saat Windows nyala". First-run welcome
  (upgraders with a prior scan skip it).
- Secrets: `SIGPACK_SIGNING_KEY` and `TAURI_SIGNING_PRIVATE_KEY`
  **added by Sir via browser 21 Dec 2026** — packs and OTA now sign
  with the real keys (no password secret; current updater key has
  none).

## Phase 6 — hardening + Sir's Windows-test fixes (v0.6.1 debug, 21 Dec 2026)
- Double title bar removed: the mockup's fake title bar row is gone;
  native Windows chrome is the title bar, then menu bar + navy header.
- Kantor/Office tab removed from nav (4 tabs) — office console is out
  of MVP and its placeholder data read as real. Returns when built.
- Status bar pinned: 100vh flex shell, header/tabs fixed, content
  scrolls, status bar always visible (Sir screenshot 13:37).
- False-positive corpus as tests (office docs/media, desktop
  shortcuts + desktop.ini/Thumbs.db, dev project scripts, legit
  installer names, icon-only autorun USB tree, .dll/.cpl): zero
  danger, zero quarantine actions. Rule tuning from the pass:
  shortcut-worm pattern now requires shortcuts mirroring hidden
  originals (≥2), system bookkeeping names excluded, icon-only
  autorun.inf = caution/review not quarantine, scripts nested in a
  project under Downloads = caution not danger, unknown .dll/.cpl
  and archives outside risky locations no longer caution-flagged
  (hash pack still checks them). Near-miss adversarials
  (invoice.pdf.exe, dropper in Downloads, launching autorun, worm
  layout) stay danger.
- Perf: scan thread below-normal priority on Windows + 2 ms yield
  every ~256 files; hash matching capped at 64 MB/file (rules apply
  at any size); idle polls stay USB 2 s / Downloads 3 s; frontend
  bundle ~200 KB JS, debug installer ~2.3 MB. Idle RAM target
  <60 MB still to be measured on Sir's ThinkPad (webview resident).
- Engine + sigpack downloads: parallel ranged (6 chunks when
  Accept-Ranges, ≥8 MB), per-chunk resume, single-stream resumable
  fallback, speed + ETA in progress copy. Verification unchanged.
- Beta: debug channel only, no versioned release until Sir says so.
  Signing secrets added 21 Dec 2026; beta guide `docs/BETA.md`
  (plain Indonesian) written and linked from README. Still owed:
  5–10 beta users, low-end PC perf measurement.

## Quick-scan noise fix (v0.6.2 debug, 21 Dec 2026)
Sir's first real quick scan: 1,678 files, 3 dangerous, **229 caution**
— a developer Downloads full of recovery `.img` images and `.apk`
files flagged "program/archive not recognized", plus his legit
`9router.vbs` in Startup flagged DANGEROUS with the wrong reason.
Lessons, now rules + tests:
- Unknown-file caution only for Windows-runnable types
  (.exe/.com/.msi/.scr/.pif/.jar/.hta). Archives/images/APKs
  (.zip/.rar/.7z/.iso/.img/.apk) cannot run on Windows by
  double-click: hash pack + engine still check them, but they never
  produce an "unknown" caution row. A synthetic corpus alone missed
  this — the real Downloads folder is the corpus that matters.
- Script in the Startup folder = CAUTION "script jalan otomatis saat
  Windows nyala" (autostart review), never danger by location alone;
  danger requires a hash/engine hit or masquerade. Reason copy is
  per-location, not one generic dropper string.
- "Percaya" trust action: per-finding, keyed by SHA-256, persisted
  allowlist in app data (`trust.json`), audit entries, revoke list
  in Pengaturan. Content change = new hash = flagged again.
- Findings UI: danger first, unknown-runnable caution collapsed
  into one expandable summary row, verdict filter, top-reasons line.
  Bersihkan still acts only on danger + unhide.

## Caution-noise round 2 — publisher recognition (0.6.2 debug, 21 Dec 2026)
Sir's retest after v0.6.2: still **63 caution**, nearly all legitimate
signed installers (Firefox, Brave, AnyDesk, .msi) plus his own .jar
work files. "Unknown program" is the wrong verdict for a file whose
publisher Windows can vouch for. Fixes:
- Authenticode verification (WinVerifyTrust, no UI, no revocation
  fetch) for .exe/.msi/.scr/.com/.pif/.hta, signer subject extracted
  best-effort. Valid signature = recognized by publisher: no caution
  row, counted in the scan summary ("dikenal dari penerbitnya").
  Broken/tampered signature = its own caution reason
  ("tanda tangan penerbit rusak"). Unsigned stays honest unknown.
- Verdicts cached by SHA-256 in app data (`publisher-cache.json`),
  so rescans are fast; changed file = new hash = re-verified.
- .jar dropped from unknown-caution (needs a JRE association; hash +
  engine still check it).
- "Percaya semua (n)" group action on the unknown-program group,
  behind a confirm; per-row Percaya unchanged.
- "Salin Log Scan" button (Scan results + Pengaturan): plain-text
  debug report (version/channel, database pack + signed, engine
  state, roots, counts incl. known-publisher, every finding's
  verdict/reason/path, hash only for danger, trusted count,
  timestamp) copied to clipboard and saved as
  `jagapc-scan-log.txt` in Downloads, so Sir can paste it into chat.

## Versioning rule (Sir, 21 Dec 2026)
 a major/feature batch bumps
the minor digit (hardening batch: 0.6.2 -> 0.7.0); fixes only move
the debug run number. The debug channel distinguishes builds by
run number (0.7.0-debug.N);
a string of fixes stays on the same base version until Sir calls a
milestone. (The publisher-recognition fix briefly bumped to 0.6.3
and was reverted to 0.6.2 the same day.)

- FP tuning round 3 (21 Dec 2026, Sir's debug.14 log: 1681 files, 0 danger, 30 caution, 18 known-publisher): findings carry modified time, caution sorted newest-first with plain age copy, duplicate copies/versions collapse into one expandable row, own JagaPC installer gets distinct copy, scan log includes modified date.

## ClamAV engine pin

Pinned `CLAMAV_VERSION` in `src-tauri/src/engine.rs` (1.5.5 since
21 Dec 2026; official zip
`https://www.clamav.net/downloads/production/clamav-<ver>.win.x64.zip`,
~215 MB). Bump procedure: check clamav.net latest stable -> verify the
zip URL answers a range GET (206) -> bump the constant -> update size
copy if it moved -> debug build -> Sir updates via Pengaturan
('versi baru tersedia' + one-click update, database kept). Check the
pin whenever a ClamAV security patch release lands.

Sigpack sources (21 Dec 2026): ClamAV + Sanesecurity (.hdb/.hsb via ftp.swin.edu.au, malware-focused files) + MalwareBazaar recent hashes (abuse.ch Auth-Key required since 2025; secret `ABUSECH_AUTH_KEY`, skipped+noted in manifest when unset; community non-commercial/fair-use terms) + own signatures. Per-source counts in manifest.


## Deep Scan warm-start + database repair (21 Dec 2026)

- Opening the Scan tab (or hovering Deep Scan) warm-starts clamd in the background; leaving the tab cancels an unfinished warm-up. Keep-warm window is a Settings choice, default 15 minutes, then the reaper frees the ~1.2 GB database RAM.
- Engine start shows phase copy (starting / loading database / downloading database / scanning / ready) with an elapsed timer.
- Missing main/daily database (freshclam never completed, engine update moved it) is auto-repaired via freshclam with progress instead of erroring; readiness timeout 180s; failures show the clamd/freshclam log tail with a copy button.
- clamd.conf audit: database parse dominates load time and cannot be trimmed without dropping signatures, so detection stays fully on (Bytecode, PE/ELF/OLE2/PDF/HTML/Archive, heuristics). Speed comes from warm-start, CONTSCAN multithreading for folders (MaxThreads = CPU count clamped 2-4), cache on, no clean-file logging.
