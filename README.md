# JagaPC — Antivirus Lapisan Kedua untuk Windows (Proteksi Flashdisk USB & Unduhan)

[Bahasa Indonesia](README.md) · [English](README.en.md)

[![Downloads](https://img.shields.io/github/downloads/anggialansori404/JagaPC/total)](https://github.com/anggialansori404/JagaPC/releases) [![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE) ![Platform](https://img.shields.io/badge/platform-Windows-lightgrey)

![JagaPC — antivirus Windows proteksi USB](docs/social-preview.png)

**Antivirus lapisan kedua untuk semua PC Windows** — proteksi
flashdisk USB dan file unduhan, dengan Windows Defender tetap
sebagai antivirus utama. Lahir di Indonesia, tempat virus shortcut
flashdisk masih jadi masalah sehari-hari di warnet, sekolah, dan
kantor kecil — tapi ancaman yang sama ada di mana-mana, jadi
JagaPC dibuat untuk siapa saja. Antarmuka dwibahasa: Bahasa
Indonesia + English. Alternatif Smadav modern: antivirus
flashdisk dan pembersih virus shortcut untuk PC Windows.

**[⬇ Download JagaPC](https://github.com/anggialansori404/JagaPC/releases)** — installer Windows, install per-user tanpa admin.

![JagaPC](mockups/icon/jagapc-shield-j-192.png)

| Beranda | Scan |
|---|---|
| ![Beranda JagaPC](docs/screenshots/home.png) | ![Scan JagaPC](docs/screenshots/scan.png) |
| **Karantina** | **Pengaturan** |
| ![Karantina JagaPC](docs/screenshots/quarantine.png) | ![Pengaturan JagaPC](docs/screenshots/settings.png) |

## Kenapa JagaPC

- **Flashdisk diperiksa begitu dicolok** — virus shortcut dibersihkan,
  file asli yang disembunyikan dimunculkan lagi.
- **Keluarkan flashdisk dengan aman** — tombol eject setelah scan
  bersih, di Beranda, dan di menu tray; kalau masih ada file yang
  terbuka, JagaPC bilang terus terang, bukan memaksa cabut.
- **Unduhan dicek sebelum dibuka** — file berbahaya ditawari karantina,
  file asing dijelaskan alasannya, bukan ditakut-takuti.
- **Jujur soal verdict** — Aman / Hati-hati / Berbahaya selalu dengan
  alasan bahasa manusia. File tak dikenal tidak pernah dilabeli "Aman".
- **Lokal sepenuhnya** — tanpa cloud, tanpa upload, tanpa telemetri.
  Yang keluar dari PC hanya unduhan paket tanda tangan dan update
  aplikasi yang bertanda tangan.
- **Ringan** — installer ~5,5 MB, install per-user tanpa admin,
  database hash ~550 ribu tanda tangan dari ClamAV, Sanesecurity,
  dan MalwareBazaar.
- **Bahasa Indonesia + English** — mengikuti bahasa Windows, bisa
  diganti manual di Pengaturan.

## Fitur

- Scan cepat (Downloads + Desktop + Startup), scan flashdisk, scan
  folder pilihan (ada pemilih folder bawaan Windows), dengan filter tingkat bahaya dan daftar deteksi
  dalam modal
- Aturan lokal: shortcut worm, autorun.inf, atribut hidden/system,
  ekstensi ganda (`invoice.pdf.exe`), script dropper, penyamaran
  dokumen
- Paket tanda tangan hash (md5/sha1/sha256) dari ClamAV,
  Sanesecurity, dan MalwareBazaar, diperbarui harian, diverifikasi
  tanda tangan ed25519; lapisan pola YARA untuk varian
- Pengenalan penerbit Authenticode: installer bertanda tangan valid
  (Firefox, Brave, AnyDesk…) tidak jadi noise "tidak dikenal";
  tanda tangan rusak justru ditandai
- Daftar **Percaya** per file (berbasis SHA-256, bisa dicabut) untuk
  program buatan sendiri yang belum bertanda tangan
- Karantina vault terenkripsi yang bisa dikembalikan, log audit
  anti-utak-atik (rantai hash) + ekspor CSV, tombol
  **Salin Log Scan** untuk laporan debug
- Mesin scan lengkap **ClamAV opsional** (pin versi terbaru, saat ini
  1.5.5): diunduh & dikelola JagaPC ke app data, jalan hanya saat
  scan lengkap, berhenti sendiri dan membebaskan RAM
- Menu klik kanan Explorer **"Scan dengan JagaPC"** untuk file/folder
- CLI headless untuk integrasi: `jagapc scan <path> [--json]`,
  exit code 0/1/2 — kontrak di [docs/SCAN-API.md](docs/SCAN-API.md);
  brief integrasi MangCopy di
  [docs/MANGCOPY-INTEGRATION.md](docs/MANGCOPY-INTEGRATION.md)
- Update aplikasi OTA bertanda tangan, dua kanal (debug/release),
  selalu tanya dulu — tidak pernah unduh otomatis diam-diam
- Tray resident, autostart, menu bar klasik, dialog Tentang

## Install (kanal debug / beta)

**Panduan beta: [docs/BETA.md](docs/BETA.md)** — cara install, yang
diuji, cara lapor bug, batasan, privasi.
**Catatan perubahan: [CHANGELOG.md](CHANGELOG.md)** — juga bisa
dibuka di dalam aplikasi lewat menu Bantuan → Catatan Perubahan.

Unduh `JagaPC_<versi>_x64-setup.exe` dari
[prerelease `debug`](https://github.com/anggialansori404/JagaPC/releases/tag/debug)
(install per-user, tanpa admin; SmartScreen mungkin memperingatkan
karena belum ada sertifikat code-signing — *More info → Run anyway*).
Belum ada rilis versi resmi; build debug memperbarui dirinya hanya
dari kanal debug.

## Batasan, jujur saja

- Bukan pengganti Defender: tidak ada intersepsi kernel real-time.
- Paket hash menangkap file yang persis dikenal; varian yang di-repack
  butuh mesin ClamAV opsional.
- Program asing tanpa tanda tangan penerbit = "Hati-hati", dan itu
  memang disengaja.
- Mesin ClamAV butuh unduhan paket ~215 MB + database mesin
  ~110 MB saat aktivasi pertama, dan ~1,2 GB RAM saat scan lengkap;
  mati total saat santai.
- Konsol kantor (satu layar untuk banyak PC) belum dibuat.

## Stack & develop

Tauri v2 (Rust) + React + TypeScript. NSIS per-user installer.

```bash
npm ci
npm run dev          # frontend only (Vite, port 1420)
npm run tauri dev    # full desktop app
npm run build        # typecheck + frontend build
npm run check-i18n   # id/en key parity
```

CI per push/PR: frontend + i18n, `cargo test` + clippy, Windows build
→ kanal debug. Paket tanda tangan dibangun harian oleh
`.github/workflows/sigpack.yml`. Rencana lengkap di
[PLAN.md](PLAN.md), desain terkunci di [DESIGN.md](DESIGN.md).

## Kredit

JagaPC berdiri di atas kerja banyak orang — database virus dan
teknologi berikut bukan buatan kami:

- **[ClamAV](https://www.clamav.net)** (Cisco) — mesin scan lengkap
  dan database virus utama, berlisensi GPLv2.
- **[Sanesecurity](https://sanesecurity.com)** — tanda tangan
  tambahan untuk phishing, scam, dan malware.
- **[MalwareBazaar](https://bazaar.abuse.ch)** oleh
  [abuse.ch](https://abuse.ch) — hash sampel malware paling baru.
- **[YARA](https://virustotal.github.io/yara/)** (VirusTotal/Google,
  BSD-3-Clause) — mesin pencocokan pola; aturan awal di
  `signatures/yara/` ditulis sendiri, berawal dari ancaman yang
  umum di Indonesia dan relevan di mana pun.
- **EMBER2024** (Elastic) — model deteksi pola program asing
  (LightGBM, Windows 32/64-bit) untuk mode bayangan ML,
  berlisensi Apache-2.0; model diunduh dari
  [HuggingFace](https://huggingface.co/joyce8/EMBER2024-benchmark-models)
  dan berjalan lokal, tanpa unggahan file.
- **[Tauri](https://tauri.app)**, **[Rust](https://www.rust-lang.org)**,
  dan **[React](https://react.dev)** — fondasi aplikasi desktop ini
  (MIT/Apache-2.0).

Ditambah tanda tangan JagaPC sendiri untuk ancaman yang berawal
khas Indonesia — misalnya virus shortcut flashdisk — yang kini
menyebar ke mana-mana. Nama dan merek di atas milik
pemiliknya masing-masing; JagaPC tidak berafiliasi dengan Cisco,
Sanesecurity, maupun abuse.ch. Kredit yang sama tampil di dalam
aplikasi: menu Bantuan → Kredit & Lisensi.

## Lisensi & catatan

ClamAV berlisensi GPLv2; JagaPC hanya menjalankan clamd/freshclam
sebagai proses terpisah dan tidak pernah menautkan libclamav. Paket
tanda tangan diturunkan dari database ClamAV — ketentuan redistribusi
database perlu diverifikasi sebelum rilis komersial. Zip resmi ClamAV
tidak menerbitkan checksum SHA-256 (hanya tanda tangan PGP);
provisioning mesin memverifikasi origin TLS, struktur zip, dan
keberadaan clamd.

Signature sources: official ClamAV database hashes, Sanesecurity hash signatures (ftp.swin.edu.au mirror), MalwareBazaar by abuse.ch recent hashes (requires free Auth-Key secret `ABUSECH_AUTH_KEY`; skipped when unset), plus JagaPC own signatures. Verify each source's redistribution terms before commercial release.

Kode sumber JagaPC berlisensi [MIT](LICENSE).

---

## Aplikasi lain dari MangDev

- [JagaPC](https://github.com/anggialansori404/JagaPC) — antivirus lapisan kedua untuk Windows, proteksi flashdisk USB & unduhan
- [MangDrive](https://github.com/anggialansori404/MangDrive) — penyimpanan cloud Telegram untuk Android
- [MangArus](https://github.com/anggialansori404/MangArus) — meter kecepatan internet & pemantau kuota Android
- [MangCopy](https://github.com/anggialansori404/MangCopy) — copy file cepat & aman untuk Windows, alternatif TeraCopy
