# MangCopy × JagaPC — scan-while-copy integration brief

Copy-paste the prompt below into a MangCopy session. Contract details:
[SCAN-API.md](SCAN-API.md).

---

## Prompt untuk sesi MangCopy

Integrasikan **scan-while-copy** memakai CLI JagaPC. Baca dulu kontrak
di repo JagaPC: `docs/SCAN-API.md`. Ringkasnya:

- Binary: `%LOCALAPPDATA%\JagaPC\JagaPC.exe` (install per-user).
- Perintah batch: `JagaPC.exe scan --stdin-paths --json-lines` — kirim
  satu path per baris ke stdin, baca satu JSON per baris dari stdout
  (streaming, flush per file). Exit code proses = verdict terburuk:
  0 aman, 1 hati-hati, 2 berbahaya, 3 error.
- Per file JSON: `path`, `verdict` (`aman`/`hati_hati`/`berbahaya`),
  `findings[]` (`rule_id`, `reason_code`, `detector`, `sha256`).

### Perilaku yang diminta

1. **Scan sebelum mendarat.** Untuk setiap file sumber, scan dulu
   sebelum byte ditulis ke tujuan. File berbahaya tidak boleh pernah
   muncul di folder tujuan, walau sesaat.
2. **Berbahaya (`berbahaya`)**: lewati file itu, lanjutkan copy file
   lain, catat di ringkasan akhir: nama file + alasan singkat
   (map `reason_code` ke teks Indonesia yang ramah; jangan tampilkan
   kode mentah). Jangan hapus/karantina file sumber — itu urusan
   JagaPC, MangCopy hanya menolak menyalin.
3. **Hati-hati (`hati_hati`)**: kebijakan dari setting MangCopy,
   default **tanya**: dialog sekali per batch (bukan per file) —
   "N file belum dikenal JagaPC. Tetap salin?" [Salin Semua]
   [Lewati Semua] [Lihat Daftar]. Opsi setting: Tanya / Salin /
   Lewati. Ingat pilihan per sesi saja.
4. **Aman**: salin seperti biasa, tanpa UI tambahan.
5. **Performa**: satu proses CLI per operasi copy (batch stdin),
   bukan satu proses per file. Kirim path sambil enumerasi folder;
   mulai menyalin file yang sudah `aman` tanpa menunggu seluruh
   daftar selesai (pipeline). File besar: scan hanya membaca hash
   maks 64 MB + aturan nama/lokasi, jadi tidak perlu menunggu baca
   penuh dua kali — tapi jangan menahan copy file aman lain.
6. **Fallback bila JagaPC tidak terpasang**: copy berjalan normal
   seperti sekarang; tampilkan catatan kecil sekali di ringkasan:
   "JagaPC tidak ditemukan — file tidak diperiksa." Jangan blokir,
   jangan error. Deteksi: file exe tidak ada / proses gagal start /
   exit 3 untuk semua path.
7. **Setting MangCopy**: toggle "Periksa dengan JagaPC saat copy"
   (default nyala bila JagaPC terdeteksi), kebijakan hati-hati di
   atas. Bahasa UI mengikuti MangCopy (id/en).
8. **Uji**: fixture folder berisi file bersih, `invoice.pdf.exe`
   (berbahaya, harus dilewati dan tidak ada di tujuan), exe tak
   dikenal (hati-hati), dan shortcut worm `.lnk` + folder tersembunyi.
   Verifikasi ringkasan akhir menyebut file yang dilewati + alasan.

Jangan mengubah repo JagaPC dari sesi MangCopy; kalau kontrak CLI
kurang, catat kebutuhanmu dan sampaikan ke Sir.
