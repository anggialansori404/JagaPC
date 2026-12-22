# Panduan Beta JagaPC

Terima kasih sudah mau mencoba JagaPC. Ini versi beta (kanal debug) —
fungsinya sudah jalan, tapi masih mungkin ada bug. Laporan dari kamu
sangat membantu.

## JagaPC itu apa?

JagaPC adalah antivirus **lapisan kedua** untuk Windows. Tugasnya
menjaga flashdisk dan file unduhan: virus shortcut di flashdisk,
file asli yang disembunyikan virus, file unduhan mencurigakan, dan
sejenisnya.

JagaPC **bukan pengganti** Windows Defender. Defender tetap jadi
antivirus utama, JagaPC melengkapinya. Keduanya jalan bareng, tidak
bentrok.

## Cara install

1. Unduh installer dari kanal debug:
   **[JagaPC_<versi>_x64-setup.exe](https://github.com/anggialansori404/JagaPC/releases/tag/debug)**
2. Jalankan installernya. Tidak perlu admin — JagaPC terpasang di
   akun Windows kamu saja (`%LOCALAPPDATA%\JagaPC`).
3. Kalau Windows menampilkan peringatan SmartScreen ("Windows
   protected your PC"), klik **More info** lalu **Run anyway**.
   Itu karena installer beta belum ditandatangani sertifikat
   berbayar, bukan karena ada virus.
4. Setelah terpasang, JagaPC jalan di tray (pojok kanan bawah,
   dekat jam). Klik ikonnya untuk membuka jendela utama.
5. Bahasa mengikuti Windows kamu (Indonesia/Inggris), bisa diganti
   di **Pengaturan → Bahasa**.

Update berikutnya tidak perlu install ulang manual: kalau ada versi
debug baru, JagaPC menampilkan jendela update dengan catatan
perubahan dan tombol **Unduh sekarang / Nanti**. Tidak ada update
yang jalan sendiri tanpa izinmu.

## Yang perlu diuji

Coba satu-satu, lalu kabari hasilnya:

- [ ] **Flashdisk** — colok flashdisk, apakah muncul tawaran scan?
      Kalau flashdisk-nya pernah kena virus shortcut, apakah file
      aslinya muncul lagi setelah dibersihkan?
- [ ] **Scan cepat** — tombol Scan Cepat PC memeriksa folder
      Downloads, Desktop, dan Startup. Hasilnya masuk akal, atau
      ada file bersih yang dituduh berbahaya?
- [ ] **Unduhan** — unduh file `.exe` apa saja. Setelah unduhan
      selesai, apakah JagaPC memeriksanya dan memberi tahu hasilnya?
- [ ] **Karantina** — file berbahaya yang dibersihkan masuk tab
      Karantina. Coba kembalikan (restore) satu file, apakah balik
      utuh ke tempat semula?
- [ ] **Update database** — tombol Update Database mengunduh
      database virus terbaru. Berhasil? Berapa lama?
- [ ] **Mesin ClamAV (opsional)** — di Pengaturan ada "Mesin Scan
      Lengkap · ClamAV". Aktivasi pertama mengunduh paket mesin
      sekitar 215 MB + database virus mesin sekitar 110 MB, untuk scan
      mendalam yang membongkar isi file. Coba aktifkan dan jalankan
      Scan Lengkap pada satu folder. (Lewati saja kalau koneksi atau
      RAM terbatas — JagaPC tetap melindungi tanpa ini.)
- [ ] **Update aplikasi** — saat ada versi debug baru, apakah
      jendela update muncul dan prosesnya lancar?
- [ ] **Ringan atau berat?** — apakah PC terasa melambat saat
      JagaPC jalan di tray atau saat scan?

## Cara lapor bug

Kirim ke developer (atau buat Issue di repo GitHub ini) dengan:

1. **Screenshot** layar saat masalah terjadi.
2. **Versi JagaPC** — lihat di Pengaturan → Tentang, contohnya
   `0.7.0-debug.55`.
3. **Langkah-langkahnya** — kamu klik apa, lalu apa yang terjadi,
   dan seharusnya bagaimana.
4. Kalau file bersih dituduh berbahaya: sebutkan nama file dan
   asalnya (dari mana kamu dapat file itu). Jangan kirim filenya
   kalau isinya pribadi.

## Batasan yang jujur

Supaya tidak salah berharap:

- JagaPC lapisan kedua. **Defender tetap utama** dan jangan
  dimatikan.
- Tidak ada antivirus yang menangkap **semua** virus, termasuk
  JagaPC. Database-nya mengenali file yang sudah dikenal berbahaya;
  virus yang diubah sedikit isinya bisa lolos dari pencocokan
  database — di situlah mesin ClamAV opsional membantu.
- File program yang **belum dikenal** akan diberi label
  **"Hati-hati: belum dikenal"**, bukan "Aman". Itu disengaja:
  JagaPC tidak akan bilang aman untuk file yang tidak ia kenali.
  Kalau kamu yakin file itu bersih, ada tombol **Percaya** supaya
  tidak ditanya lagi.
- JagaPC tidak memantau setiap file yang dibuka (itu tugas
  Defender). Fokusnya flashdisk, unduhan, dan scan yang kamu
  jalankan.

## Privasi

- Semua pemeriksaan dilakukan **di PC kamu sendiri**.
- **Tidak ada file yang diunggah** ke mana pun, tidak ada
  telemetri, tidak ada akun.
- Satu-satunya koneksi internet: mengunduh database virus dan
  update aplikasi dari GitHub, dan (kalau kamu aktifkan) mengunduh
  mesin ClamAV dari situs resminya.
- File yang dikarantina disimpan di PC kamu dan bisa dikembalikan
  kapan saja.

## Menghapus JagaPC

Lewat **Settings Windows → Apps → JagaPC → Uninstall**, seperti
aplikasi biasa. File karantina dan pengaturan ikut terhapus.
