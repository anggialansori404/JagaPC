# Catatan Perubahan JagaPC

Semua perubahan penting JagaPC dicatat di sini, yang terbaru di atas.
Versi dasar naik hanya pada tonggak penting; build debug dibedakan
dengan nomor run, misalnya 0.7.0-debug.53. Di dalam aplikasi, build
debug otomatis menambahkan bagian teratas berisi versi, commit, dan
daftar perubahan build tersebut (dihasilkan CI dari riwayat commit);
file ini sendiri tetap catatan tonggak yang dikurasi manual.

## [0.9.0] - 2026-12-22

### Ditambah
- Keluarkan flashdisk dengan aman: tombol "Keluarkan Flashdisk
  dengan Aman" muncul setelah scan flashdisk bersih/terbersihkan,
  di Beranda selama flashdisk terpasang, di menu Scan, dan di menu
  tray. JagaPC meminta Windows mengeluarkan perangkatnya dengan
  benar (jalur yang sama dengan "Safely Remove Hardware", dengan
  cadangan kunci + lepas volume). Kalau masih ada file yang
  terbuka atau Windows menolak, alasannya dijelaskan dengan bahasa
  sederhana — flashdisk tidak pernah dipaksa keluar. Hasilnya
  dicatat di log audit.

## [0.8.0] - 2026-12-22

### Ditambah
- Deteksi pola program asing (ML, mode bayangan): program Windows
  tanpa tanda tangan penerbit yang sah kini dinilai kemiripannya
  dengan pola virus memakai model EMBER2024 (Apache-2.0) yang
  berjalan lokal di PC ini, tanpa unggahan apa pun. Pada tahap ini
  skor hanya dicatat di log audit/diagnostik untuk bahan pengujian
  — hasil scan, peringatan, dan karantina tidak berubah sama
  sekali. Bisa dimatikan di Pengaturan → Deteksi pola program
  asing (ML). Model ikut paket tanda tangan bertanda tangan
  digital yang sama dengan database virus.

## [0.7.0] - 2026-12-21

### Ditambah
- Penguatan keamanan (hardening): catatan audit kini berantai hash
  (tamper-evident) — perubahan di luar JagaPC terdeteksi dan
  diperingatkan di aplikasi.
- File di karantina kini terenkripsi (ChaCha20-Poly1305) dengan
  kunci per instalasi; file karantina lama tetap bisa dikembalikan.
- Pemeriksaan ulang sebelum karantina: file yang berubah sejak
  di-scan tidak jadi dikarantina, diminta scan ulang.

## [0.6.2] - 2026-12-21

### Ditambah
- Pengenalan penerbit: program bertanda tangan resmi (misalnya
  installer Firefox, Brave, AnyDesk) tidak lagi ditandai hati-hati,
  melainkan dihitung sebagai "dikenal dari penerbitnya". Tanda
  tangan yang rusak tetap ditandai dengan alasan tersendiri.
- Tombol Percaya per temuan dan Percaya Semua: file yang dipercaya
  tidak ditandai lagi selama isinya tidak berubah. Daftar file
  terpercaya bisa dicabut kapan saja.
- Filter tingkat bahaya pada hasil scan: Semua / Berbahaya /
  Hati-hati, lengkap dengan jumlahnya.
- Menu klik kanan di Explorer: "Scan dengan JagaPC" untuk file
  dan folder, tanpa perlu hak admin.
- Perintah scan tanpa jendela (CLI) untuk dipakai program lain,
  misalnya MangCopy yang memeriksa file sebelum selesai disalin.
- Tombol Salin Log Scan untuk menyalin laporan hasil scan.
- Jendela Tentang JagaPC dan catatan perubahan ini, bisa dibuka
  dari menu Bantuan.
- Kredit & Lisensi di menu Bantuan dan jendela Tentang: database
  virus yang dipakai JagaPC adalah hasil kerja ClamAV (Cisco),
  Sanesecurity, dan MalwareBazaar oleh abuse.ch — kini dicantumkan
  resmi di aplikasi dan README, lengkap dengan tautan situs resminya.
- Mesin ClamAV naik ke versi 1.5.5, dengan pemberitahuan bila ada
  versi mesin yang lebih baru dan tombol update satu klik yang
  tidak menghapus database virus.

### Diubah
- Daftar deteksi dan daftar file terpercaya kini tampil di jendela
  tersendiri dengan pencarian, bukan memanjang ke bawah.
- Menu File / Scan / Tools / Bantuan kini berfungsi semua.
- Temuan hati-hati diurutkan dari yang terbaru, diberi keterangan
  umur file, dan file duplikat digabung jadi satu baris.
- File .img, .apk, dan arsip lain yang tidak bisa jalan di Windows
  tidak lagi ditandai "belum dikenal".
- Script di folder Startup kini berstatus hati-hati untuk diperiksa,
  bukan lagi berbahaya.
- Pemberitahuan update tetap terlihat di Pengaturan walaupun
  banner di Beranda ditutup.
- JagaPC yang jalan otomatis saat Windows menyala kini diam di
  tray, tidak membuka jendela.

### Diperbaiki
- Unduhan mesin ClamAV jauh lebih cepat: unduhan paralel 8 koneksi
  kini benar-benar aktif, lengkap dengan kecepatan dan sisa waktu.
- Versi mesin ClamAV tidak lagi kosong di jendela Tentang.

## [0.6.1] - 2026-12-21

### Diperbaiki
- Status bar selalu terlihat di bawah, tidak perlu scroll.
- Unduhan besar memakai banyak koneksi sekaligus dan bisa lanjut
  bila terputus.
- Judul jendela ganda dihilangkan; tab Kantor yang masih contoh
  dihapus sampai fiturnya benar-benar dibuat.
- Aturan deteksi diperhalus supaya file bersih tidak ikut ditandai.

## [0.6.0] - 2026-12-21

### Ditambah
- Proteksi unduhan: file baru di folder Downloads diperiksa begitu
  unduhan selesai. File berbahaya ditawarkan untuk dikarantina,
  file bersih tidak mengganggu.
- Update aplikasi lewat kanal debug dan release yang terpisah dan
  bertanda tangan; selalu ada pilihan Unduh / Nanti, tidak pernah
  mengunduh diam-diam.
- Database virus diperbarui diam-diam di latar belakang.
- Installer lebih rapi: ikon, pintasan, dan pilihan jalan otomatis
  saat Windows menyala.

## [0.5.0] - 2026-12-21

### Ditambah
- Database virus sungguhan: lebih dari 540 ribu sidik jari file
  berbahaya dari ClamAV, diperbarui setiap hari, bertanda tangan,
  dan diperiksa di PC sendiri tanpa mengunggah file apa pun.
- Mesin scan lengkap ClamAV opsional: diunduh dan diatur oleh
  JagaPC, hanya jalan saat scan lengkap, lalu mati dan membebaskan
  RAM. Mode ringan tersedia untuk PC dengan RAM kecil.

## [0.4.0] - 2026-12-21

### Ditambah
- Karantina sungguhan: file berbahaya diisolasi dengan aman, bisa
  dikembalikan utuh atau dihapus dengan konfirmasi.
- Tombol Bersihkan & Pulihkan kini memunculkan lagi file asli yang
  disembunyikan virus sekaligus mengarantina virusnya.
- Catatan riwayat scan dan tindakan, bisa diekspor ke CSV.

## [0.3.0] - 2026-12-21

### Ditambah
- Flashdisk yang baru dicolok langsung terdeteksi dan ditawarkan
  untuk di-scan, atau di-scan otomatis sesuai pengaturan.
- Beranda menampilkan keadaan sebenarnya: status proteksi, hasil
  scan terakhir, dan status database apa adanya.
- Scan Cepat memeriksa Downloads, Desktop, dan Startup dengan
  bilah kemajuan dan tombol berhenti.
- Ikon tray mengikuti keadaan proteksi.

## [0.2.0] - 2026-12-21

### Ditambah
- Mesin scan pertama: virus shortcut flashdisk, autorun.inf, file
  asli yang disembunyikan, ekstensi ganda seperti invoice.pdf.exe,
  dan script berbahaya di folder unduhan.
- File asing yang belum dikenal diberi status jujur
  "Hati-hati: belum dikenal", tidak pernah pura-pura aman.
- File yang disembunyikan virus bisa dimunculkan lagi.

## [0.1.0] - 2026-12-21

### Ditambah
- Kerangka aplikasi pertama dengan tampilan klasik yang dikunci:
  bilah menu, tab, kotak grup, dan status bar.
- Dua bahasa sejak awal: Bahasa Indonesia dan English, mengikuti
  bahasa Windows atau dipilih manual di Pengaturan.
- Ikon aplikasi huruf J penjaga dan installer per pengguna tanpa
  hak admin.
