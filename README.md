# MalScope - webtools audit & reversing malware

Aplikasi web lokal (Flask, bind `127.0.0.1`) untuk tugas kelompok. Semua analisis **statis**: file tidak pernah dieksekusi.

## Menjalankan

```
pip install flask requests beautifulsoup4 networkx reportlab
python app.py          # buka http://127.0.0.1:5000
```

## Hosting Flask di Render

Repository ini menyertakan `render.yaml` untuk Render Blueprint. Hubungkan repository `mapel0x/malscope` di Render, pilih **New Blueprint Instance**, lalu masukkan username dan password aplikasi saat diminta. Aplikasi memakai Basic Auth untuk melindungi UI dan API. Database server dibuat kosong di disk persisten; database lokal tidak diunggah.

Blueprint memakai region Singapore, satu instance Starter, dan disk 2 GB untuk SQLite. Render memerlukan layanan web berbayar untuk disk persisten. Harga yang tertera saat ini mulai dari US$7/bulan untuk compute Starter dan US$0.25/GB/bulan untuk disk; penggunaan bandwidth di atas kuota dapat menambah biaya. Tinjau tagihan di Render sebelum membuat service.

Opsional (environment variable):
- `MALSCOPE_ALLOW_PRIVATE=1` : izinkan inspeksi URL ke IP privat/lab (default diblokir, mencegah SSRF).
- `MALSCOPE_TOR_PROXY=socks5h://127.0.0.1:9050` : aktifkan fetch sumber `.onion` yang Anda daftarkan sendiri (butuh `pip install requests[socks]` dan Tor lokal).
- `MALSCOPE_DB=path` : lokasi database label.

## Pemetaan ke requirement tugas

| # | Requirement | Implementasi |
|---|---|---|
| 1 | localhost | `app.run(host="127.0.0.1")` |
| 2 | URL inspection, bukan single scan | tab **URL batch**: sampai 200 URL paralel (`ThreadPoolExecutor`) |
| 3 | VT-Graph explore DNS dll. | tab **Graph explorer**: URL -> domain -> IP -> PTR, alias, redirect, script eksternal, deteksi shared infrastructure (IP dipakai >1 domain) |
| 4 | Scan source code, drop / URL file, deep scan | tab **Source / file scan**: drag-drop atau URL file; ZIP dipindai per anggota di memori; hash, entropy, PE section, 17 rule, IOC, strings |
| 5 | Export PDF | tab **PDF report** (reportlab) |
| 6 | 1 minggu | lihat timeline di bawah |
| 7 | Agent tambah & labelling 1 juta | tab **Labelling agent**: antrean + worker thread + SQLite (WAL), batch insert, progress ke 1.000.000, export CSV. Uji lokal: ~4.900 item/detik |
| 8 | Tanpa API, OSINT/dork/scraping | tab **OSINT scraping**: scraper langsung ke halaman publik (patuh robots.txt, jeda 2 dtk/host), pembuat dork, opsi Tor untuk sumber `.onion` yang Anda tentukan |
| 9 | Presentasi road to final | outline di bawah |
| 10 | Hyper-V | panduan lab di bawah |

## Catatan jujur soal target 1 juta label

Agen menyediakan mesin pelabelannya (heuristik offline, cepat). Isi 1 juta item harus datang dari sumber nyata: daftar blocklist publik, hasil scraping, atau dataset publik. Label saat ini berbasis aturan (`unknown/suspicious/malicious` + tag), jadi sebutkan keterbatasan ini saat presentasi dan, kalau sempat, validasi sampel acak secara manual untuk mengukur akurasi.

## Lab Hyper-V (aman)

1. Buat **Internal Switch** (bukan External) bernama `MalLab`, tanpa internet langsung.
2. VM 1 `analysis` (Windows/Linux): jalankan MalScope di sini, snapshot "clean".
3. VM 2 `gateway` (opsional): satu-satunya yang punya akses internet (NAT) untuk scraping; MalScope mengakses lewat proxy.
4. Matikan **Integration Services** yang tidak perlu (Guest services / clipboard / file copy) pada VM analisis.
5. Gunakan **Checkpoint** sebelum menangani sampel; kembalikan setelah selesai.
6. Sampel uji aman: string EICAR dari eicar.org. Jangan membawa malware nyata keluar VM.

## Pembagian 4 orang

- A: `analyzers.py` (rule, PE, source scan) + rule baru / YARA
- B: URL batch, DNS, graph (`inspect_urls`, `build_graph`, UI graph)
- C: agent + OSINT (`agent.py`), sumber data, pengukuran akurasi label
- D: PDF report, UI, lab Hyper-V, presentasi

## Timeline 1 minggu

| Hari | Target |
|---|---|
| 1 | Setup Hyper-V, repo, jalankan baseline ini, bagi tugas |
| 2 | Perluas rule (YARA), tambah parser (Office/ELF) |
| 3 | URL batch + graph: tambah sumber relasi, uji dataset URL |
| 4 | Agent: kumpulkan sumber publik, jalankan skala besar |
| 5 | Ukur akurasi label, perbaiki rule, PDF report final |
| 6 | Uji end-to-end di VM, dokumentasi, latihan demo |
| 7 | Presentasi |

## Outline presentasi "Road to Final"

1. Masalah & tujuan -> 2. Arsitektur (diagram modul) -> 3. Demo URL batch + graph -> 4. Demo deep scan (EICAR + skrip) -> 5. Agent & pelabelan (angka throughput, akurasi) -> 6. OSINT tanpa API: metode & etika -> 7. Keamanan lab Hyper-V -> 8. Keterbatasan & rencana lanjut.
