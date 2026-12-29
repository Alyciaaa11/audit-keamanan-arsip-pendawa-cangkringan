
# Agribusiness Secure Archive

## Audit Keamanan Dokumen Digital dan Pencegahan Kebocoran Data Mitra Tani di Desa Cangkringan

Agribusiness Secure Archive merupakan prototype aplikasi berbasis web yang dikembangkan untuk membantu pengelolaan, pengamanan, pemeriksaan integritas, dan pemantauan aktivitas terkait arsip digital pada CV. Pendawa Kencana Multi Farm.

Aplikasi ini mengintegrasikan pendekatan Cybersecurity, Digital Forensics, dan Data Science melalui pemeriksaan integritas dokumen menggunakan SHA-256, pemindaian antivirus, pengendalian hak akses pengguna, analisis dokumen, pencatatan aktivitas keamanan, serta deteksi anomali log jaringan menggunakan algoritma Isolation Forest.

Pengembangan aplikasi bertujuan untuk membantu mitra mengelola dokumen digital secara lebih terstruktur, meningkatkan kesadaran terhadap keamanan informasi, serta mengurangi risiko perubahan dokumen dan akses yang tidak sesuai dengan kewenangan pengguna.

## Link Deployment

Versi deployment sebelumnya:

https://audit-keamanan-arsip-pendawa-cangkringan-mnmzbsufuuxsasgvdzcmr.streamlit.app/

Status: Pembaruan deployment versi terbaru sedang dipersiapkan.

Akses aplikasi dibatasi untuk pengguna yang memiliki akun resmi. Informasi akun diberikan secara terpisah oleh pengelola aplikasi.

## Tujuan Pengembangan

- Membantu pengelolaan arsip digital secara terpusat dan terstruktur.
- Memeriksa integritas dokumen melalui pembandingan hash SHA-256.
- Melakukan pemeriksaan awal terhadap potensi malware pada dokumen.
- Menerapkan pembatasan akses berdasarkan peran pengguna dan tingkat kerahasiaan dokumen.
- Menyediakan analisis dan visualisasi informasi arsip digital.
- Mengidentifikasi indikasi aktivitas jaringan yang tidak biasa menggunakan machine learning.
- Menyediakan riwayat aktivitas keamanan yang tersimpan secara permanen.
- Mendukung pencadangan data melalui mekanisme backup terenkripsi.

## Fitur Utama

### 1. Autentikasi dan Pengendalian Hak Akses

Aplikasi menerapkan autentikasi pengguna dan Role-Based Access Control (RBAC) untuk membatasi akses berdasarkan kewenangan masing-masing pengguna.

Terdapat dua jenis peran pengguna:

- Security Administrator: pengguna dengan kewenangan pengelolaan dan pengawasan keamanan yang lebih luas.
- Security Analyst (Staff): pengguna yang bertugas melakukan pemeriksaan, pengelolaan, dan analisis dokumen sesuai batas kewenangannya.

Pendaftaran akun secara mandiri tidak tersedia. Penambahan akun dilakukan oleh pengelola yang berwenang.

### 2. Dashboard

Dashboard menyediakan ringkasan kondisi arsip digital dan aktivitas keamanan dalam satu halaman.

Informasi yang ditampilkan meliputi:

- Total Files: jumlah arsip digital yang tercatat.
- Integrity Verified: jumlah dokumen yang telah terverifikasi terhadap hash referensi.
- Document Formats: jumlah jenis format dokumen yang tercatat.
- Detected Anomalies: jumlah anomali berdasarkan hasil pemindaian log jaringan terakhir.
- Notifications: riwayat aktivitas dan pemberitahuan keamanan.
- Jumlah dokumen yang dapat diakses oleh pengguna berdasarkan hak aksesnya.

Statistik utama ditampilkan dalam bentuk agregat seluruh pengguna, sedangkan akses terhadap isi dan detail dokumen tetap dibatasi berdasarkan kewenangan masing-masing pengguna.

### 3. Digital Archive & Integrity

Menu ini digunakan untuk mengunggah, memeriksa, mengklasifikasikan, dan menyimpan dokumen digital.

Fitur yang tersedia meliputi:

- Unggah dokumen dalam 12 format yang didukung.
- Pemeriksaan dasar terhadap format dan struktur dokumen.
- Pemindaian antivirus menggunakan ClamAV.
- Perhitungan hash SHA-256.
- Registrasi hash referensi dokumen.
- Pembandingan hash dokumen dengan referensi yang tersimpan.
- Identifikasi perubahan isi dokumen.
- Identifikasi dokumen dengan isi identik tetapi nama berbeda.
- Klasifikasi dokumen berdasarkan kategori dan tingkat kerahasiaan.
- Penyimpanan dokumen melalui Supabase Private Storage.
- Pencatatan hasil pemeriksaan ke dalam riwayat audit.

Registrasi dokumen ditahan apabila layanan antivirus tidak tersedia atau hasil pemeriksaan keamanan tidak memenuhi ketentuan aplikasi.

Dokumen yang telah terdaftar tidak perlu diregistrasikan kembali apabila isinya identik dengan referensi yang tersimpan.

### 4. Document Analytics

Menu Document Analytics menyediakan analisis dan visualisasi terhadap arsip digital yang dapat diakses oleh pengguna.

Fitur yang tersedia meliputi:

- Ringkasan jumlah dokumen.
- Statistik status integritas dokumen.
- Distribusi kategori dokumen.
- Distribusi format dokumen.
- Distribusi tingkat kerahasiaan.
- Analisis aktivitas pemeriksaan dokumen.
- Filter dan pencarian dokumen.
- Document Library untuk menampilkan koleksi arsip digital.

Informasi yang ditampilkan disesuaikan dengan hak akses pengguna. Security Analyst tidak dapat mengakses detail dokumen yang diklasifikasikan sebagai Rahasia.

### 5. Network Log Forensics

Menu Network Log Forensics digunakan untuk menganalisis aktivitas log jaringan dan mengidentifikasi indikasi aktivitas yang tidak biasa.

Aplikasi menyediakan dua sumber data:

- Data simulasi atau sintetis.
- Data log yang diunggah oleh pengguna dalam format CSV atau Excel.

Deteksi anomali dilakukan menggunakan algoritma Isolation Forest yang dikombinasikan dengan indikator aturan keamanan.

Indikator yang digunakan meliputi:

- Aktivitas di luar jam operasional.
- Penggunaan alamat IP yang tidak biasa.
- Percobaan login gagal secara berulang.

Fitur yang tersedia meliputi:

- Visualisasi aktivitas log jaringan.
- Deteksi dan penilaian anomali.
- Penjelasan indikator yang berkaitan dengan anomali.
- Pengelompokan prioritas pemeriksaan.
- Rekomendasi tindak lanjut.
- Filter dan pencarian aktivitas log.
- Audit trail hasil analisis.
- Ekspor hasil analisis dalam format CSV.
- Pemeriksaan SHA-256 terhadap hasil ekspor.
- Integrasi notifikasi dengan Dashboard.
- Penyimpanan riwayat pemindaian pada database.

Evaluasi model pada data simulasi mencakup:

- True Positive (TP).
- True Negative (TN).
- False Positive (FP).
- False Negative (FN).
- Precision.
- Recall.
- F1-Score.

Hasil deteksi merupakan indikasi awal untuk pemeriksaan lebih lanjut, bukan bukti langsung terjadinya serangan atau kebocoran data.

### 6. Audit & Keamanan

Menu Audit & Keamanan digunakan untuk meninjau riwayat aktivitas yang tercatat dalam aplikasi.

Informasi yang tersedia mencakup aktivitas seperti:

- Pengelolaan dan registrasi dokumen.
- Pemeriksaan integritas dokumen.
- Hasil pemeriksaan keamanan.
- Pemindaian log jaringan.
- Aktivitas pencadangan data.
- Informasi pengguna yang berkaitan dengan aktivitas tersebut, sesuai kewenangan akses.

Riwayat aktivitas disimpan secara permanen pada database Supabase sehingga tidak hanya bergantung pada sesi aplikasi.

Informasi audit yang bersifat terbatas hanya dapat diakses oleh pengguna yang memiliki kewenangan sesuai ketentuan aplikasi.

### 7. Settings dan Backup & Recovery

Menu Settings hanya tersedia bagi Security Administrator.

Fitur Backup & Recovery digunakan untuk mendukung pencadangan metadata dan riwayat aktivitas yang tersimpan pada database.

Mekanisme keamanan backup meliputi:

- Enkripsi AES-256-GCM.
- Pembentukan kunci enkripsi menggunakan Scrypt.
- Perlindungan backup menggunakan passphrase.
- Pengunduhan file backup dalam format .asab.
- Verifikasi file backup menggunakan passphrase yang sesuai.
- Pencatatan aktivitas backup pada riwayat audit.

Fitur recovery pada versi prototype ini masih terbatas pada pembukaan dan verifikasi isi backup. Pemulihan database secara langsung belum diimplementasikan sebagai proses otomatis.

## Hak Akses Pengguna

| Fitur | Administrator | Security Analyst |
|---|---|---|
| Login dan Logout | Ya | Ya |
| Dashboard | Ya | Ya |
| Unggah dokumen | Ya | Ya |
| Pemeriksaan antivirus | Ya | Ya |
| Registrasi hash | Ya | Ya |
| Pemeriksaan integritas | Ya | Ya |
| Dokumen Publik | Ya | Ya |
| Dokumen Internal | Ya | Ya |
| Dokumen Rahasia | Ya | Tidak |
| Document Analytics | Ya | Ya, sesuai hak akses |
| Document Library | Ya | Ya, sesuai hak akses |
| Network Log Forensics | Ya | Ya |
| Audit & Keamanan | Ya | Ya, dengan pembatasan |
| Detail audit terbatas | Ya | Tidak |
| Settings | Ya | Tidak |
| Backup & Recovery | Ya | Tidak |

## Klasifikasi Kerahasiaan Dokumen

| Tingkat | Keterangan |
|---|---|
| Publik | Dokumen yang dapat diakses oleh Administrator dan Security Analyst yang telah terautentikasi. |
| Internal | Dokumen untuk kebutuhan internal organisasi yang dapat diakses oleh pengguna berwenang. |
| Rahasia | Dokumen dengan tingkat kerahasiaan lebih tinggi yang hanya dapat diakses oleh Security Administrator. |

Klasifikasi Publik dalam aplikasi tidak berarti dokumen dapat diakses secara bebas melalui internet. Pengguna tetap harus melalui proses autentikasi.

## Teknologi yang Digunakan

| Teknologi | Kegunaan |
|---|---|
| Python | Bahasa pemrograman utama |
| Streamlit | Pengembangan antarmuka aplikasi berbasis web |
| Pandas | Pengolahan dan analisis data |
| NumPy | Komputasi numerik |
| Plotly | Visualisasi data interaktif |
| Scikit-learn | Implementasi Isolation Forest dan evaluasi model |
| Supabase | Layanan database dan penyimpanan dokumen |
| PostgreSQL | Penyimpanan data relasional |
| Supabase Private Storage | Penyimpanan file dokumen |
| SHA-256 (hashlib) | Pemeriksaan integritas dokumen |
| ClamAV | Pemindaian antivirus |
| Cryptography | Enkripsi dan verifikasi backup |
| Pytest | Pengujian otomatis |
| GitHub | Pengelolaan versi source code |
| Streamlit Community Cloud | Deployment aplikasi |

## Arsitektur Sistem

```mermaid
flowchart TD
    A[Security Administrator] --> C[Streamlit Application]
    B[Security Analyst] --> C

    C --> D[Authentication and Access Control]
    D --> E[Dashboard]
    D --> F[Digital Archive and Integrity]
    D --> G[Document Analytics]
    D --> H[Network Log Forensics]
    D --> I[Audit and Security]
    D --> J[Settings and Backup]

    F --> K[ClamAV Antivirus]
    F --> L[SHA-256 Verification]
    H --> M[Isolation Forest]
    J --> N[AES-256-GCM Encryption]

    E --> O[Supabase Database]
    F --> O
    G --> O
    H --> O
    I --> O
    J --> O

    F --> P[Supabase Private Storage]
```

Aplikasi menggunakan Streamlit sebagai antarmuka utama, Python sebagai pemroses logika aplikasi, serta Supabase sebagai layanan penyimpanan data permanen.

Kredensial database dikelola pada sisi server dan tidak disertakan dalam repository GitHub.

## Struktur Proyek

```text
Agribusiness-Secure-Archive/
├── assets/
│   ├── icons/
│   └── images/
├── database/
│   ├── archive_repository.py
│   ├── persistence.py
│   └── supabase_client.py
├── Panduan dan Uji Coba Prototipe/
│   ├── Contoh_Log_Simulasi_Uji_Coba.csv
│   ├── Panduan Pengujian dan Uji Coba Prototipe.docx
│   └── database/
│       └── 20261227_referential_integrity.sql
├── modules/
│   ├── archive/
│   │   ├── backup.py
│   │   ├── hashing.py
│   │   ├── identifiers.py
│   │   ├── malware.py
│   │   └── service.py
│   └── network/
│       ├── __init__.py
│       └── network_forensics.py
├── tests/
├── utils/
│   ├── auth.py
│   ├── notifications.py
│   ├── state.py
│   └── ui_icons.py
├── views/
│   ├── archive_page.py
│   ├── audit_page.py
│   ├── backup_page.py
│   ├── document_page.py
│   └── network_page.py
├── .gitignore
├── app.py
├── LICENSE
├── packages.txt
├── README.md
├── requirements.txt
├── requirements-dev.txt
├── supabase_setup.sql
└── supabase_migrasi_database&private_storage.sql
```

Struktur tersebut menerapkan pendekatan modular dengan memisahkan antarmuka pengguna, logika pemrosesan, pengelolaan database, fungsi pendukung, aset visual, dan pengujian.

Pohon direktori menampilkan komponen utama dan tidak mencantumkan seluruh file pendukung.

## Instalasi dan Penggunaan Secara Lokal

### 1. Clone Repository

```bash
git clone https://github.com/Alyciaaa11/audit-keamanan-arsip-pendawa-cangkringan.git
cd audit-keamanan-arsip-pendawa-cangkringan
```

Akses repository private memerlukan izin dari pengelola repository.

### 2. Membuat Virtual Environment

Gunakan versi Python yang kompatibel dengan dependensi aplikasi.

```bash
python -m venv .venv
```

Aktifkan virtual environment.

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

macOS/Linux:

```bash
source .venv/bin/activate
```

### 3. Instalasi Dependensi

```bash
python -m pip install -r requirements.txt
```

### 4. Konfigurasi Supabase

Supabase diperlukan untuk menjalankan fungsi penyimpanan permanen dan pengelolaan data aplikasi.

Untuk instalasi baru:

1. Siapkan project Supabase.
2. Tinjau dan jalankan skrip SQL yang sesuai dengan kebutuhan instalasi atau migrasi database.
3. Siapkan tabel dan private storage yang diperlukan.
4. Siapkan konfigurasi autentikasi dan akun pengguna yang berwenang.
5. Masukkan kredensial melalui Streamlit Secrets atau environment variable.

Untuk database yang sudah digunakan, jangan menjalankan ulang skrip instalasi atau migrasi tanpa memeriksa struktur database dan membuat backup terlebih dahulu.

Buat file lokal:

```text
.streamlit/secrets.toml
```

Contoh konfigurasi dasar koneksi database:

```toml
SUPABASE_URL = "https://YOUR_PROJECT.supabase.co"
SUPABASE_SERVICE_ROLE_KEY = "YOUR_SERVER_SIDE_SERVICE_ROLE_KEY"
```

Contoh tersebut hanya menunjukkan konfigurasi dasar koneksi Supabase. Konfigurasi tambahan terkait autentikasi dan pengelolaan aplikasi harus disesuaikan dengan source code serta lingkungan deployment yang digunakan.

File secrets tidak disertakan dalam repository karena mengandung informasi rahasia.

Service-role key hanya boleh digunakan pada sisi server oleh pengelola yang berwenang.

### 5. Konfigurasi ClamAV

ClamAV diperlukan untuk menjalankan fitur pemeriksaan antivirus.

Pada Windows, instal ClamAV dan siapkan database signature antivirus menggunakan FreshClam.

Contoh konfigurasi PowerShell:

```powershell
$env:CLAMSCAN_PATH = "D:\Program Files\ClamAV\clamscan.exe"
$env:CLAMAV_DATABASE = "D:\ClamAV-Data"
```

Sesuaikan lokasi tersebut dengan direktori instalasi pada komputer masing-masing.

Pada lingkungan Linux Streamlit Community Cloud, dependensi sistem ClamAV didefinisikan melalui file `packages.txt`.

Aplikasi mendukung inisialisasi database signature antivirus secara otomatis pada lingkungan Linux. Ketersediaan layanan tetap bergantung pada lingkungan server dan keberhasilan pengunduhan signature.

### 6. Menjalankan Aplikasi

```bash
python -m streamlit run app.py
```

Setelah aplikasi terbuka, masuk menggunakan akun yang diberikan oleh pengelola.

## Deployment

Aplikasi dirancang untuk dijalankan melalui Streamlit Community Cloud dengan GitHub sebagai repository source code dan Supabase sebagai layanan database serta penyimpanan dokumen.

Tahapan deployment meliputi:

1. Menyiapkan repository GitHub yang bersih dari data sensitif.
2. Memastikan seluruh dependensi Python tersedia pada requirements.txt.
3. Memastikan dependensi sistem tersedia pada packages.txt.
4. Menghubungkan repository dengan Streamlit Community Cloud.
5. Menentukan app.py sebagai entry point aplikasi.
6. Memasukkan konfigurasi rahasia melalui Streamlit Secrets.
7. Menjalankan aplikasi dan memeriksa koneksi database.
8. Melakukan pengujian fungsi Administrator dan Security Analyst.

Kredensial, password pengguna, dataset asli mitra, dokumen rahasia, dan file backup tidak boleh disertakan dalam repository.

## Pengujian Aplikasi

Pengujian dilakukan menggunakan metode automated testing dan pengujian fungsional secara manual.

### Automated Testing

Instal dependensi pengembangan:

```bash
python -m pip install -r requirements-dev.txt
```

Jalankan pengujian:

```bash
python -m pytest -q tests
```

Cakupan pengujian meliputi:

- Pemeriksaan SHA-256.
- Validasi dokumen.
- Pemeriksaan keamanan dokumen.
- Pengelolaan antivirus.
- Pembatasan akses dan autentikasi.
- Navigasi aplikasi.
- Pemrosesan dan deteksi anomali log jaringan.
- Filter dan notifikasi.
- Enkripsi serta verifikasi backup.
- Fungsi pendukung aplikasi.

Hasil regression testing terakhir pada lingkungan pengembangan lokal sebelum restrukturisasi akhir repository:

| Keterangan | Hasil |
|---|---:|
| Total pengujian | 61 |
| Pengujian berhasil | 61 |
| Pengujian gagal | 0 |
| Tingkat keberhasilan | 100% |

Hasil tersebut menunjukkan bahwa seluruh skenario pengujian otomatis pada versi yang diuji berhasil dijalankan.

Beberapa pengujian lama masih memerlukan dataset lokal yang tidak disertakan dalam repository. Pengujian pada paket deployment bersih perlu dilakukan kembali dengan memperhatikan dependensi data tersebut.

Keberhasilan automated testing tidak berarti aplikasi telah terbukti bebas dari seluruh kerentanan keamanan.

### Pengujian Manual

Pengujian manual dilakukan untuk meninjau fungsi aplikasi dari sisi Security Administrator dan Security Analyst.

Skenario pengujian meliputi:

- Login menggunakan akun yang valid.
- Penolakan login menggunakan kredensial yang tidak sesuai.
- Pemeriksaan dokumen normal.
- Pemeriksaan perubahan isi dokumen.
- Pemeriksaan dokumen dengan isi identik dan nama berbeda.
- Penanganan kondisi antivirus tidak tersedia.
- Pembatasan akses dokumen Rahasia.
- Penggunaan Document Analytics.
- Pemindaian log jaringan.
- Pemeriksaan riwayat audit dan notifikasi.
- Pembuatan dan verifikasi backup terenkripsi.

Panduan lengkap pengujian tersedia pada folder docs.


## Keamanan dan Perlindungan Data

Prinsip keamanan yang diterapkan dalam pengembangan aplikasi meliputi:

- Autentikasi pengguna.
- Pembatasan akses berdasarkan peran.
- Pembatasan akses berdasarkan tingkat kerahasiaan dokumen.
- Pemeriksaan integritas menggunakan SHA-256.
- Pemindaian antivirus sebelum registrasi dokumen.
- Penyimpanan dokumen melalui private storage.
- Pencatatan aktivitas keamanan secara permanen.
- Enkripsi backup.
- Pemisahan kredensial dari source code.

Aplikasi menggunakan kredensial Supabase pada sisi server. Oleh karena itu, pengendalian akses pada lapisan aplikasi merupakan bagian penting dari mekanisme perlindungan data.

Pengguna wajib menjaga kerahasiaan akun, password, kredensial database, dan passphrase backup.


## Batasan dan Interpretasi Keamanan

Agribusiness Secure Archive dikembangkan sebagai prototype akademik. Aplikasi belum dimaksudkan sebagai pengganti sistem keamanan informasi berskala enterprise.

Beberapa batasan yang perlu diperhatikan:

1. SHA-256 digunakan untuk memeriksa kesesuaian isi dokumen terhadap hash referensi yang dipercaya. Hash yang cocok tidak membuktikan identitas pembuat dokumen maupun keaslian sumber dokumen.

2. Validasi format dan struktur dokumen merupakan pemeriksaan awal, bukan jaminan bahwa seluruh isi dokumen benar atau aman.

3. ClamAV membantu mendeteksi malware berdasarkan kemampuan mesin pemindai dan database signature yang tersedia. Hasil pemindaian bersih tidak menjamin dokumen sepenuhnya bebas dari malware.

4. Network Log Forensics tidak melakukan pemantauan jaringan secara langsung atau real-time. Analisis dilakukan terhadap data simulasi atau log yang diunggah oleh pengguna.

5. Hasil Isolation Forest dan indikator aturan merupakan indikasi awal aktivitas yang tidak biasa, bukan bukti pasti terjadinya serangan atau kebocoran data.

6. Evaluasi Precision, Recall, dan F1-Score pada data simulasi bersifat in-sample. Hasil tersebut belum membuktikan kemampuan generalisasi model terhadap aktivitas jaringan nyata.

7. Riwayat audit tersimpan pada database, tetapi belum dirancang sebagai sistem audit yang sepenuhnya tidak dapat dimodifikasi oleh pengelola database.

8. Backup terenkripsi mencakup data yang didukung oleh mekanisme ekspor aplikasi. Backup tersebut bukan salinan menyeluruh seluruh file pada Supabase Storage.

9. Fitur recovery masih terbatas pada verifikasi backup. Pemulihan database secara otomatis belum diimplementasikan.

10. Ketersediaan aplikasi bergantung pada layanan Streamlit Community Cloud, Supabase, koneksi internet, serta sumber daya server.

11. Aplikasi belum menjalani penetration testing atau audit keamanan independen secara menyeluruh.

12. Pengujian deployment versi terbaru perlu dilakukan sebelum aplikasi digunakan untuk mengelola dokumen operasional mitra.


## Dataset dan Privasi

Dataset asli mitra, dokumen internal, informasi pengguna, dan file kerja lokal tidak disertakan dalam repository.

Data yang digunakan untuk demonstrasi dan pengujian publik merupakan data dummy atau sintetis yang tidak merepresentasikan informasi rahasia mitra.

Dokumen operasional hanya boleh diunggah oleh pengguna yang memiliki kewenangan dan persetujuan sesuai kebijakan organisasi.


## Tim Pengembang

Program: Sains Data (Studi Independen / Final Project Berdampak)

Anggota Tim:

- Audy Alycia (24031554179)
- Rizqi Wahyu Gusniadi (24031554203)

## Mitra

CV. Pendawa Kencana Multi Farm
Cangkringan, Sleman, Daerah Istimewa Yogyakarta.

---

Agribusiness Secure Archive

Prototype sistem pengamanan arsip digital dan analitik forensik untuk mendukung pengelolaan informasi mitra secara lebih terstruktur dan bertanggung jawab.
