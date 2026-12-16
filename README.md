# Laporan Praktikum Modul 6 (Pertemuan Ke-12 – Lab 7)
## Implementasi DevSecOps: Pemindaian Kerentanan Container Image (Trivy), SAST (Semgrep & Trivy FS), dan Deteksi Kebocoran Kredensial (Gitleaks) sebagai Security Gate

---

## 1. Identitas Praktikan & Repositori Audit

| Komponen | Keterangan |
| :--- | :--- |
| **Nama Lengkap & NIM Praktikan** | Gede Troy Wiswama Bhareswara (`42430052`) |
| **Mata Kuliah & Kode** | DevOps (`MK40`) – Program Studi S1 Teknologi Informasi, Universitas Pendidikan Nasional (UNDIKNAS) |
| **Modul / Pertemuan** | Modul Praktikum 6 (Praktikum Lab 7 – Pertemuan Ke-12, Sub-CPMK721) |
| **Tautan Repositori GitHub DevSecOps** | https://github.com/troybhareswara/campus-event-gateway |
| **Studi Kasus Aplikasi** | `campus-event-gateway` (RESTful API FastAPI Python 3.12 untuk pendaftaran seminar kampus) |
| **Daftar Instrumen Security Gate** | **Gitleaks v8** (*Secret Detection* + Custom Rule `.gitleaks.toml`), **Aqua Security Trivy v0.36.0** (`Trivy FS` & `Trivy Image`), dan **Semgrep SAST** (*Python Static Application Security Testing*) |

### Ringkasan Tiga Gerbang Keamanan Otomatis (`.github/workflows/devsecops.yml`)
1. **Gate 1 – Secret Detection (`Gitleaks`):** Memindai seluruh riwayat commit (`fetch-depth: 0`) menggunakan aturan bawaan vendor sekaligus aturan kustom `.gitleaks.toml` (`undiknas-internal-api-key`). Menggagalkan pipeline (`exit code 1`) jika ditemukan kebocoran kredensial.
2. **Gate 2 – SAST & Misconfig Scan (`Trivy FS` + `Semgrep SAST`):** Mengaudit dependensi `requirements.txt`, konfigurasi `Dockerfile`, serta menganalisis celah keamanan kode sumber Python (seperti *shell command injection*) dengan `exit-code: '1'` dan `--error`.
3. **Gate 3 – Container Image CVE Gate (`Trivy Image`):** Membangun image kontainer dan memindai seluruh layer sistem operasi serta pustaka Python dengan filter tingkat keparahan `HIGH,CRITICAL` (`exit-code: '1'`), sekaligus mengekspor laporan audit format **JSON** dan **SARIF** dengan kondisi `if: always()` (tanpa `continue-on-error: true`).

---

## 2. Analisis Konseptual DevSecOps & Troubleshooting

### 2.1 Konsep Shift-Left Security
**Shift-Left Security** adalah paradigma DevSecOps yang memindahkan proses verifikasi keamanan dari ujung siklus rilis (*right side*: sebelum atau sesudah rilis produksi) ke tahap paling awal pengembangan (*left side*: saat penulisan kode lokal, *commit*, *Pull Request*, dan *build container image*).

Keuntungan mendeteksi kerentanan CVE dan kebocoran token pada tahap **Pull Request** dibandingkan saat aplikasi sudah berjalan di **server produksi**:
1. **Biaya Remediasi Jauh Lebih Rendah:** Memperbaiki *hardcoded secret*, *shell injection*, atau *base image* usang saat PR hanya memerlukan hitungan menit oleh pengembang yang masih memahami konteks kodenya. Jika baru ditemukan di produksi, penanganannya memerlukan *incident response*, rotasi kredensial darurat, audit akses, *downtime/rollback*, hingga potensi kerugian finansial dan reputasi.
2. **Mencegah Eksposur ke Publik & Container Registry:** Security Gate dengan `exit-code: '1'` memastikan kode yang bocor kredensialnya atau image yang memiliki CVE `HIGH/CRITICAL` langsung ditolak sebelum sempat di-*merge* ke `main` maupun dipublikasikan ke *Container Registry*.
3. **Umpan Balik Otomatis, Cepat, dan Konsisten:** Setiap PR diaudit secara otomatis dalam waktu < 1 menit tanpa bergantung pada inspeksi manual yang rawan terlewat (*human error*), sekaligus menghasilkan jejak audit kepatuhan terstruktur (JSON & SARIF).

---

### 2.2 Analisis Klasifikasi CVSS (`HIGH` vs. `CRITICAL`), Mitigasi Base Image, & Perbedaan `trivy fs` vs `trivy image`

#### A. Klasifikasi CVSS v3.1 (`HIGH` vs. `CRITICAL`)
Trivy mengklasifikasikan kerentanan berdasarkan skor **CVSS v3.1 (Common Vulnerability Scoring System)**:
* **HIGH (Skor 7.0 – 8.9):** Kerentanan berdampak serius yang dapat dieksploitasi untuk menyebabkan *Denial of Service (DoS)*, *Privilege Escalation*, *Information Disclosure*, atau *SSRF*, meskipun sering kali memerlukan kondisi tertentu atau interaksi terbatas.
* **CRITICAL (Skor 9.0 – 10.0):** Kerentanan paling berbahaya yang umumnya dapat dieksploitasi dari jarak jauh tanpa autentikasi (*unauthenticated remote exploitation*), berpotensi menyebabkan pengambilalihan penuh sistem (*Remote Code Execution / RCE*) atau kebocoran data masif.

Karena kedua level tersebut berisiko tinggi terhadap integritas sistem produksi, pipeline menerapkan kebijakan ketat **`severity: 'HIGH,CRITICAL'`** dengan **`exit-code: '1'`**.

#### B. Ringkasan Temuan CVE pada `python:3.8.5-buster` & Efek Mitigasi ke `python:3.12-slim`
1. **Kondisi Rentan (`python:3.8.5-buster`):**
   * Base image `python:3.8.5-buster` menggunakan **Debian 10.5 (Buster)** yang berstatus **End-of-Life (EOL)** sehingga tidak lagi menerima *security updates* resmi dari maintainer distribusi.
   * Image ini membawa sekitar **430 paket OS** (*attack surface* besar), memicu temuan panjang CVE berstatus `HIGH` dan `CRITICAL` pada komponen inti seperti `glibc`/`libc6`, `openssl`, `zlib`, `curl`, `libexpat`, serta paket Python `starlette 0.38.6` (`CVE-2024-47874` DoS multipart/form-data, `CVE-2026-48818` SSRF/NTLM credential theft, dan `CVE-2026-54283` DoS form limit bypass).
   * Gate 3 otomatis memutus pipeline (`exit code 1`) dan tetap mengunggah bukti `trivy-image-report.json` & `.sarif`.
2. **Kondisi Awal & Hardening (`python:3.12-slim`):**
   * Saat pemindaian lokal awal pada `python:3.12-slim` (Debian 13.8, hanya **87 paket OS** — berkurang ~80% dibanding Buster), Trivy sempat mendeteksi 9 CVE `HIGH` pada paket OS yang sudah tersedia *patch*-nya (`libc-bin`/`libc6` `CVE-2026-136270`, `openssl`/`libssl3t64`/`openssl-provider-legacy` `CVE-2026-107494` & `CVE-2026-124709`, `libzstd1` `CVE-2026-124851`) serta 3 CVE `HIGH` pada `starlette 0.38.6`.
   * **Proses Mitigasi:** Bermigrasi ke *base image* modern minimalis `python:3.12-slim`, menambahkan pembaruan keamanan paket OS (`apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*`), menaikkan dependensi `fastapi` & `starlette>=1.3.1` (terpasang `fastapi 0.168.1` dan `starlette 1.10.0`), serta menjalankan proses dengan akun *non-root* (`USER appuser`). Hasilnya seluruh kerentanan `HIGH/CRITICAL` turun menjadi **0 (Clean)** dan ketiga Security Gate kembali **HIJAU**.

#### C. Perbedaan Objek yang Diperiksa oleh `trivy fs` dan `trivy image` (Tahap 1)
* **`trivy fs` (Filesystem Scan):** Memindai berkas mentah di dalam direktori repositori (*source code* sebelum *build*), yaitu daftar dependensi aplikasi (`requirements.txt`), berkas konfigurasi *Infrastructure as Code* / `Dockerfile` (miskonfigurasi seperti menjalankan kontainer sebagai `root` atau instruksi tidak aman), dan potensi kebocoran rahasia di berkas proyek.
* **`trivy image` (Container Image Scan):** Membongkar dan memindai seluruh *layer* pada *container image* hasil `docker build`, termasuk seluruh paket sistem operasi (`dpkg`/`apt`/`apk` dari *base image* Linux) serta seluruh dependensi pustaka aplikasi beserta *transitive dependencies* yang benar-benar terpasang di dalam lingkungan kontainer.

---

### 2.3 Jawaban 3 Kasus Troubleshooting Konfigurasi DevSecOps Pipeline (Tahap 4)

#### 1. Kegagalan Gitleaks Mendeteksi Secret pada Commit Sebelumnya dalam Satu PR (`fetch-depth: 0`)
Secara bawaan, `actions/checkout@v4` menggunakan **`fetch-depth: 1`** (*shallow clone*), yang hanya mengunduh 1 *commit* paling akhir (HEAD) tanpa riwayat *commit* sebelumnya. Apabila seorang pengembang tidak sengaja meng-*commit* API key pada commit ke-1 lalu menghapus baris kunci tersebut pada commit ke-2 di dalam Pull Request yang sama, kode pada HEAD memang tampak bersih, **tetapi kredensial tersebut masih tersimpan permanen di dalam riwayat objek `.git`**. Akibatnya, Gitleaks akan melewatkan kebocoran tersebut. Dengan menetapkan **`fetch-depth: 0`**, seluruh riwayat *commit* ditarik secara utuh sehingga Gitleaks dapat mengaudit setiap selisih (*git diff*) historis dan tetap memblokir PR yang pernah membocorkan kredensial.

#### 2. Hilangnya Laporan Audit JSON/SARIF Saat Scan Gagal (`if: always()`)
Secara bawaan, setiap langkah (*step*) dalam sebuah job GitHub Actions berjalan dengan kondisi implisit **`if: success()`**. Ketika langkah pemindaian Trivy menemukan kerentanan `HIGH/CRITICAL` dan mengembalikan **`exit-code: '1'`**, runner akan langsung menandai job tersebut gagal dan **melewati (*skip*) seluruh langkah berikutnya**. Tanpa kondisi **`if: always()`**, langkah ekspor SARIF, `github/codeql-action/upload-sarif`, dan `actions/upload-artifact` tidak akan dieksekusi—padahal justru saat pemindaian gagallah laporan JSON/SARIF paling dibutuhkan sebagai bukti audit dan panduan remediasi. Dengan `if: always()`, artefak tetap terunggah **tanpa** mengubah status kegagalan job (tidak perlu memakai `continue-on-error: true`).

#### 3. Pencegahan Bypass Manual oleh Pengembang (GitHub Branch Protection Rules / Rulesets)
Untuk mencegah pengembang menekan tombol *Merge* secara paksa ketika salah satu gerbang keamanan berstatus merah, repositori ini dikunci melalui **GitHub Repository Rulesets** (*Settings → Rules → Rulesets*, bernama `protect-main-devsecops`) dengan konfigurasi:
* **Enforcement status:** `Active`
* **Target branches:** `Include default branch` (`main`)
* **Bypass list:** **Kosong (*Bypass list is empty*)** agar tidak ada peran maupun administrator yang dapat melewati aturan secara manual.
* **Rules aktif:**
  * *Restrict deletions* dan *Block force pushes*
  * *Require a pull request before merging*
  * *Require status checks to pass* dengan mewajibkan ketiga check:
    1. `Gate 1 - Secret Detection (Gitleaks)`
    2. `Gate 2 - SAST & Misconfig Scan (Trivy FS + Semgrep)`
    3. `Gate 3 - Container Image CVE Gate (Trivy)`
* Selain itu, seluruh konfigurasi workflow **tidak menggunakan** `continue-on-error: true`.

> **Catatan Temuan Teknis Selama Praktikum:**
> 1. Tag lama `aquasecurity/trivy-action@0.28.0` telah ditarik oleh Aqua Security pasca insiden *supply-chain* Maret 2026 sehingga workflow diperbarui ke rilis aman **`aquasecurity/trivy-action@v0.36.0`**.
> 2. Pada Gitleaks v8 terbaru, string dokumentasi AWS `AKIAIOSFODNN7EXAMPLE` masuk ke *default allowlist* (kata `EXAMPLE`), sehingga simulasi Skenario Uji A menggunakan mock AWS Access Key tiruan berformat Base32 valid (`AKIAIOSFODNN7X4K****`, disamarkan di laporan agar tidak memicu deteksi ulang) untuk memicu aturan bawaan `aws-access-token` secara akurat.

---

## 3. Bukti Screenshot & Logbook Pengujian (`SC-01` s.d. `SC-05`)

### Tabel Logbook Verifikasi Security Gate

| Kode Uji | Skenario Pengujian | Bukti Screenshot | Indikator Verifikasi | Status |
| :---: | :--- | :--- | :--- | :---: |
| **SEC-01** | Pemindaian Lokal Gitleaks & Trivy Image `v1.0.0` | `sc01-tahap1-local-trivy-gitleaks.png` | `0` secret bocor (`no leaks found`) & `0` CVE `HIGH/CRITICAL` pada image produksi `campus-event-gateway:v1.0.0` | **PASS** |
| **SEC-02** | Simulasi Injeksi Mock Secret (AWS Key tiruan di `test/mock-secret-leak`) | `sc02-tahap3-gitleaks-blocked.png` | Gate 1 Gitleaks otomatis **FAILED** (`exit code 1`, `leaks found: 1`, rule `aws-access-token`) & blokir PR #1, lalu hijau setelah remediasi | **PASS** |
| **SEC-03** | Simulasi Base Image Rentan (`python:3.8.5-buster` di `test/vulnerable-base-image`) | `sc03-tahap3-trivy-cve-aborted.png` | Gate 3 Trivy otomatis **ABORTED** (`exit code 1`) mendeteksi Debian 10.5 EOL + laporan JSON & SARIF tetap terunggah | **PASS** |
| **SEC-04** | Remediasi Base Image (`python:3.12-slim`) & Ekspor Laporan SARIF/JSON | `sc04-tahap3-remediated-passed.png` | Seluruh 3 Security Gate kembali **HIJAU (Passed)** & 3 artefak (`gitleaks-results.sarif`, `trivy-fs-audit-report`, `trivy-image-audit-artifacts`) terunggah | **PASS** |
| **SEC-05** | Studi Kasus Mandiri: Custom Rule `.gitleaks.toml` (`UNDIKNAS-SEC-*`) & Semgrep SAST (`shell=True`) | `sc05-tahap5-mandiri-custom-rules.png` | Token kustom `UNDIKNAS-SEC-9876543210******` diblokir oleh rule `undiknas-internal-api-key` (Gate 1 merah) & *shell injection* diblokir oleh Semgrep SAST (Gate 2 merah) pada PR #3 | **PASS** |

---

### Lampiran Bukti Tangkapan Layar

#### SC-01 – Pemindaian Lokal Gitleaks & Trivy Image `v1.0.0`
Hasil eksekusi lokal `gitleaks detect` menunjukkan `no leaks found` dan tabel ringkasan `trivy image` untuk `campus-event-gateway:v1.0.0` menunjukkan `0` kerentanan `HIGH/CRITICAL` pada seluruh paket OS Debian 13.8 maupun paket Python.

![SC-01 Pemindaian Lokal Gitleaks & Trivy Image](docs/screenshots/sc01-tahap1-local-trivy-gitleaks.png)

---

#### SC-02 – Pemblokiran Mock Secret oleh Gate 1 Gitleaks (`test/mock-secret-leak`)
Log kegagalan Gate 1 (Gitleaks) pada Pull Request #1 mendeteksi kebocoran kunci tiruan pada `app/main.py` baris 39 (`aws-access-token`, `leaks found: 1`) dan menggagalkan workflow secara otomatis sebelum dilakukan remediasi.

![SC-02 Gate 1 Gitleaks Blocked](docs/screenshots/sc02-tahap3-gitleaks-blocked.png)

---

#### SC-03 – Pemutusan Pipeline oleh Gate 3 Trivy Image pada `python:3.8.5-buster`
Log Gate 3 (Trivy Image) mendeteksi sistem operasi Debian 10.5 (Buster EOL) dengan kerentanan `HIGH/CRITICAL` dan otomatis memutus pipeline (`Process completed with exit code 1`), sementara ekspor & unggah laporan SARIF/JSON tetap berjalan berkat `if: always()`.

![SC-03 Gate 3 Trivy CVE Aborted](docs/screenshots/sc03-tahap3-trivy-cve-aborted.png)

---

#### SC-04 – Remediasi Base Image ke `python:3.12-slim` & Artefak Audit Terunggah
Setelah `Dockerfile` dikembalikan ke *hardened base image* `python:3.12-slim`, seluruh 3 Security Gate kembali **HIJAU (Passed)** disertai 3 berkas artefak laporan (`gitleaks-results.sarif`, `trivy-fs-audit-report`, dan `trivy-image-audit-artifacts`).

![SC-04 Remediated Passed & Artifacts](docs/screenshots/sc04-tahap3-remediated-passed.png)

---

#### SC-05 – Latihan Mandiri: Custom Rule `.gitleaks.toml` & Semgrep SAST Memblokir PR #3
Pada cabang uji `test/mandiri-custom-rules-sast` (PR #3), **Gate 1 (Gitleaks)** memblokir token internal kampus (`UNDIKNAS-SEC-9876543210******`) berdasarkan aturan kustom `undiknas-internal-api-key` di `.gitleaks.toml`, sekaligus **Gate 2 (Trivy FS + Semgrep SAST)** memblokir kerentanan *shell command injection* (`subprocess.Popen(..., shell=True)`) sebelum kode sempat di-*merge*.

![SC-05 Latihan Mandiri Custom Rules & Semgrep SAST](docs/screenshots/sc05-tahap5-mandiri-custom-rules.png)
