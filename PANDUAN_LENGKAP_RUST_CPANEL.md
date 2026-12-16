# BUKU PANDUAN LENGKAP — RUST cPANEL

**Lightweight 100% Pure Rust Web Hosting Control Panel**  
*Panduan Instalasi, Pengoperasian, Manajemen Domain Cloudflare, Multi-Runtime, Keamanan Enterprise, dan Troubleshooting*

- **Versi Aplikasi:** `v1.0.0` (Pure Rust — Axum 0.7, Tokio, SQLite, Native PTY, Built-in FTP)
- **Pengembang:** Danu Septi Adi (`examinis-heaven`)
- **Repositori Resmi:** `https://github.com/examinis-heaven/rust-cpanel`
- **Lisensi:** GNU Affero General Public License v3.0 (AGPLv3)
- **Tanggal Edisi:** Desember 2026

---

## DAFTAR ISI

1. [Bab 1 — Pengenalan & Arsitektur Sistem](#bab-1--pengenalan--arsitektur-sistem)
2. [Bab 2 — Instalasi, Setup Awal & Auto-Boot 24/7](#bab-2--instalasi-setup-awal--auto-boot-247)
3. [Bab 3 — Keamanan, Autentikasi 2FA & Manajemen Sesi](#bab-3--keamanan-autentikasi-2fa--manajemen-sesi)
4. [Bab 4 — Dashboard, Monitoring, Terminal & Sistem](#bab-4--dashboard-monitoring-terminal--sistem)
5. [Bab 5 — Online File Manager Standalone (`/filemanager`)](#bab-5--online-file-manager-standalone-filemanager)
6. [Bab 6 — Domain, Subdomain & Cloudflare Control Center (1 API Token)](#bab-6--domain-subdomain--cloudflare-control-center-1-api-token)
7. [Bab 7 — Multi-Runtime Manager (PHP, Node.js & Rust)](#bab-7--multi-runtime-manager-php-nodejs--rust)
8. [Bab 8 — Database SQLite, Built-in FTP, Email, Apps & Backups](#bab-8--database-sqlite-built-in-ftp-email-apps--backups)
9. [Bab 9 — Referensi Port, Hardening, Troubleshooting & Export PDF](#bab-9--referensi-port-hardening-troubleshooting--export-pdf)

---

## Bab 1 — Pengenalan & Arsitektur Sistem

**Rust cPanel** adalah panel kontrol hosting web modern yang dibangun **100% menggunakan Rust murni** tanpa dependensi Python, PHP, atau runtime berat untuk inti panelnya. Antarmukanya mengadopsi gaya **Jupiter Dark** yang bersih, responsif (desktop & mobile), dan dilengkapi File Manager standalone layar penuh.

### 1.1 Keunggulan Utama
- **Sangat Ringan & Cepat:** Menggunakan RAM minimal dan menyajikan aset HTML/JS/CSS dari **RAM Pre-Compressed Cache (Brotli `br` + Gzip + `ETag` `304`)** — payload halaman utama hanya **~13.9 KB** dengan throughput teruji **163–477 req/s** bahkan pada perangkat ARM hemat daya.
- **Keamanan Level Produksi (0 CVE):** Dilengkapi autentikasi 2-Step MFA (TOTP + 8 Recovery Codes), token sesi ter-hash SHA-256, Rate Limiter (`429 Too Many Requests`), OWASP Security Headers + CSP + HSTS, serta Audit Log lengkap.
- **Cloudflare Control Center (1 API Token):** Kelola banyak domain, buat Zone Cloudflare baru, CNAME wildcard otomatis, Purge Cache, Development Mode, Always Use HTTPS, dan Under Attack Mode langsung dari panel tanpa perlu membuka Dashboard Cloudflare.
- **Built-in Pure Rust FTP Server:** Server FTP internal berbasis Tokio (`port 2121`, Passive Mode, Virtual Chroot) berjalan otomatis bersama panel.
- **Multi-Runtime Modern:** Kelola versi & `php.ini` (PHP), Node.js + PM2 + NVM, dan Rust Toolchain + Cargo — lengkap dengan pemilih versi khusus per folder project.

### 1.2 Arsitektur Jaringan & Layanan

```text
Pengunjung (Internet HTTPS)
        │
        ▼
┌────────────────────────────────────────────────────────┐
│  Cloudflare Edge Network (Universal SSL, HTTP/3, WAF)  │
│  • Always Use HTTPS + Auto HTTPS Rewrites              │
│  • Edge Cache Rule (HIT untuk website statis)          │
└───────────────────────────┬────────────────────────────┘
                            │ Encrypted Tunnel (cloudflared)
                            ▼
┌────────────────────────────────────────────────────────┐
│                 Server Linux / Ubuntu                  │
│                                                        │
│  ├── :8080  Rust cPanel (Axum + Tokio + Brotli RAM)    │
│  │     ├── /filemanager (Standalone File Manager)      │
│  │     ├── /ws/*        (Metrics, PTY Terminal, Logs)  │
│  │     └── :2121        (Built-in Pure Rust FTP)       │
│  │                                                     │
│  └── :8081  Nginx Reverse Proxy & Web Server           │
│        ├── Static Sites  (/var/www/<domain>)           │
│        ├── PHP Apps      (unix:/run/php/php8.5-fpm)    │
│        └── Node/Rust App (proxy_pass 127.0.0.1:3001+)  │
└────────────────────────────────────────────────────────┘
```

### 1.3 Struktur Modul Source Code
| File / Direktori | Fungsi Utama |
| :--- | :--- |
| `src/main.rs` | Entrypoint server, CLI `--setup`, TCP socket backlog `1024` + `TCP_NODELAY` |
| `src/config.rs` | Load/save konfigurasi panel (`data/config.json`), SMTP, dan Cloudflare |
| `src/state.rs` | Shared `AppState`, middleware keamanan OWASP + CSP, Rate Limiter `429` |
| `src/security.rs` | PBKDF2-SHA256, SHA-256 hashed sessions, TOTP 2FA, recovery codes, audit log |
| `src/ftp.rs` | Server FTP Pure Rust Tokio (`:2121`, Passive/EPSV, virtual chroot) |
| `src/system_info.rs` | Kolektor metrik CPU/RAM/Disk/Proses (`sysinfo`, CPU% ternormalisasi 0–100%) |
| `src/terminal.rs` | Native Linux PTY (`forkpty`) untuk terminal interaktif WebSocket |
| `src/routes/pages.rs` | RAM Pre-Compressed Asset Cache (Brotli + Gzip + `ETag` `304`) |
| `src/routes/auth.rs` | Login 2-Step MFA, verify 2FA, manajemen sesi aktif, ganti password |
| `src/routes/files.rs` | API File Manager, upload multi-file/folder/unzip 256 MB, ZIP download |
| `src/routes/domains.rs` | Domains, Subdomains, 1-Klik Cloudflare Onboard, Multi-Zone DNS, Purge Cache |
| `src/routes/runtimes.rs` | PHP & `php.ini` preset modern, Node.js/PM2/NVM, Rustup, Per-Project Selector |
| `src/routes/hosting.rs` | SQLite Query Manager, App Deployer, 1-Click Stack, Cron, Backups |
| `src/routes/mail_ftp.rs` | Akun FTP, Google Workspace 1-Klik DNS, MX/SPF/DKIM/DMARC, SMTP Relay |

---

## Bab 2 — Instalasi, Setup Awal & Auto-Boot 24/7

### 2.1 Kebutuhan Sistem
- **OS:** Linux (Ubuntu/Debian/Armbian/Alpine) atau Android Termux + `proot-distro` Ubuntu.
- **Compiler (saat build):** Rust & Cargo (`rustup`), `curl`, `nginx`.
- **Opsional:** `cloudflared` (untuk publikasi HTTPS tanpa IP publik/port forwarding), `php-fpm`, `nodejs`, `pm2`.

### 2.2 Kompilasi & Setup Admin Pertama Kali
```bash
# 1. Clone repositori
git clone https://github.com/examinis-heaven/rust-cpanel.git /root/rust-panel
cd /root/rust-panel

# 2. Build binary rilis (opt-level = 3, strip = true)
cargo build --release

# 3. Buat akun admin pertama (interaktif)
./target/release/rust-panel --setup

# Atau non-interaktif:
./target/release/rust-panel --setup --username admin --password PasswordKuat123 --enable-totp

# 4. Jalankan server
./target/release/rust-panel
```
Secara default panel aktif di **`http://0.0.0.0:8080`** dan server FTP internal di **`ftp://0.0.0.0:2121`**.

### 2.3 Pengoperasian di Android Termux + Ubuntu PRoot
> **Catatan Penting PRoot:** Selalu awali perintah `proot-distro login ubuntu` dengan `env PROOT_NO_SECCOMP=1` untuk mencegah crash seccomp pada beberapa kernel Android.

#### Perintah Cepat di Termux (1 Kata)
| Perintah | Fungsi |
| :--- | :--- |
| `server-up` | Menyalakan `termux-wake-lock`, SSH (`:2222`), Rust cPanel, Nginx, PHP-FPM, Next.js, dan Cloudflare Tunnel, lalu menampilkan status. |
| `server-status` | Mengecek status hidup/mati seluruh 6 service utama. |
| `server-down` | Menghentikan seluruh service server (kecuali SSH agar tetap bisa diakses). |

#### Auto-Start Otomatis Saat HP Restart (`Termux:Boot`)
1. Pastikan file `~/.termux/boot/start-all.sh` memiliki izin eksekusi (`chmod +x`). Script ini otomatis menunggu Wi-Fi tersambung (hingga 60 detik) sebelum menyalakan `cloudflared` dan seluruh service.
2. Install aplikasi pendamping **Termux:Boot** dari sumber yang **sama** dengan Termux (F-Droid atau GitHub Releases).
3. Buka aplikasi **Termux:Boot** 1 kali lalu tutup.
4. Di **Pengaturan HP → Aplikasi**, atur baterai **Termux** dan **Termux:Boot** ke **Tidak Dibatasi (Unrestricted)** dan aktifkan **Autostart**.
5. Log hasil boot tersimpan di `~/boot.log`.

#### Kontrol Jarak Jauh dari PC Windows (`start-server.ps1`)
Dari folder `c:\project\server` di PC Windows:
```powershell
.\start-server.ps1                 # Nyalakan semua service & verifikasi semua domain HTTPS
.\start-server.ps1 -Action status  # Cek status service & HTTP 200 semua domain
.\start-server.ps1 -Action down    # Matikan service (kecuali SSH)
```

---

## Bab 3 — Keamanan, Autentikasi 2FA & Manajemen Sesi

### 3.1 Alur Login 2-Step MFA
1. **Tahap 1 (Username & Password):** Sistem melakukan verifikasi *constant-time* dengan PBKDF2-SHA256 (termasuk *dummy hash* jika username tidak ditemukan untuk mencegah *username enumeration*).
   - Jika akun **tidak** mengaktifkan 2FA → langsung masuk ke Dashboard.
   - Jika akun **mengaktifkan 2FA** → sistem menerbitkan *MFA Challenge Token* sekali pakai (berlaku 5 menit) dan meminta kode 6-digit TOTP atau Recovery Code.
2. **Tahap 2 (Verifikasi 2FA):** Memvalidasi kode TOTP (dilengkapi proteksi *replay* agar 1 kode tidak bisa dipakai ulang pada jendela waktu yang sama) atau salah satu dari **8 Recovery Codes** (disimpan dalam bentuk hash SHA-256).
3. **Proteksi Re-Login:** User yang sudah memiliki sesi aktif tidak dapat mengakses form login ulang (`409 Conflict`) kecuali sudah logout.

### 3.2 Mengaktifkan 2FA & Mengelola Sesi Aktif (`#settings`)
1. Buka menu **Account Settings (`#settings`)**.
2. Pada panel **Account Security**:
   - **Ganti Password:** Memasukkan password lama & baru (minimal 8 karakter). Mengganti password otomatis **me-logout seluruh perangkat lain**.
   - **Aktifkan 2FA TOTP:** Klik **Aktifkan 2FA**, pindai/salin Base32 Secret ke aplikasi authenticator (Google Authenticator, Aegis, atau 2FA Live Code), dan **simpan 8 Recovery Codes** di tempat aman.
   - **Active Sessions:** Melihat daftar perangkat yang sedang login beserta IP asli (`CF-Connecting-IP`) dan waktu aktif terakhir. Klik **Revoke** untuk memutus satu perangkat, atau **Logout Semua Perangkat Lain**.

### 3.3 Lapisan Pertahanan Otomatis (Built-in)
- **Rate Limiter (`429 Too Many Requests`):** Maksimal **150 request / 10 detik** per IP untuk endpoint umum, dan **15 request / 60 detik** untuk endpoint login/2FA, ditambah *exponential backoff* (`30s → 120s → 300s → 900s`) saat gagal login berulang.
- **Security Headers Global:** `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy (CSP)`, dan `Strict-Transport-Security (HSTS)` otomatis aktif saat diakses via HTTPS.
- **CSRF Protection:** Seluruh request `POST`, `PUT`, `PATCH`, `DELETE` wajib menyertakan header `X-CSRF-Token` yang cocok secara *constant-time*.
- **Audit Log:** Setiap aksi penting (login, ubah password, buat domain, purge cache, ubah `php.ini`, hapus file) dicatat di tab **Settings → Audit Log**.

---

## Bab 4 — Dashboard, Monitoring, Terminal & Sistem

### 4.1 Navigasi Utama (Sidebar)
Panel menggunakan sidebar tunggal yang bisa diciutkan (*collapsible*):
- **Tools (`#tools`):** Halaman utama bergaya cPanel (grup *Files*, *Databases*, *Domains*, *Email*, *Metrics*, *Security*, *Software*, *Advanced*).
- **Online File Manager ↗ (`/filemanager`):** Membuka File Manager layar penuh di tab baru.
- **Domains & DNS (`#domains` / `#subdomains` / `#dns`):** Pengelolaan domain & Cloudflare.
- **App Installer (`#software`):** Deploy aplikasi Rust/Web, 1-Click Stack, & Cron.
- **Terminal (`#terminal`):** Shell Linux interaktif penuh di browser.
- **Account Settings (`#settings`):** Konfigurasi panel, 2FA, sesi aktif, & audit log.

### 4.2 Monitoring Real-Time & Manajemen Proses
- **Overview (`#overview`):** Menampilkan spesifikasi CPU, arsitektur, total RAM, penggunaan disk, dan uptime server.
- **Monitoring Grafik (`#monitor`):** Grafik live CPU%, RAM%, dan Network RX/TX yang mengalir lewat WebSocket (`/ws/metrics`).
- **Manajemen Proses (`#processes`):** Daftar proses aktif lengkap dengan PID, penggunaan RAM, dan **CPU% yang sudah dinormalisasi `0.0%–100.0%`** lintas seluruh core, dilengkapi tombol pencarian dan `Kill Process`.

### 4.3 Web Terminal (`#terminal`)
- Berbasis **xterm.js** yang terhubung ke native Linux PTY (`/ws/terminal`).
- Mendukung penyesuaian ukuran font, tema warna, tombol **Quick Commands** (dapat dikustomisasi di `#settings`), serta resize jendela otomatis (`fit-addon`).

### 4.4 Network, Service & Live Log Viewer (`#network`)
- Menampilkan daftar **Port Listening**, **Koneksi Aktif**, kontrol **Start / Restart / Stop** untuk service non-systemd, dan **Live Log Viewer (`tail -f`)** dengan filter teks dan auto-scroll.

### 4.5 Package Manager (`#packages`)
- Melihat, mencari, meng-upgrade, menginstall, dan menghapus paket **APT / DPKG**, **Python PIP**, dan **NPM Global** dengan output log streaming real-time.

---

## Bab 5 — Online File Manager Standalone (`/filemanager`)

Online File Manager dibuka pada route terpisah **`/filemanager`** (layar penuh `100vh`) agar tidak menumpuk sidebar.

### 5.1 Fitur Utama
- **Navigasi Cepat:** Tree folder kiri (inline expand), Breadcrumb klik-langsung, pencarian file instan, serta tombol **List View / Grid View**.
- **Pengurutan Kolom:** Klik header `NAME`, `EXTENSION`, `SIZE`, `MODIFIED`, atau `MODE` untuk mengurutkan naik/turun.
- **Aksi File Lengkap:** Buat file/folder baru, rename, copy, move, ubah permission (`chmod`), hapus (single atau multi-select), ekstrak `.zip` / `.tar.gz`, serta **Download Folder sebagai ZIP** (Pure Rust).
- **Upload 3 Mode (hingga 256 MB):**
  1. **Upload File (Multi-file)** — drag & drop langsung ke jendela.
  2. **Upload Folder** — mempertahankan struktur sub-direktori.
  3. **Upload & Auto-Unzip** — upload arsip `.zip` langsung terekstrak di lokasi tujuan.
- **Code Editor Terintegrasi:** Dilengkapi nomor baris (*line numbers*), word-wrap, dan simpan cepat `Ctrl+S`.
- **Klik Kanan (Context Menu):** Akses cepat Edit, Download, Rename, Chmod, Compress, Extract, dan Delete.

### 5.2 Daftar Shortcut Keyboard (`/filemanager`)
| Shortcut | Aksi |
| :--- | :--- |
| `?` | Menampilkan jendela bantuan shortcut keyboard |
| `Ctrl + S` | Menyimpan file yang sedang dibuka di Code Editor |
| `Escape` | Menutup modal / menu konteks / membatalkan seleksi |
| `Delete` | Menghapus file/folder terpilih |
| `F2` | Mengganti nama (*Rename*) item terpilih |
| `Backspace` | Naik ke direktori induk (*parent folder*) |

### 5.3 Alat Pendukung Files
- **Disk Space Usage (`#diskusage`):** Menganalisis ukuran folder secara real-time (100% Pure Rust) dengan tombol pintas `/var/www`, `/root`, `/etc/nginx`, `/var/log`.
- **Directory Privacy (`#security`):** Mengunci folder web dengan username & password (membuat file `.htpasswd` SHA-1 secara Pure Rust + snippet Nginx).

---

## Bab 6 — Domain, Subdomain & Cloudflare Control Center (1 API Token)

Rust cPanel dirancang agar **Anda tidak perlu lagi membuka Dashboard Cloudflare** untuk operasi sehari-hari. Cukup **1 API Token Cloudflare** sekali pasang!

### 6.1 Setup Awal 1 API Token Cloudflare (Sekali Seumur Hidup)
1. Buka `https://dash.cloudflare.com/profile/api-tokens` → **Create Token → Create Custom Token**.
2. Beri nama token (mis. `Rust cPanel Full Control`) dan tambahkan **5 izin** berikut:
   - `Account` → `Account Settings` → **Read**
   - `Zone` → `Zone` → **Edit**
   - `Zone` → `DNS` → **Edit**
   - `Zone` → `Zone Settings` → **Edit**
   - `Zone` → `Cache Purge` → **Purge**
3. Pada **Account Resources** pilih **All accounts**, dan **Zone Resources** pilih **All zones** → klik **Create Token**.
4. Masuk ke **Rust cPanel → `#dns` (Cloudflare Control Center)**, tempel token di kolom **API Token** (biarkan Zone ID, Account ID, dan Tunnel ID kosong), lalu klik **Simpan**.
   - Panel otomatis memverifikasi token, mengisi **Account ID**, **Active Zone ID**, **Tunnel ID**, dan memuat semua Zone domain Anda!

### 6.2 Menambah Domain Baru dalam 1 Klik (`#domains`)
1. Buka menu **Addon Domains (`#domains`)**.
2. Masukkan nama domain baru (contoh: `is-fast.my.id`), pilih mode (`Static HTML` atau `Reverse Proxy`), dan port listen Nginx (`8081`).
3. Klik **🚀 Auto-Onboard Cloudflare + Tunnel + Nginx (1-Klik)**.
4. Secara otomatis dalam hitungan detik, panel akan:
   - Membuat Zone baru di akun Cloudflare Anda.
   - Menambahkan record CNAME Proxied untuk `@` (`domain.my.id`) dan `*` (`*.domain.my.id`) mengarah ke Cloudflare Tunnel.
   - Mengaktifkan **Always Use HTTPS** dan **Automatic HTTPS Rewrites**.
   - Menambahkan ingress domain & wildcard ke `config.yml` `cloudflared`.
   - Membuat folder web root `/var/www/<domain>` + konfigurasi Nginx VirtualHost + reload Nginx.
   - Menampilkan **2 Nameserver Cloudflare** (mis. `carol.ns.cloudflare.com` & `rayden.ns.cloudflare.com`).
5. **Langkah Terakhir:** Tempel 2 Nameserver tersebut pada panel registrar tempat Anda membeli domain. Begitu propagasi selesai (±5–30 menit), domain langsung online dengan HTTPS penuh.

### 6.3 Menambah Subdomain Instan (`#subdomains`)
1. Buka **Sub Domains (`#subdomains`)**, pilih **Domain Induk**, ketik prefix subdomain (mis. `api` / `blog` / `app`), pilih mode (`Static HTML` atau `Reverse Proxy` + port aplikasi).
2. Centang **Auto-create Cloudflare Tunnel DNS** lalu klik **+ Create Subdomain**.
3. Panel otomatis mendeteksi Zone Cloudflare yang cocok untuk domain induk tersebut, membuat CNAME Proxied ke Tunnel, membuat Nginx vhost, serta **otomatis mem-purge & pre-warm cache DNS** di resolver publik (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`).
4. Tersedia pula tombol **🔄 Refresh DNS** pada setiap baris domain/subdomain untuk mengecek propagasi & purge cache kapan saja.

### 6.4 Fitur Lengkap Cloudflare Control Center (`#dns`)
- **Multi-Zone Switcher (`Muat Semua Zone`):** Klik domain mana saja untuk langsung mengganti Zone aktif tanpa mengetik Zone ID.
- **🧹 Purge Everything Cache:** Menghapus seluruh cache Cloudflare 1 klik (wajib ditekan setelah update file statis jika Cache Rule `Cache Everything` aktif).
- **🚧 Dev Mode (ON/OFF):** Menonaktifkan cache sementara selama 3 jam saat proses development.
- **🔒 Always HTTPS (ON):** Memaksa seluruh akses `http://` redirect `301` ke `https://`.
- **🛡️ Under Attack Mode (ON/OFF):** Mengaktifkan perlindungan anti-DDoS darurat Cloudflare dalam 1 klik.
- **DNS Records CRUD:** Tambah dan hapus record `CNAME`, `A`, `TXT`, `MX` per-zone.
- **Nginx VirtualHost Editor:** Edit langsung file konfigurasi Nginx situs mana pun dan reload otomatis.
- **Redirects (`#redirects`) & Custom Error Pages (`#errorpages`):** Atur pengalihan `301`/`302` serta kustomisasi halaman HTML error `400`, `401`, `403`, `404`, `500`, `503`.

---

## Bab 7 — Multi-Runtime Manager (PHP, Node.js & Rust)

Panel menyediakan 3 halaman khusus untuk mengelola runtime bahasa pemrograman secara penuh — **termasuk memilih versi berbeda untuk setiap folder project**.

### 7.1 Alter PHP Config & `php.ini` (`#php`)
- **Manajemen Versi & Ekstensi:** Deteksi versi PHP terpasang, ganti versi aktif, 1-klik install PHP-FPM, serta install/enable/disable ekstensi (`gd`, `intl`, `bcmath`, `sqlite3`, `mysql`, `mbstring`, `curl`, `zip`, `opcache`, dll.).
- **⚡ Preset 1-Klik Standar Web Modern:** Langsung menerapkan konfigurasi produksi optimal ke PHP-FPM & CLI:
  - Performa: `opcache.enable = 1`, `opcache.memory_consumption = 128`, `realpath_cache_size = 4096K`, `output_buffering = 4096`.
  - Keamanan: `expose_php = Off`, `display_errors = Off` (FPM), `log_errors = On`, `allow_url_include = Off`, `cgi.fix_pathinfo = 0`, `session.cookie_httponly = 1`, `session.use_strict_mode = 1`.
  - Limit Modern: `memory_limit = 256M`, `upload_max_filesize = 64M`, `post_max_size = 64M`, `max_execution_time = 120`, `max_input_vars = 5000`, `date.timezone = Asia/Jakarta`.
- **Versi PHP per Project (MultiPHP):** Memilih versi PHP khusus per folder project — otomatis menulis `.php-version` dan menyinkronkan `fastcgi_pass unix:/run/php/php{ver}-fpm.sock;` di Nginx + reload.

### 7.2 Node.js Runtime Manager (`#nodejs`)
- Deteksi versi `node`, `npm`, `pm2`, dan `pnpm`.
- 1-klik install paket global (**PM2**, **pnpm**, **yarn**, **TypeScript**) dan switcher versi via **NVM**.
- Pengaturan global `/etc/profile.d/rustpanel_node.sh` (`NODE_ENV`, `--max-old-space-size`, `UV_THREADPOOL_SIZE`, `NODE_TLS_REJECT_UNAUTHORIZED`, `NPM_CONFIG_LOGLEVEL`).
- **Versi Node.js per Project:** Otomatis menulis `.nvmrc` dan `.node-version` di folder project.

### 7.3 Rust Toolchain & Cargo Manager (`#rustlang`)
- Deteksi versi `rustc`, `cargo`, toolchain (`stable`, `nightly`, `beta`), dan komponen (`clippy`, `rustfmt`, `rust-src`).
- 1-klik ganti toolchain, `rustup update`, tambah komponen, serta konfigurasi `~/.cargo/config.toml` & `/etc/profile.d/rustpanel_rust.sh` (`RUST_LOG`, `RUST_BACKTRACE`, `CARGO_BUILD_JOBS`, `CARGO_INCREMENTAL`, `CARGO_NET_OFFLINE`).
- **Toolchain Rust per Project:** Otomatis menulis `rust-toolchain.toml` (`[toolchain] channel = "..."`) di folder project sehingga `cargo`/`rustc` otomatis menggunakan toolchain tersebut.

---

## Bab 8 — Database SQLite, Built-in FTP, Email, Apps & Backups

### 8.1 SQLite Databases & Query Manager (`#databases`)
- **Scan DB Otomatis:** Mencari file `.db` / `.sqlite` di server.
- **Buat DB Baru & Eksplorasi Tabel:** Klik nama tabel untuk langsung mengisi query `SELECT * FROM <table> LIMIT 50;`.
- **SQL Runner & Export:** Jalankan query SQL bebas dan unduh salinan file `.db` langsung dari browser.

### 8.2 Built-in Pure Rust FTP Server (`#ftp`)
Server FTP berjalan otomatis di dalam binary `rust-panel` pada **port `2121`** (Passive Mode / EPSV, Virtual Chroot).
- **Membuat Akun FTP:** Buka `#ftp`, isi Username, Password (min 4 karakter), dan Home Directory (mis. `/var/www/danuseptiadi.my.id`), lalu klik **+ Create FTP Account**.
- **Koneksi via FileZilla / WinSCP:**
  - **Protocol:** FTP (Plain FTP)
  - **Host:** IP LAN Server (mis. `192.168.1.22`)
  - **Port:** `2121`
  - **Transfer Mode:** Passive

### 8.3 Email — Google Workspace, MX / SPF / DKIM & SMTP (`#email`)
- **1-Klik Google Workspace DNS:** Masukkan domain email, token verifikasi Google (opsional), dan DKIM key (opsional) → klik **Apply Google Workspace DNS** untuk otomatis memasang `MX (smtp.google.com)`, `SPF (_spf.google.com)`, dan `DMARC (_dmarc)` ke Cloudflare.
- **MX & TXT Manager:** Kelola seluruh record email DNS langsung dari panel.
- **SMTP Relay & Test Email:** Simpan kredensial SMTP (mis. Gmail App Password port `465`) dan uji pengiriman email langsung.

### 8.4 App Deployer, 1-Click Stack & Cron Jobs (`#software`)
- **Rust / Web App Deployer:** Daftarkan aplikasi dengan ID, folder kerja, perintah start, dan port; jalankan **Build / Start / Stop** dari dashboard.
- **1-Click Stack Installer:** Pasang cepat Nginx, Certbot SSL, PHP-FPM, Node.js, atau template **Rust Axum Starter**.
- **Cron Jobs:** Editor visual untuk menyimpan jadwal `crontab` server.

### 8.5 Backups & Restore (`#backups`)
- Klik **+ Buat Backup Sekarang** untuk mengarsipkan data & konfigurasi panel secara instan, unduh arsip backup ke perangkat lokal, atau hapus arsip lama.

---

## Bab 9 — Referensi Port, Hardening, Troubleshooting & Export PDF

### 9.1 Tabel Referensi Port & Path Penting
| Layanan | Port / Socket | Lokasi Konfigurasi / File |
| :--- | :--- | :--- |
| **Rust cPanel (HTTP)** | `0.0.0.0:8080` | `/root/rust-panel/data/config.json` |
| **Built-in FTP Server** | `0.0.0.0:2121` | `/root/rust-panel/data/ftp_users.json` |
| **Nginx Web Server** | `127.0.0.1:8081` | `/etc/nginx/sites-available/` & `/etc/nginx/snippets/` |
| **PHP-FPM 8.5** | `/run/php/php8.5-fpm.sock` | `/etc/php/8.5/fpm/conf.d/99-rustpanel-modern.ini` |
| **Next.js (PM2)** | `127.0.0.1:3001` | `/var/www/nextjs.danuseptiadi.my.id` |
| **Cloudflare Tunnel** | Outbound HTTPS/QUIC | `~/.cloudflared/config.yml` |
| **SSH Termux** | `2222` (fallback `8022`) | `$PREFIX/etc/ssh/sshd_config` |

### 9.2 Checklist Keamanan Produksi
- [x] Aktifkan **2FA TOTP** dan simpan 8 Recovery Codes di tempat aman.
- [x] Gunakan **Cloudflare Tunnel** (jangan buka port `8080`/`8081` langsung ke IP publik internet).
- [x] Pastikan `snippets/block_dotfiles.conf` aktif di seluruh Nginx vhost (memblokir `/.git`, `/.env` → `404`).
- [x] Pastikan `server_tokens off;` aktif di `/etc/nginx/nginx.conf`.
- [x] Aktifkan **Always Use HTTPS** di Cloudflare Control Center (`#dns`).
- [x] Untuk website statis, pasang **Cache Rule (`Cache Everything`)** di Cloudflare agar beban origin 0% dan trafik mampu menahan ribuan user/detik.

### 9.3 Panduan Troubleshooting Cepat

| Gejala / Masalah | Penyebab Umum | Solusi |
| :--- | :--- | :--- |
| **Tampilan panel tidak berubah setelah update** | Cache browser atau Cloudflare Edge menahan `.js`/`.css` lama. | Tekan `Ctrl+Shift+R` di browser, atau klik **🧹 Purge Everything Cache** di `#dns`. |
| **Error `502` / `530` Cloudflare Tunnel** | Service di HP mati setelah restart atau `cloudflared` terputus. | Jalankan `server-up` di Termux (atau `.\start-server.ps1` dari PC Windows). |
| **Subdomain baru muncul `NXDOMAIN` di jaringan lokal** | Cache DNS ISP masih menyimpan *negative cache* lama. | Klik **🔄 Refresh DNS** di `#subdomains`, atau aktifkan Secure DNS (`1.1.1.1`) di browser. |
| **Error `429 Too Many Requests`** | Rate limiter panel aktif karena terlalu banyak request dalam 10 detik. | Tunggu sesuai header `Retry-After` (±10 detik); ini perilaku normal proteksi anti-flood. |
| **Cloudflare API error izin saat Onboard / Purge** | API Token hanya punya izin DNS pada 1 zone. | Buat ulang Custom Token dengan 5 izin pada **All zones** (lihat Bab 6.1) lalu klik **Simpan** di `#dns`. |
| **Database SQLite terkunci (*database is locked*)** | Banyak tulis bersamaan di mode journal default. | Aktifkan WAL mode: `PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;`. |
| **Server mati otomatis saat layar HP padam** | Android Doze / Battery Optimization menidurkan Termux. | Jalankan `termux-wake-lock` dan set baterai Termux & Termux:Boot ke **Unrestricted**. |

### 9.4 Cara Mengubah Panduan Ini Menjadi File PDF yang Rapi
Anda dapat mengonversi file `PANDUAN_LENGKAP_RUST_CPANEL.md` ini menjadi buku PDF profesional dengan salah satu cara berikut:
1. **VS Code (Paling Mudah):** Install ekstensi **Markdown PDF** (yzane) → buka file ini → klik kanan → **Markdown PDF: Export (pdf)**.
2. **Pandoc + WeasyPrint / Chrome:**
   ```bash
   pandoc PANDUAN_LENGKAP_RUST_CPANEL.md -o Buku_Panduan_Rust_cPanel.pdf --toc --number-sections
   ```
3. **Browser Print:** Buka preview Markdown di VS Code / GitHub → tekan `Ctrl+P` → pilih **Save as PDF** (aktifkan *Background graphics* agar tabel dan blok kode rapi).

---
*Dokumentasi resmi Rust cPanel — Copyright © 2026 Danu Septi Adi (`examinis-heaven`).*
