# Rust cPanel — Lightweight Full-Featured Web Hosting Control Panel

![Rust](https://img.shields.io/badge/Backend-100%25%20Pure%20Rust-orange?logo=rust)
![Axum](https://img.shields.io/badge/Framework-Axum%200.7%20%2B%20Tokio-blue)
![License](https://img.shields.io/badge/License-GNU%20AGPLv3-red)
![PRs Welcome](https://img.shields.io/badge/Collaborators-PRs%20Welcome-brightgreen)

**Rust cPanel** adalah web hosting & server control panel modern yang dirancang dengan tampilan **Jupiter Dark** (terinspirasi alur kerja cPanel/VistaPanel), dibangun dengan **100% Pure Rust** (`axum` + `tokio` + `sysinfo` + `rusqlite` + native `forkpty`).

Sangat ringan (~10–20 MB RAM), responsif, dan mampu berjalan mulus di **VPS Linux (Ubuntu/Debian)** maupun **Ubuntu Proot (`proot-distro` di Termux / ARM)**.

---

## 📸 Preview Web (Screenshots)

### Dashboard Utama (`#tools` — Thin Glassmorphism Dark UI)
![Rust cPanel Tools Dashboard](docs/screenshots/01-dashboard-tools.png)

| Real-Time Monitoring (`#monitor`) | Cloudflare Control Center (`#dns`) |
| :---: | :---: |
| ![Real-Time System Monitoring](docs/screenshots/02-realtime-monitoring.png) | ![Cloudflare Control Center](docs/screenshots/03-cloudflare-control-center.png) |

| Google Search Console Control Center (`#gsc`) | Modal Tutorial Interaktif (Tombol Info `i`) |
| :---: | :---: |
| ![Google Search Console Control Center](docs/screenshots/05-gsc-control-center.png) | ![Interactive Step-by-Step Tutorial Modal](docs/screenshots/04-tutorial-modal.png) |

---

## Fitur Utama

### 1. Standalone Online File Manager (`/filemanager`)
Terbuka di tab penuh (`100vh`) dengan sidebar tunggal yang bersih:
- **Navigasi Modern:** Breadcrumb klik-langsung, *inline folder expand* (`>`), live search (`/`), dan toggle **List View / Grid View**.
- **Kolom Sortable:** `NAME`, `EXTENSION`, `SIZE`, `MODIFIED`, `MODE`, dan `ACTIONS`.
- **Upload 3 Mode (hingga 256 MB):** Multi-file upload + drag & drop, **Upload Entire Folder** (struktur subfolder terjaga), serta **Upload & Auto-Extract Archive** (`.zip`, `.tar.gz`, `.tgz`, `.tar`).
- **Aksi Lengkap:** Download folder langsung sebagai `.zip`, kompres/ekstrak arsip, multi-select bulk actions (Copy, Move, Download, Delete), Chmod, Rename (`F2`), dan klik-kanan **Context Menu** (`Shift+F10`).
- **Built-in Code Editor:** Modal gelap dengan *line-number gutter*, deteksi bahasa otomatis, tombol **Format**, `Save (Ctrl+S)`, dan `Save & Close`.
- **Keyboard Shortcuts (`?`):** Navigasi penuh via keyboard (`↑/↓/←/→`, `Enter`, `Backspace`, `Space`, `Shift+A/U/N/F/E/D/C/M/R`, `F2`, `Delete`, `/`, `Esc`).

### 2. Domains, Subdomains, Cloudflare DNS & Nginx
Masing-masing memiliki halaman mandiri yang terstruktur:
- **Sub Domains (`#subdomains`):** Buat subdomain 1-klik dengan folder `/var/www/<sub>/public_html`, konfigurasi Nginx (Static HTML atau Reverse Proxy), dan **Auto-create Cloudflare Tunnel DNS** (`Proxied CNAME`).
- **Addon Domains (`#domains`):** Kelola domain utama & addon domain lengkap dengan tautan langsung ke **File Manager** dan editor **Nginx**.
- **URL Redirects (`#redirects`):** Atur pengalihan `301 Permanent` dan `302 Temporary` otomatis ke snippet Nginx.
- **Cloudflare DNS & Nginx (`#dns`):** Kelola record DNS (`A`, `CNAME`, `TXT`, toggle `Proxied`) langsung melalui API Cloudflare v4 dan edit VirtualHost Nginx dengan validasi `nginx -t` + reload.

### 3. Files, Disk Usage, Backups & Error Pages
- **Disk Space Usage (`#diskusage`):** Analisis ukuran folder secara real-time (Pure Rust `std::fs`) dengan progress bar visual dan tautan langsung ke File Manager.
- **Backups & Restore (`#backups`):** Buat cadangan 1-klik, unduh arsip backup, atau hapus cadangan lama.
- **Custom Error Pages (`#errorpages`):** Kustomisasi halaman HTML `400`, `401`, `403`, `404`, `500`, dan `503` yang otomatis tersambung ke Nginx.

### 4. Security & Account Management
- **Directory Privacy (`#security`):** Proteksi folder web dengan HTTP Basic Auth (generator `.htpasswd` `{SHA}` Pure Rust tanpa perlu `apache2-utils`).
- **SSL / TLS Manager:** Generate Self-Signed SSL atau Let's Encrypt Certbot.
- **IP Blocker & SSH Keys:** Blokir IP di Nginx dan kelola `~/.ssh/authorized_keys`.
- **Account Security (`#settings`):** Ganti password admin (PBKDF2-HMAC-SHA256) serta aktifkan/nonaktifkan **2FA TOTP** langsung dari antarmuka web, lengkap dengan **Audit Log** dan **CSRF Protection** (`X-CSRF-Token`) + **Rate Limiting**.

### 5. Databases, Software, Monitoring & Terminal
- **SQLite Database Manager (`#databases`):** Scan file `.db`/`.sqlite`, buat DB baru, jelajahi tabel, jalankan query SQL, dan export `.db`.
- **App Deployer & 1-Click Stack Installer (`#software`):** Deploy aplikasi Rust/Web (Build/Start/Stop), install stack (`nginx`, `certbot`, `php-fpm`, `nodejs`, `rust-axum-starter`), dan manajemen **Cron Jobs**.
- **Email / SMTP Relay (`#email`):** Konfigurasi SMTP dan kirim email uji.
- **Full-Access Web Terminal (`#terminal`):** Multi-tab `xterm.js` + PTY native (`forkpty`) dengan toolbar tombol cepat untuk mobile.
- **Real-Time Monitoring (`#monitor`, `#processes`, `#packages`, `#network`):** Grafik CPU/RAM/Swap via WebSocket, Process Manager, Package Manager (`apt`/`pip`/`npm`), Port Listening, dan Live Log Viewer (`tail -f`).

---

## Struktur Proyek

```text
.
├── Cargo.toml                 # Dependensi Rust (Axum, Tokio, Sysinfo, Rusqlite, dll.)
├── src/
│   ├── main.rs                # Entrypoint ramping (~115 baris): CLI --setup, spawn FTP, mount modular Router
│   ├── state.rs               # Shared AppState, cookie parser, & auth/CSRF/WebSocket middleware
│   ├── config.rs              # Manajemen konfigurasi panel & path direktori
│   ├── security.rs            # PBKDF2 hashing, TOTP 2FA, session persistence, rate limit, audit log
│   ├── system_info.rs         # Collector metrik CPU/RAM/Disk/Network & daftar paket
│   ├── terminal.rs            # Native PTY manager (forkpty) untuk multi-tab terminal
│   ├── cpanel.rs              # Logika bisnis File Manager, Domains, Cloudflare, Nginx, SQLite, Disk Usage, Privacy, Redirects
│   ├── ftp.rs                 # Built-in Pure Rust Tokio FTP Server (port 2121, Virtual Chroot)
│   └── routes/                # Router Axum modular (skalabel & mudah dikembangkan)
│       ├── mod.rs             # Penggabung seluruh sub-router
│       ├── pages.rs           # /, /filemanager, /static/* (Cache-Control: no-cache)
│       ├── auth.rs            # /api/auth/* & /api/account/* (login, logout, password, 2FA)
│       ├── system.rs          # Overview, metrics WS, processes, packages, network, services, logs, settings, audit
│       ├── terminal.rs        # Multi-tab terminal REST & WebSocket
│       ├── files.rs           # Seluruh endpoint Online File Manager (/api/files/*)
│       ├── domains.rs         # Domains, Subdomains, SSL, Cloudflare DNS, Nginx, Redirects, Privacy, Disk Usage, Error Pages
│       ├── hosting.rs         # SQLite, App Deployer, Backups, Stack Installer, SSH Keys, Cron Jobs
│       └── mail_ftp.rs        # SMTP Relay, Google Workspace 1-Klik DNS, MX/SPF/DKIM, & FTP Accounts
├── templates/
│   ├── index.html             # Dashboard cPanel (Jupiter Dark)
│   └── filemanager.html       # Standalone Online File Manager (/filemanager)
├── static/
│   ├── css/style.css          # Tema Jupiter Dark & styling File Manager
│   └── js/
│       ├── app.js             # Logika utama dashboard & seluruh modul cPanel
│       └── filemanager.js     # Engine Online File Manager, Code Editor, & Keyboard Shortcuts
├── install.sh / start.sh / stop.sh
├── LICENSE                    # GNU AGPLv3
└── CONTRIBUTING.md            # Panduan kolaborator
```

---

## Instalasi & Menjalankan

### Prasyarat
- Linux (Ubuntu / Debian / Ubuntu Proot di Termux)
- Rust toolchain (`cargo` & `rustc`) — pasang via [rustup.rs](https://rustup.rs)
- Opsional: `nginx`, `zip`/`unzip`, `curl`, `cloudflared` (untuk akses publik HTTPS)

### Langkah Cepat
```bash
git clone https://github.com/examinis-heaven/rust-cpanel.git
cd rust-cpanel
chmod +x install.sh start.sh stop.sh

# Build binary release (optimasi ukuran & kecepatan)
cargo build --release

# Setup akun admin pertama kali
./target/release/rust-panel --setup

# Jalankan panel
./start.sh
```

Secara default panel berjalan di `http://127.0.0.1:8080` (dapat diubah di **Account Settings** atau `data/config.json`).

---

## Publikasi HTTPS dengan Cloudflare Tunnel (Gratis, Tanpa Port Forwarding)

1. Pasang `cloudflared` dan login ke zona domain Anda:
   ```bash
   cloudflared tunnel login
   cloudflared tunnel create rust-cpanel-server
   cloudflared tunnel route dns rust-cpanel-server domainanda.com
   cloudflared tunnel route dns rust-cpanel-server panel.domainanda.com
   ```
2. Konfigurasikan `~/.cloudflared/config.yml` dengan wildcard subdomain:
   ```yaml
   tunnel: <TUNNEL_ID>
   credentials-file: ~/.cloudflared/<TUNNEL_ID>.json

   ingress:
     - hostname: panel.domainanda.com
       service: http://127.0.0.1:8080
     - hostname: domainanda.com
       service: http://127.0.0.1:8081
     - hostname: "*.domainanda.com"
       service: http://127.0.0.1:8081
     - service: http_status:404
   ```
3. Jalankan tunnel:
   ```bash
   cloudflared tunnel run rust-cpanel-server
   ```

---

## Kontribusi & Kolaborasi

Proyek ini **terbuka untuk kolaborator**! Lihat [CONTRIBUTING.md](./CONTRIBUTING.md) untuk panduan membuat Pull Request, standar kode Rust, dan pelaporan bug.

---

## Lisensi & Perlindungan Hak Cipta

Dilindungi di bawah **[GNU Affero General Public License v3.0 (AGPL-3.0)](./LICENSE)**.

- **Terbuka untuk belajar & kolaborasi:** Anda bebas mempelajari, mem-fork, dan berkontribusi melalui Pull Request.
- **Anti comot / closed-source:** Siapa pun yang memodifikasi, melakukan *rebranding*, atau menjalankan panel ini sebagai layanan jaringan/hosting publik **wajib membuka seluruh source code modifikasinya di bawah lisensi AGPL-3.0 yang sama** serta mempertahankan kredit hak cipta pembuat asli (**Danu Septi Adi**).
- Penggunaan komersial tertutup (*proprietary*) tanpa izin tertulis dari pemegang hak cipta **dilarang**.
