<div align="center">

# Rust cPanel — Lightweight Open-Source Web Hosting Control Panel

**Pure Rust alternative to cPanel for Linux VPS, ARM, and Android Termux (`proot-distro`)**

![Rust](https://img.shields.io/badge/Backend-100%25%20Pure%20Rust-orange?logo=rust)
![Axum](https://img.shields.io/badge/Framework-Axum%200.7%20%2B%20Tokio-blue)
![Security](https://img.shields.io/badge/CVE-0%20Known%20(osv--scanner%20%2F%20trivy)-brightgreen)
![Release](https://img.shields.io/badge/Release-v0.0.1-informational)
![License](https://img.shields.io/badge/License-GNU%20AGPLv3-red)

**[English](#english)** · **[Bahasa Indonesia](#bahasa-indonesia)** · **[Screenshots](#screenshots--preview-web)** · **[Quick Install](#quick-install)** · **[FAQ](#faq-english)**

</div>

---

## Screenshots / Preview Web

### Main Dashboard (`#tools` — Thin Glassmorphism Dark UI)
![Rust cPanel Tools Dashboard — Lightweight Rust Web Hosting Control Panel](docs/screenshots/01-dashboard-tools.png)

| Real-Time Monitoring (`#monitor`) | Cloudflare Control Center (`#dns`) |
| :---: | :---: |
| ![Rust cPanel Real-Time CPU, RAM, Swap, Disk and Network Monitoring](docs/screenshots/02-realtime-monitoring.png) | ![Rust cPanel All-in-One Cloudflare 1-API-Token Control Center](docs/screenshots/03-cloudflare-control-center.png) |

| Google Search Console Control Center (`#gsc`) | Built-In Interactive Tutorial Modal (`i` Button) |
| :---: | :---: |
| ![Rust cPanel Google Search Console API Analytics, Sitemaps and URL Inspection](docs/screenshots/05-gsc-control-center.png) | ![Rust cPanel Built-in Step-by-Step Setup Tutorial Modal](docs/screenshots/04-tutorial-modal.png) |

---

<a name="english"></a>

## English

### What Is Rust cPanel?
**Rust cPanel** (`examinis-heaven/rust-cpanel`) is a free, open-source, lightweight web hosting and server control panel written in **100% Pure Rust** (`axum 0.7`, `tokio`, `sysinfo 0.32`, `rusqlite 0.44`, `brotli`, `flate2`, and native `forkpty`). Designed as a fast, low-memory **cPanel alternative**, it runs smoothly on **Linux VPS (Ubuntu/Debian)**, **ARM single-board computers**, and **Android Termux + Ubuntu `proot-distro`** using only **~10–20 MB RAM** and serving pre-compressed **13.9 KB Brotli** static assets.

Created and maintained by **[Danu Septi Adi](https://danuseptiadi.my.id/)** in Surabaya, Indonesia.

### Key Features

1. **All-in-One Cloudflare Control Center (`#dns`) & 1-Click Domain Onboarding (`#domains`)**
   - Works with **1 Cloudflare Custom API Token** (auto-detects Account ID, Zone ID, and Tunnel ID).
   - Multi-zone DNS CRUD (`A`, `AAAA`, `CNAME`, `TXT`, `MX`), Proxy toggle, **19 free-tier Cloudflare settings**, **1-Click Optimal Preset**, Purge Everything & Purge Specific URL, and Nameserver activation check.
   - 1-Click Domain Onboarding creates the Cloudflare Zone, Tunnel ingress rule, DNS CNAME, Nginx vhost, and web root folder automatically.
   - Built-in **`i` info button** opens a step-by-step interactive setup modal.

2. **Google Search Console API Control Center (`#gsc`)**
   - **Dual Authentication (zero extra Rust crates):** Service Account JSON with automatic RS256 JWT signing via system `openssl` (in-memory token caching, masked on GET) or optional OAuth2 Access Token.
   - Verified **Sites CRUD**, **Search Analytics** (clicks, impressions, CTR, position by `query`, `page`, `date` with Chart.js trend chart, `country`, or `device`), **Sitemaps Manager**, and **Single / Batch URL Inspection** (up to 10 URLs).
   - Built-in **`i` info button** tutorial with one-click Service Account email copy, propagation troubleshooting, and OAuth2 Playground fallback.

3. **Multi-Runtime Manager (`#php`, `#nodejs`, `#rustlang`)**
   - Configure **PHP / PHP-FPM** (modern `php.ini` presets), **Node.js LTS + PM2**, and **Rust (`rustup`)**.
   - Per-project version pinning via `.php-version`, `.nvmrc`, and `rust-toolchain.toml`.

4. **Standalone Online File Manager (`/filemanager`) & Embedded FTP Server (`:2121`)**
   - Full-viewport (`100vh`) file manager with sortable columns, List/Grid toggle, 3-mode uploads (multi-file, entire folder, auto-extract `.zip`/`.tar.gz`), built-in dark code editor (`Ctrl+S`), chmod, zip/unzip, and keyboard shortcuts (`?`).
   - Built-in Pure Rust Tokio FTP server with virtual chroot on port `2121`.

5. **Security, Databases, Monitoring & Native Web Terminal**
   - **Enterprise Auth:** PBKDF2-HMAC-SHA256 password hashing, optional **2FA TOTP**, HttpOnly/SameSite sessions, CSRF protection (`X-CSRF-Token`), Rate Limiting (`429`), Audit Log, and strict CSP/HSTS headers.
   - **0 Known CVEs:** Audited with `osv-scanner` and `trivy` (`rusqlite 0.44`).
   - **SQLite Database Manager (`#databases`)**, **Directory Privacy (`.htpasswd`)**, **SSL/TLS Manager**, **IP Blocker**, **Backups & Restore**, **Custom Error Pages**, **Cron Jobs**, **1-Click Stack Installer**, **Real-Time CPU/RAM/Swap/Disk/Network Charts**, **Package Manager (`apt`/`pip`/`npm`)**, **Live Log Viewer (`tail -f`)**, and **Multi-Tab PTY Web Terminal (`xterm.js`)**.

### Architecture Overview

```text
rust-panel/
├── Cargo.toml                 # Axum 0.7, Tokio, Sysinfo 0.32, Rusqlite 0.44, Brotli, Flate2
├── src/
│   ├── main.rs                # Entrypoint, CLI --setup, FTP server spawn, router mount
│   ├── state.rs               # AppState, RAM Brotli/Gzip cache, rate limit & security middleware
│   ├── config.rs              # data/config.json (Cloudflare, GSC, SMTP, thresholds, services)
│   ├── security.rs            # PBKDF2-HMAC-SHA256, TOTP 2FA, sessions, audit log
│   ├── system_info.rs         # Normalized CPU/RAM/Disk/Network telemetry & packages
│   ├── terminal.rs            # Native forkpty multi-tab terminal manager
│   ├── cpanel.rs              # Business logic (Files, Domains, Nginx, SQLite, Redirects, Privacy)
│   ├── ftp.rs                 # Pure Rust Tokio FTP server (:2121)
│   └── routes/                # Modular Axum routers
│       ├── mod.rs             # Router composer
│       ├── pages.rs           # /, /filemanager, /static/*
│       ├── auth.rs            # Login, logout, password, 2FA TOTP
│       ├── system.rs          # Metrics WS, processes, packages, network, logs, settings
│       ├── terminal.rs        # WebSocket PTY terminal
│       ├── files.rs           # Online File Manager REST API
│       ├── domains.rs         # Domains, Subdomains, Cloudflare 1-Token Control Center, Nginx
│       ├── gsc.rs             # Google Search Console API (RS256 JWT, analytics, sitemaps, inspect)
│       ├── hosting.rs         # SQLite, App Deployer, Backups, Stack Installer, SSH Keys, Cron
│       ├── mail_ftp.rs        # SMTP Relay, Google Workspace DNS, FTP Accounts
│       └── runtimes.rs        # PHP / Node.js / Rust version & config manager
├── templates/                 # index.html & filemanager.html
├── static/                    # Thin Glassmorphism CSS, app.js, filemanager.js, xterm.js, Chart.js
├── docs/screenshots/          # Privacy-safe web preview gallery
└── install.sh / start.sh / stop.sh
```

<a name="quick-install"></a>

### Quick Install (Linux VPS / Ubuntu `proot-distro`)

```bash
git clone https://github.com/examinis-heaven/rust-cpanel.git
cd rust-cpanel
chmod +x install.sh start.sh stop.sh

# Download offline frontend assets & compile optimized release binary
./install.sh

# Create your initial admin account
./target/release/rust-panel --setup

# Start panel (:8080) and FTP server (:2121)
./start.sh
```

Default local URL: `http://127.0.0.1:8080` (pair with **Cloudflare Tunnel** for free HTTPS without port forwarding).

<a name="faq-english"></a>

### FAQ (English)

- **How much RAM does Rust cPanel use?**
  Rust cPanel uses approximately **10–20 MB RAM** at idle, making it suitable for low-memory Linux VPS instances, ARM devices, and Android Termux (`proot-distro`).
- **Does Rust cPanel support Cloudflare without opening the Cloudflare dashboard?**
  Yes. Paste **1 Cloudflare Custom API Token** (`Account Settings:Read`, `Cloudflare Tunnel:Edit`, `Zone:Edit`, `DNS:Edit`, `Zone Settings:Edit`, `Cache Purge:Purge` across all accounts/zones) inside `#dns` to manage DNS, SSL/TLS, caching, security, 19 free-tier settings, and 1-click domain onboarding.
- **How does Google Search Console integration authenticate?**
  It supports **Service Account JSON** (auto-signed RS256 JWT via system `openssl` with in-memory token caching) and optional **OAuth2 Access Tokens**. Private keys are never returned to the browser.
- **Can I run PHP, Node.js, and Rust projects together?**
  Yes. The Multi-Runtime Manager supports **PHP / PHP-FPM**, **Node.js LTS + PM2**, and **Rust (`rustup`)**, with per-project version pinning using `.php-version`, `.nvmrc`, and `rust-toolchain.toml`.
- **Is Rust cPanel free and open source?**
  Yes. It is licensed under **[GNU AGPL-3.0](./LICENSE)** — free to study, fork, and contribute via Pull Request. Any modified network/hosted deployment must remain open source under AGPL-3.0 with credit to the original author.

---

<a name="bahasa-indonesia"></a>

## Bahasa Indonesia

### Apa Itu Rust cPanel?
**Rust cPanel** (`examinis-heaven/rust-cpanel`) adalah **panel kontrol hosting & server open-source ringan** yang dibangun **100% menggunakan Pure Rust** (`axum 0.7`, `tokio`, `sysinfo 0.32`, `rusqlite 0.44`, `brotli`, `flate2`, dan native `forkpty`). Dirancang sebagai **alternatif cPanel hemat RAM** (~10–20 MB RAM, aset statis **13,9 KB Brotli**), panel ini berjalan lancar di **VPS Linux (Ubuntu/Debian)**, perangkat **ARM**, maupun **HP Android Termux + Ubuntu `proot-distro`**.

Dibuat dan dikembangkan oleh **[Danu Septi Adi](https://danuseptiadi.my.id/)** di Surabaya, Indonesia.

### Fitur Utama

1. **Cloudflare Control Center (`#dns`) & Onboarding Domain 1-Klik (`#domains`)**
   - Cukup tempel **1 API Token Cloudflare** — `Account ID`, `Zone ID`, dan `Tunnel ID` terdeteksi otomatis.
   - Kelola DNS multi-zone (`A`, `AAAA`, `CNAME`, `TXT`, `MX`), toggle Proxy, **19 fitur gratis Cloudflare**, **Preset Optimal 1-Klik**, Purge Everything & Purge 1 URL, serta cek aktivasi Nameserver.
   - Onboarding Domain 1-Klik otomatis membuat Zone Cloudflare, aturan Tunnel, CNAME DNS, VirtualHost Nginx, dan folder web root.
   - Dilengkapi tombol ikon info (**`i`**) berisi modal tutorial step-by-step nyata.

2. **Google Search Console API Control Center (`#gsc`)**
   - **Dual Auth (tanpa crate Rust tambahan):** Service Account JSON (auto-refresh token RS256 JWT via `openssl`) atau OAuth2 Access Token opsional. Private key tidak pernah dikirim balik ke browser.
   - **Verified Properties CRUD**, **Search Analytics** (Klik, Impresi, CTR, Posisi berdasarkan `query`, `page`, `date` dengan grafik **Chart.js**, `country`, `device`), **Sitemaps Manager**, dan **Inspeksi URL Single & Batch** (maks 10 URL).
   - Dilengkapi modal tutorial **`i`** lengkap dengan tombol salin email Service Account, tips propagasi `"email tidak ditemukan"`, dan alternatif instan OAuth2 Playground.

3. **Manajemen Multi-Runtime (`#php`, `#nodejs`, `#rustlang`)**
   - Kelola **PHP / PHP-FPM** (preset `php.ini` modern), **Node.js LTS + PM2**, dan **Rust (`rustup`)**.
   - Pilih versi per project menggunakan `.php-version`, `.nvmrc`, dan `rust-toolchain.toml`.

4. **Online File Manager Standalone (`/filemanager`) & FTP Server Bawaan (`:2121`)**
   - Layar penuh `100vh` dengan kolom sortable, List/Grid View, Upload 3 mode (multi-file, folder penuh, auto-ekstrak `.zip`/`.tar.gz`), code editor gelap (`Ctrl+S`), chmod, zip/unzip, dan shortcut keyboard (`?`).
   - Built-in Pure Rust Tokio FTP server dengan virtual chroot di port `2121`.

5. **Keamanan, Database, Monitoring & Terminal Native**
   - **Keamanan Tinggi:** PBKDF2-HMAC-SHA256, **2FA TOTP**, sesi HttpOnly/SameSite, CSRF Protection, Rate Limiter (`429`), Audit Log, CSP/HSTS, dan **0 CVE** (`osv-scanner` / `trivy`).
   - **SQLite Database Manager**, **Directory Privacy (`.htpasswd`)**, **SSL/TLS Manager**, **IP Blocker**, **Backups & Restore**, **Custom Error Pages**, **Cron Jobs**, **1-Click Stack Installer**, **Monitoring Real-Time**, **Package Manager (`apt`/`pip`/`npm`)**, **Live Log Viewer (`tail -f`)**, dan **Multi-Tab Terminal PTY (`xterm.js`)**.

### Instalasi Cepat (Linux VPS / Ubuntu `proot-distro`)

```bash
git clone https://github.com/examinis-heaven/rust-cpanel.git
cd rust-cpanel
chmod +x install.sh start.sh stop.sh

# Unduh aset offline & compile binary release
./install.sh

# Buat akun admin pertama kali
./target/release/rust-panel --setup

# Jalankan panel (:8080) dan FTP (:2121)
./start.sh
```

Secara default panel berjalan di `http://127.0.0.1:8080` (dapat dipublikasikan lewat **Cloudflare Tunnel** secara gratis tanpa port forwarding).

### Publikasi HTTPS dengan Cloudflare Tunnel (Gratis, Tanpa Port Forwarding)

```yaml
# ~/.cloudflared/config.yml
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

```bash
cloudflared tunnel run rust-cpanel-server
```

### FAQ (Bahasa Indonesia)

- **Seberapa ringan Rust cPanel?**
  Konsumsi RAM idle sekitar **10–20 MB**, dengan aset frontend terkompresi **13,9 KB Brotli**, cocok untuk VPS hemat biaya, perangkat ARM, dan HP Android Termux (`proot-distro`).
- **Apakah bisa kelola domain & Cloudflare tanpa membuka dashboard Cloudflare?**
  Bisa. Cukup tempel **1 Custom API Token Cloudflare** di menu `#dns` untuk mengatur DNS, SSL/TLS, caching, 19 fitur gratis, preset optimal 1-klik, hingga onboarding domain baru.
- **Apakah data sensitif aman?**
  Token API & private key Service Account hanya disimpan di server (`data/config.json`) dan disamarkan pada respons API `GET` sehingga tidak pernah terekspos kembali ke browser.
- **Apakah bisa menjalankan PHP, Node.js, dan Rust bersamaan?**
  Bisa. Tersedia Multi-Runtime Manager untuk **PHP-FPM**, **Node.js LTS + PM2**, dan **Rustup** dengan pemilihan versi per project.

---

## Contributing & Collaborators

Contributions are welcome! See [CONTRIBUTING.md](./CONTRIBUTING.md) for Pull Request guidelines, Rust coding standards, and bug reports.

## License & Copyright

Licensed under the **[GNU Affero General Public License v3.0 (AGPL-3.0)](./LICENSE)**.

- **Open for learning & collaboration:** Free to inspect, fork, and contribute via Pull Request.
- **Copyleft protection:** Any modification, rebranding, or network/hosted deployment using this codebase **must disclose its full modified source code under AGPL-3.0** and preserve original copyright credit (**Danu Septi Adi**).
