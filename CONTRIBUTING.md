# Contributing to Rust cPanel

Terima kasih sudah tertarik ikut mengembangkan **Rust cPanel**! Proyek ini terbuka untuk kolaborator (*open collaboration*) bagi siapa saja yang ingin memperbaiki bug, meningkatkan UI/UX, atau menambahkan fitur baru berbasis **100% Pure Rust**.

## Cara Berkontribusi

1. **Fork** repository ini ke akun GitHub Anda.
2. Buat branch baru yang deskriptif dari `main`:
   ```bash
   git checkout -b feat/nama-fitur
   # atau
   git checkout -b fix/nama-bug
   ```
3. Lakukan perubahan dengan prinsip proyek ini:
   - **Backend 100% Pure Rust** (`axum`, `tokio`, `sysinfo`, `rusqlite`, `std::fs`) — hindari menambah ketergantungan runtime eksternal seperti Python/PHP untuk fungsi inti panel.
   - **Ringan & Cepat:** Jaga penggunaan RAM tetap rendah (~10–20 MB) agar tetap mulus di VPS kecil maupun Ubuntu Proot / ARM.
   - **Keamanan Utama:** Semua endpoint mutasi (`POST`/`PUT`/`DELETE`/`PATCH`) wajib melewati `require_auth` (session cookie + validasi `X-CSRF-Token`) dan sanitasi path (`cpanel::safe_path`).
   - **Jangan sertakan file sensitif** (`data/`, token API, password, `.db`, `target/`).
4. Uji kompilasi tanpa error/warning:
   ```bash
   cargo build --release
   ```
5. Buat **Pull Request (PR)** dengan penjelasan jelas tentang perubahan dan cara mengujinya.

## Aturan Lisensi Kontribusi

Dengan mengirimkan Pull Request atau kontribusi ke repository ini, Anda setuju bahwa kontribusi Anda dilisensikan di bawah **GNU Affero General Public License v3.0 (AGPL-3.0)** sesuai file [LICENSE](./LICENSE).

## Melaporkan Bug & Permintaan Fitur

Silakan buka **GitHub Issue** dengan menyertakan:
- Sistem operasi & arsitektur (mis. Ubuntu 24.04 x86_64, Ubuntu Proot ARMv7/ARM64)
- Langkah reproduksi masalah atau detail fitur yang diusulkan
- Log error (jika ada, pastikan tidak memuat token/password sensitif)
