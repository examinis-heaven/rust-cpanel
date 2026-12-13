use rusqlite::{types::ValueRef, Connection};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::{apps_path, backups_dir, data_dir, CloudflareConfig, SmtpConfig};
use crate::security::now_secs;

pub fn safe_path(raw: &str) -> PathBuf {
    if raw.trim().is_empty() {
        return PathBuf::from("/root");
    }
    let p = PathBuf::from(raw);
    fs::canonicalize(&p).unwrap_or(p)
}

pub fn list_dir(raw: &str) -> Result<serde_json::Value, String> {
    let target = safe_path(raw);
    if !target.is_dir() {
        return Err(format!("Bukan direktori: {}", target.display()));
    }
    let mut entries = Vec::new();
    let rd = fs::read_dir(&target).map_err(|e| e.to_string())?;
    for item in rd.flatten() {
        let p = item.path();
        let name = item.file_name().to_string_lossy().into_owned();
        let meta = fs::symlink_metadata(&p);
        let (is_dir, is_link, size, mode_str, modified) = match meta {
            Ok(m) => {
                let mtime = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                (
                    p.is_dir(),
                    m.file_type().is_symlink(),
                    if p.is_dir() { 0 } else { m.len() },
                    format!("{:o}", m.permissions().mode() & 0o777),
                    mtime,
                )
            }
            Err(_) => (false, false, 0, "???".into(), 0),
        };
        let ext = if is_dir {
            String::new()
        } else {
            p.extension()
                .map(|e| e.to_string_lossy().to_lowercase())
                .unwrap_or_default()
        };
        entries.push(json!({
            "name": name, "path": p.to_string_lossy(), "is_dir": is_dir,
            "is_link": is_link, "size": size, "mode": mode_str,
            "modified": modified, "ext": ext,
        }));
    }
    entries.sort_by(|a, b| {
        let da = a["is_dir"].as_bool().unwrap_or(false);
        let db = b["is_dir"].as_bool().unwrap_or(false);
        db.cmp(&da).then_with(|| {
            a["name"].as_str().unwrap_or("").to_lowercase()
                .cmp(&b["name"].as_str().unwrap_or("").to_lowercase())
        })
    });
    let parent = target.parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| "/".into());
    Ok(json!({"path": target.to_string_lossy(), "parent": parent, "entries": entries}))
}

pub fn compress_files(src_path: &str, format: &str) -> Result<String, String> {
    let src = safe_path(src_path);
    let parent = src.parent().unwrap_or(Path::new("/"));
    let name = src.file_name().ok_or("Nama file tidak valid")?.to_string_lossy();
    let out = if format == "zip" {
        let dest = parent.join(format!("{}.zip", name));
        let res = Command::new("zip")
            .args(["-r", &dest.to_string_lossy(), &name])
            .current_dir(parent)
            .output();
        match res {
            Ok(o) if o.status.success() => dest,
            _ => {
                // Fallback python3 -m zipfile
                let py = Command::new("python3")
                    .args(["-m", "zipfile", "-c", &dest.to_string_lossy(), &name])
                    .current_dir(parent)
                    .output()
                    .map_err(|e| e.to_string())?;
                if !py.status.success() {
                    return Err(String::from_utf8_lossy(&py.stderr).into_owned());
                }
                dest
            }
        }
    } else {
        let dest = parent.join(format!("{}.tar.gz", name));
        let out = Command::new("tar")
            .args(["-czf", &dest.to_string_lossy(), &name])
            .current_dir(parent)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).into_owned());
        }
        dest
    };
    Ok(out.to_string_lossy().into_owned())
}

pub fn zip_dir_to_temp(src_path: &str) -> Result<(PathBuf, String), String> {
    let src = safe_path(src_path);
    if !src.is_dir() {
        return Err("Bukan direktori".into());
    }
    let parent = src.parent().unwrap_or(Path::new("/"));
    let name = src
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "folder".into());
    let dl_name = format!("{}.zip", name);
    let tmp_path = PathBuf::from(format!("/tmp/rustpanel_dl_{}_{}.zip", now_secs(), std::process::id()));
    let _ = fs::remove_file(&tmp_path);
    let res = Command::new("zip")
        .args(["-r", &tmp_path.to_string_lossy(), &name])
        .current_dir(parent)
        .output();
    match res {
        Ok(o) if o.status.success() => Ok((tmp_path, dl_name)),
        _ => {
            let py = Command::new("python3")
                .args(["-m", "zipfile", "-c", &tmp_path.to_string_lossy(), &name])
                .current_dir(parent)
                .output()
                .map_err(|e| e.to_string())?;
            if !py.status.success() {
                return Err(String::from_utf8_lossy(&py.stderr).into_owned());
            }
            Ok((tmp_path, dl_name))
        }
    }
}

pub fn extract_archive(src_path: &str, dest_dir: &str) -> Result<String, String> {
    let src = safe_path(src_path);
    let dest = if dest_dir.trim().is_empty() {
        src.parent().unwrap_or(Path::new("/")).to_path_buf()
    } else {
        safe_path(dest_dir)
    };
    fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
    let lower = src.to_string_lossy().to_lowercase();
    let out = if lower.ends_with(".zip") {
        let res = Command::new("unzip")
            .args(["-o", &src.to_string_lossy(), "-d", &dest.to_string_lossy()])
            .output();
        match res {
            Ok(o) if o.status.success() => o,
            _ => Command::new("python3")
                .args(["-m", "zipfile", "-e", &src.to_string_lossy(), &dest.to_string_lossy()])
                .output()
                .map_err(|e| e.to_string())?,
        }
    } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        Command::new("tar")
            .args(["-xzf", &src.to_string_lossy(), "-C", &dest.to_string_lossy()])
            .output()
            .map_err(|e| e.to_string())?
    } else if lower.ends_with(".tar") {
        Command::new("tar")
            .args(["-xf", &src.to_string_lossy(), "-C", &dest.to_string_lossy()])
            .output()
            .map_err(|e| e.to_string())?
    } else {
        return Err("Format arsip didukung: .zip, .tar.gz, .tgz, .tar".into());
    };
    if out.status.success() {
        Ok(format!("Diekstrak ke {}", dest.display()))
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

pub fn chmod_path(raw_path: &str, mode_octal: &str) -> Result<(), String> {
    let p = safe_path(raw_path);
    let mode = u32::from_str_radix(mode_octal.trim(), 8).map_err(|_| "Mode harus oktal, mis. 755 atau 644")?;
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
}

pub fn copy_or_move_path(src_raw: &str, dst_dir_raw: &str, is_move: bool) -> Result<String, String> {
    let src = safe_path(src_raw);
    let dst_dir = safe_path(dst_dir_raw);
    fs::create_dir_all(&dst_dir).map_err(|e| e.to_string())?;
    let name = src.file_name().ok_or("Path sumber tidak valid")?;
    let dst = dst_dir.join(name);
    let out = if is_move {
        Command::new("mv").args([&src.to_string_lossy().as_ref(), &dst.to_string_lossy().as_ref()]).output()
    } else {
        Command::new("cp").args(["-a", &src.to_string_lossy().as_ref(), &dst.to_string_lossy().as_ref()]).output()
    }.map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(dst.to_string_lossy().into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

pub fn install_stack(stack: &str) -> Result<String, String> {
    match stack {
        "nginx" => run_apt(&["nginx"]),
        "certbot" => run_apt(&["certbot", "python3-certbot-nginx"]),
        "php-fpm" => run_apt(&["php-fpm", "php-sqlite3"]),
        "nodejs" => run_apt(&["nodejs", "npm"]),
        "rust-axum-starter" => {
            let dir = Path::new("/var/www/rust-starter");
            fs::create_dir_all(dir.join("src")).map_err(|e| e.to_string())?;
            fs::write(dir.join("Cargo.toml"), "[package]\nname = \"rust-starter\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\naxum = \"0.7\"\ntokio = { version = \"1\", features = [\"rt-multi-thread\", \"macros\", \"net\"] }\nrusqlite = \"0.32\"\n").map_err(|e| e.to_string())?;
            fs::write(dir.join("src/main.rs"), "use axum::{routing::get, Router};\n#[tokio::main]\nasync fn main() {\n    let app = Router::new().route(\"/\", get(|| async { \"Hello from Rust + SQLite Server!\" }));\n    let l = tokio::net::TcpListener::bind(\"127.0.0.1:3000\").await.unwrap();\n    axum::serve(l, app).await.unwrap();\n}\n").map_err(|e| e.to_string())?;
            Ok("Template Rust Axum + SQLite dibuat di /var/www/rust-starter".into())
        }
        _ => Err("Stack tidak dikenal".into()),
    }
}

fn run_apt(pkgs: &[&str]) -> Result<String, String> {
    let out = Command::new("bash")
        .args(["-c", &format!("DEBIAN_FRONTEND=noninteractive apt-get update && apt-get install -y {}", pkgs.join(" "))])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(format!("Berhasil install: {}", pkgs.join(", ")))
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

pub fn get_ip_blocklist() -> Vec<String> {
    fs::read_to_string("/etc/nginx/conf.d/ip_block.conf")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("deny ").and_then(|s| s.strip_suffix(';')))
        .map(|s| s.trim().to_string())
        .collect()
}

pub fn save_ip_blocklist(ips: &[String]) -> Result<(), String> {
    fs::create_dir_all("/etc/nginx/conf.d").map_err(|e| e.to_string())?;
    let mut content = String::new();
    for ip in ips {
        let clean: String = ip.trim().chars().filter(|c| c.is_ascii_digit() || *c == '.' || *c == ':' || *c == '/').collect();
        if !clean.is_empty() {
            content.push_str(&format!("deny {};\n", clean));
        }
    }
    fs::write("/etc/nginx/conf.d/ip_block.conf", content).map_err(|e| e.to_string())?;
    let _ = Command::new("nginx").args(["-s", "reload"]).output();
    Ok(())
}

// -------- 1. Website, Domain & Subdomain Wizard --------
fn sanitize_domain(raw: &str) -> Result<String, String> {
    let d: String = raw.trim().to_lowercase().chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    if d.is_empty() || !d.contains('.') || d.starts_with('.') || d.ends_with('.') {
        return Err("Domain/subdomain tidak valid (contoh: app.domain.local)".into());
    }
    Ok(d)
}

fn detect_cf_tunnel_target() -> Option<String> {
    let paths = [
        "/data/data/com.termux/files/home/.cloudflared/config.yml",
        "/root/.cloudflared/config.yml",
    ];
    for p in paths {
        if let Ok(raw) = fs::read_to_string(p) {
            for line in raw.lines() {
                if let Some(rest) = line.trim().strip_prefix("tunnel:") {
                    let tid = rest.trim().trim_matches('"').trim_matches('\'');
                    if !tid.is_empty() {
                        return Some(format!("{}.cfargotunnel.com", tid));
                    }
                }
            }
        }
    }
    None
}

fn parse_nginx_directive(content: &str, key: &str) -> String {
    for line in content.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix(key) {
            if rest.starts_with(' ') || rest.starts_with('\t') {
                return rest.trim().trim_end_matches(';').trim().to_string();
            }
        }
    }
    String::new()
}

pub fn list_domains() -> serde_json::Value {
    let mut sites = Vec::new();
    let avail_dir = Path::new("/etc/nginx/sites-available");
    let enabled_dir = Path::new("/etc/nginx/sites-enabled");
    if let Ok(rd) = fs::read_dir(avail_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let enabled = enabled_dir.join(&name).exists();
            let content = fs::read_to_string(entry.path()).unwrap_or_default();
            let ssl = content.contains("ssl_certificate");
            let proxy_target = parse_nginx_directive(&content, "proxy_pass");
            let proxy = !proxy_target.is_empty();
            let root_dir = parse_nginx_directive(&content, "root");
            let listen_port = parse_nginx_directive(&content, "listen");
            let docroot = if !root_dir.is_empty() {
                root_dir
            } else {
                format!("/var/www/{}/public_html", name)
            };
            // Subdomain detection: e.g. blog.danuseptiadi.my.id (4+ parts for .my.id/.co.id or 3+ parts for .com/.net)
            let parts: Vec<&str> = name.split('.').collect();
            let is_multi_tld = name.ends_with(".my.id") || name.ends_with(".co.id") || name.ends_with(".or.id") || name.ends_with(".ac.id") || name.ends_with(".web.id") || name.ends_with(".co.uk");
            let is_subdomain = if is_multi_tld { parts.len() >= 4 } else { parts.len() >= 3 };
            sites.push(json!({
                "name": name,
                "enabled": enabled,
                "ssl": ssl,
                "mode": if proxy { "proxy" } else { "static" },
                "proxy_target": proxy_target,
                "listen": listen_port,
                "is_subdomain": is_subdomain,
                "docroot": docroot,
                "content": content,
            }));
        }
    }
    sites.sort_by(|a, b| a["name"].as_str().unwrap_or("").cmp(b["name"].as_str().unwrap_or("")));
    json!({
        "nginx_installed": Path::new("/etc/nginx").exists(),
        "tunnel_target": detect_cf_tunnel_target().unwrap_or_default(),
        "domains": sites
    })
}

pub fn create_domain(
    domain_raw: &str,
    mode: &str,
    proxy_port: u16,
    listen_port: u16,
    add_hosts: bool,
    auto_cf_dns: bool,
) -> Result<String, String> {
    let domain = sanitize_domain(domain_raw)?;
    let docroot = format!("/var/www/{}/public_html", domain);
    fs::create_dir_all(&docroot).map_err(|e| e.to_string())?;
    let idx_file = Path::new(&docroot).join("index.html");
    if !idx_file.exists() {
        let html = format!(
            "<!DOCTYPE html>\n<html lang=\"id\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title>\n<style>body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#141923;color:#f1f5f9;font-family:system-ui,sans-serif}}.box{{background:#1c2333;border:1px solid #2a3346;border-radius:12px;padding:36px 44px;text-align:center;max-width:520px}}h1{{margin:0 0 8px;color:#ff6c2c}}p{{color:#94a3b8}}</style></head>\n<body><div class=\"box\"><h1>{}</h1><p>Website aktif di Rust cPanel + Nginx + Cloudflare Tunnel.</p></div></body></html>\n",
            domain, domain
        );
        fs::write(&idx_file, html).map_err(|e| e.to_string())?;
    }

    let lport = if listen_port == 0 { 8081 } else { listen_port };
    let location_block = if mode == "proxy" {
        format!(
            "    location / {{\n        proxy_pass http://127.0.0.1:{};\n        proxy_http_version 1.1;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n    }}",
            proxy_port.max(1)
        )
    } else {
        "    location / {\n        try_files $uri $uri/ =404;\n    }".to_string()
    };

    let conf = format!(
        "server {{\n    listen {};\n    server_name {};\n    root {};\n    index index.html index.htm;\n\n{}\n}}\n",
        lport, domain, docroot, location_block
    );

    fs::create_dir_all("/etc/nginx/sites-available").map_err(|e| e.to_string())?;
    fs::create_dir_all("/etc/nginx/sites-enabled").map_err(|e| e.to_string())?;
    let avail = Path::new("/etc/nginx/sites-available").join(&domain);
    let enabled = Path::new("/etc/nginx/sites-enabled").join(&domain);
    fs::write(&avail, &conf).map_err(|e| e.to_string())?;
    if !enabled.exists() {
        let _ = std::os::unix::fs::symlink(&avail, &enabled);
    }

    if add_hosts {
        let hosts = fs::read_to_string("/etc/hosts").unwrap_or_default();
        if !hosts.contains(&domain) {
            let mut updated = hosts;
            if !updated.ends_with('\n') { updated.push('\n'); }
            updated.push_str(&format!("127.0.0.1 {}\n", domain));
            let _ = fs::write("/etc/hosts", updated);
        }
    }

    let mut notes = Vec::new();
    match Command::new("nginx").arg("-t").output() {
        Ok(o) => {
            let _ = Command::new("nginx").args(["-s", "reload"]).output();
            if o.status.success() {
                notes.push("Nginx reloaded OK".to_string());
            } else {
                notes.push(format!("nginx -t: {}", String::from_utf8_lossy(&o.stderr).trim()));
            }
        }
        Err(_) => notes.push("Nginx belum terpasang".to_string()),
    }

    if auto_cf_dns {
        let cf_cfg = crate::config::load_config().cloudflare;
        if !cf_cfg.api_token.trim().is_empty() && !cf_cfg.zone_id.trim().is_empty() {
            if let Some(target) = detect_cf_tunnel_target() {
                let payload = json!({
                    "type": "CNAME",
                    "name": domain,
                    "content": target,
                    "ttl": 1,
                    "proxied": true
                }).to_string();
                match cf_request(&cf_cfg, "POST", "/dns_records", Some(&payload)) {
                    Ok(v) if v["success"].as_bool().unwrap_or(false) => {
                        notes.push("Cloudflare DNS CNAME aktif (Proxied)".to_string());
                    }
                    Ok(v) => {
                        let err_msg = v["errors"][0]["message"].as_str().unwrap_or("DNS sudah ada / gagal");
                        notes.push(format!("CF DNS: {}", err_msg));
                    }
                    Err(e) => notes.push(format!("CF DNS err: {}", e)),
                }
            }
        }
    }

    Ok(format!("Domain {} berhasil dibuat ({})", domain, notes.join(" • ")))
}

pub fn delete_domain(domain_raw: &str, delete_files: bool) -> Result<(), String> {
    let domain = sanitize_domain(domain_raw)?;
    let _ = fs::remove_file(Path::new("/etc/nginx/sites-enabled").join(&domain));
    let _ = fs::remove_file(Path::new("/etc/nginx/sites-available").join(&domain));
    if delete_files {
        let _ = fs::remove_dir_all(format!("/var/www/{}", domain));
    }
    let _ = Command::new("nginx").args(["-s", "reload"]).output();
    Ok(())
}

// -------- 2. SSL / HTTPS Manager --------
pub fn generate_ssl_selfsigned(domain_raw: &str, ssl_port: u16) -> Result<String, String> {
    let domain = sanitize_domain(domain_raw)?;
    let cert_dir = format!("/etc/ssl/rust-panel/{}", domain);
    fs::create_dir_all(&cert_dir).map_err(|e| e.to_string())?;
    let cert = format!("{}/cert.pem", cert_dir);
    let key = format!("{}/key.pem", cert_dir);

    let out = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", &key, "-out", &cert,
            "-days", "365", "-nodes",
            "-subj", &format!("/CN={}", domain),
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }

    let avail = Path::new("/etc/nginx/sites-available").join(&domain);
    if avail.exists() {
        let old = fs::read_to_string(&avail).unwrap_or_default();
        if !old.contains("ssl_certificate") {
            let sport = if ssl_port == 0 { 8443 } else { ssl_port };
            let updated = old.replacen(
                "server {",
                &format!(
                    "server {{\n    listen {} ssl;\n    ssl_certificate {};\n    ssl_certificate_key {};",
                    sport, cert, key
                ),
                1,
            );
            let _ = fs::write(&avail, updated);
            let _ = Command::new("nginx").args(["-s", "reload"]).output();
        }
    }
    Ok(format!("Sertifikat SSL dibuat di {} dan dipasang ke Nginx.", cert_dir))
}

pub fn run_certbot(domain_raw: &str, email: &str) -> Result<String, String> {
    let domain = sanitize_domain(domain_raw)?;
    let out = Command::new("certbot")
        .args(["--nginx", "-n", "--agree-tos", "-m", email.trim(), "-d", &domain])
        .output()
        .map_err(|_| "certbot belum terpasang (install lewat menu Paket: certbot python3-certbot-nginx)".to_string())?;
    Ok(format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

// -------- 3. SQLite Database Browser, Scan, Create & Schema --------
pub fn scan_sqlite_dbs() -> Vec<serde_json::Value> {
    let mut found = Vec::new();
    for root in ["/root", "/var/www"] {
        scan_dir_dbs(Path::new(root), 0, &mut found);
    }
    found
}

fn scan_dir_dbs(dir: &Path, depth: u8, out: &mut Vec<serde_json::Value>) {
    if depth > 4 || out.len() >= 60 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return; };
    for entry in rd.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "target" || name == "node_modules" || name == ".git" || name == ".cargo" {
            continue;
        }
        if p.is_dir() {
            scan_dir_dbs(&p, depth + 1, out);
        } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            if ["db", "sqlite", "sqlite3"].contains(&ext.to_lowercase().as_str()) {
                let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                out.push(json!({"path": p.to_string_lossy(), "name": name, "size": sz}));
            }
        }
    }
}

pub fn create_sqlite_db(db_path: &str) -> Result<(), String> {
    let p = Path::new(db_path.trim());
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    Connection::open(p).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn sqlite_tables(db_path: &str) -> Result<Vec<String>, String> {
    let conn = Connection::open(db_path).map_err(|e| e.to_string())?;
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
    Ok(rows.filter_map(|r| r.ok()).collect())
}

pub fn sqlite_query(db_path: &str, sql: &str) -> Result<serde_json::Value, String> {
    let conn = Connection::open(db_path).map_err(|e| e.to_string())?;
    let trimmed = sql.trim();
    let upper = trimmed.to_uppercase();
    if upper.starts_with("SELECT") || upper.starts_with("PRAGMA") || upper.starts_with("EXPLAIN") {
        let mut stmt = conn.prepare(trimmed).map_err(|e| e.to_string())?;
        let cols: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
        let mut rows_out = Vec::new();
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let mut vals = Vec::new();
            for i in 0..cols.len() {
                let v = match row.get_ref(i).map_err(|e| e.to_string())? {
                    ValueRef::Null => serde_json::Value::Null,
                    ValueRef::Integer(n) => json!(n),
                    ValueRef::Real(f) => json!(f),
                    ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                    ValueRef::Blob(b) => json!(format!("<blob {} bytes>", b.len())),
                };
                vals.push(v);
            }
            rows_out.push(vals);
            if rows_out.len() >= 200 { break; }
        }
        Ok(json!({"columns": cols, "rows": rows_out}))
    } else {
        let affected = conn.execute(trimmed, []).map_err(|e| e.to_string())?;
        Ok(json!({"affected": affected, "columns": ["affected_rows"], "rows": [[affected]]}))
    }
}

// -------- 4. Email / SMTP Relay --------
pub fn send_smtp_email(cfg: &SmtpConfig, subject: &str, body: &str) -> Result<String, String> {
    if cfg.host.trim().is_empty() || cfg.username.trim().is_empty() || cfg.to.trim().is_empty() {
        return Err("Lengkapi host, username, password, dan email tujuan SMTP terlebih dahulu".into());
    }
    let from = if cfg.from.trim().is_empty() { &cfg.username } else { &cfg.from };
    let msg = format!(
        "From: <{}>\r\nTo: <{}>\r\nSubject: {}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
        from, cfg.to, subject, body
    );
    let tmp = data_dir().join("smtp_msg.tmp");
    fs::write(&tmp, msg).map_err(|e| e.to_string())?;

    let url = if cfg.port == 465 {
        format!("smtps://{}:{}", cfg.host.trim(), cfg.port)
    } else {
        format!("smtp://{}:{}", cfg.host.trim(), cfg.port.max(25))
    };
    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS", "--url", &url,
        "--user", &format!("{}:{}", cfg.username.trim(), cfg.password),
        "--mail-from", from.trim(),
        "--mail-rcpt", cfg.to.trim(),
        "--upload-file", &tmp.to_string_lossy(),
    ]);
    if cfg.port != 465 {
        cmd.arg("--ssl-reqd");
    }
    let out = cmd.output().map_err(|e| e.to_string());
    let _ = fs::remove_file(&tmp);
    let out = out?;
    if out.status.success() {
        Ok(format!("Email berhasil dikirim ke {}", cfg.to))
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

// -------- 5. Backup & Restore Manager --------
pub fn list_backups() -> Vec<serde_json::Value> {
    let mut list = Vec::new();
    if let Ok(rd) = fs::read_dir(backups_dir()) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("gz") {
                let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                list.push(json!({"name": entry.file_name().to_string_lossy(), "size": sz}));
            }
        }
    }
    list.sort_by(|a, b| b["name"].as_str().cmp(&a["name"].as_str()));
    list
}

pub fn create_backup() -> Result<String, String> {
    let fname = format!("backup-{}.tar.gz", now_secs());
    let dest = backups_dir().join(&fname);
    let mut targets = Vec::new();
    for p in ["/var/www", "/etc/nginx/sites-available", "/root/rust-panel/data/config.json", "/root/rust-panel/data/apps.json"] {
        if Path::new(p).exists() {
            targets.push(p);
        }
    }
    if targets.is_empty() {
        return Err("Belum ada folder/file untuk di-backup".into());
    }
    let out = Command::new("tar")
        .arg("-czf")
        .arg(&dest)
        .args(&targets)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(fname)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

// -------- 6. Rust App / Process Deployer --------
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppEntry {
    pub id: String,
    pub name: String,
    pub workdir: String,
    pub command: String,
    pub port: u16,
}

pub fn load_apps() -> Vec<AppEntry> {
    fs::read_to_string(apps_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_apps(apps: &[AppEntry]) -> Result<(), String> {
    let json = serde_json::to_string_pretty(apps).map_err(|e| e.to_string())?;
    fs::write(apps_path(), json).map_err(|e| e.to_string())
}

pub fn app_status_list() -> Vec<serde_json::Value> {
    load_apps()
        .into_iter()
        .map(|a| {
            let pid_file = data_dir().join(format!("app_{}.pid", a.id));
            let pid = fs::read_to_string(&pid_file)
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok())
                .filter(|&p| unsafe { libc::kill(p, 0) } == 0);
            json!({
                "id": a.id, "name": a.name, "workdir": a.workdir,
                "command": a.command, "port": a.port,
                "running": pid.is_some(), "pid": pid,
                "log_file": data_dir().join(format!("app_{}.log", a.id)).to_string_lossy(),
            })
        })
        .collect()
}

pub fn control_app(id: &str, action: &str) -> Result<String, String> {
    let apps = load_apps();
    let app = apps.into_iter().find(|a| a.id == id).ok_or("Aplikasi tidak ditemukan")?;
    let pid_file = data_dir().join(format!("app_{}.pid", app.id));
    let log_file = data_dir().join(format!("app_{}.log", app.id));

    if action == "stop" || action == "restart" {
        if let Ok(raw) = fs::read_to_string(&pid_file) {
            if let Ok(pid) = raw.trim().parse::<i32>() {
                unsafe { libc::kill(pid, libc::SIGTERM); }
            }
        }
        let _ = fs::remove_file(&pid_file);
        if action == "stop" {
            return Ok(format!("{} dihentikan.", app.name));
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }

    if action == "start" || action == "restart" {
        let cmd_str = format!(
            "cd \"{}\" && nohup {} >> \"{}\" 2>&1 & echo $! > \"{}\"",
            app.workdir, app.command, log_file.display(), pid_file.display()
        );
        let out = Command::new("bash").args(["-c", &cmd_str]).output().map_err(|e| e.to_string())?;
        if out.status.success() {
            return Ok(format!("{} dijalankan (log: {}).", app.name, log_file.display()));
        }
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }

    if action == "build" {
        let out = Command::new("bash")
            .args(["-c", &format!("source \"$HOME/.cargo/env\" 2>/dev/null || true; cd \"{}\" && cargo build --release", app.workdir)])
            .output()
            .map_err(|e| e.to_string())?;
        return Ok(format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)));
    }

    Err("Aksi tidak valid".into())
}

// -------- 7. DNS / Cloudflare API Manager --------
pub fn cf_request(cfg: &CloudflareConfig, method: &str, path: &str, body: Option<&str>) -> Result<serde_json::Value, String> {
    if cfg.api_token.trim().is_empty() || cfg.zone_id.trim().is_empty() {
        return Err("Isi Cloudflare API Token & Zone ID terlebih dahulu".into());
    }
    let url = format!("https://api.cloudflare.com/client/v4/zones/{}{}", cfg.zone_id.trim(), path);
    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS", "-X", method, &url,
        "-H", &format!("Authorization: Bearer {}", cfg.api_token.trim()),
        "-H", "Content-Type: application/json",
    ]);
    if let Some(b) = body {
        cmd.args(["-d", b]);
    }
    let out = cmd.output().map_err(|e| e.to_string())?;
    serde_json::from_slice(&out.stdout).map_err(|e| format!("Respon Cloudflare tidak valid: {}", e))
}

// -------- Existing Nginx, SSH Keys & Cron --------
pub fn list_nginx_sites() -> serde_json::Value {
    list_domains()
}

pub fn save_nginx_site(name: &str, content: &str, enable: bool) -> Result<String, String> {
    let clean: String = name.chars().filter(|c| c.is_alphanumeric() || *c == '.' || *c == '-' || *c == '_').collect();
    if clean.is_empty() { return Err("Nama site tidak valid".into()); }
    let avail = Path::new("/etc/nginx/sites-available").join(&clean);
    let enabled = Path::new("/etc/nginx/sites-enabled").join(&clean);
    fs::create_dir_all("/etc/nginx/sites-available").map_err(|e| e.to_string())?;
    fs::create_dir_all("/etc/nginx/sites-enabled").map_err(|e| e.to_string())?;
    fs::write(&avail, content).map_err(|e| e.to_string())?;
    if enable && !enabled.exists() { let _ = std::os::unix::fs::symlink(&avail, &enabled); }
    else if !enable && enabled.exists() { let _ = fs::remove_file(&enabled); }
    match Command::new("nginx").arg("-t").output() {
        Ok(o) => {
            let _ = Command::new("nginx").args(["-s", "reload"]).output();
            Ok(String::from_utf8_lossy(&o.stderr).into_owned())
        }
        Err(_) => Ok("Tersimpan (nginx belum terpasang)".into()),
    }
}

pub fn list_ssh_keys() -> Vec<String> {
    fs::read_to_string("/root/.ssh/authorized_keys")
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

pub fn add_ssh_key(key: &str) -> Result<(), String> {
    let k = key.trim();
    if !k.starts_with("ssh-") { return Err("Public key harus diawali ssh-ed25519 atau ssh-rsa".into()); }
    fs::create_dir_all("/root/.ssh").map_err(|e| e.to_string())?;
    let p = Path::new("/root/.ssh/authorized_keys");
    let mut existing = fs::read_to_string(p).unwrap_or_default();
    if !existing.ends_with('\n') && !existing.is_empty() { existing.push('\n'); }
    existing.push_str(k); existing.push('\n');
    fs::write(p, existing).map_err(|e| e.to_string())
}

pub fn list_cron_jobs() -> Vec<String> {
    match Command::new("crontab").arg("-l").output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).lines().map(|l| l.to_string()).filter(|l| !l.trim().is_empty()).collect(),
        Err(_) => vec![],
    }
}

pub fn save_cron_jobs(lines: &[String]) -> Result<(), String> {
    let body = lines.join("\n") + "\n";
    let tmp = Path::new("/tmp/rust_panel_cron.tmp");
    fs::write(tmp, body).map_err(|e| e.to_string())?;
    let status = Command::new("crontab").arg(tmp).status().map_err(|e| e.to_string())?;
    let _ = fs::remove_file(tmp);
    if status.success() { Ok(()) } else { Err("Gagal menyimpan crontab (pastikan paket cron terpasang)".into()) }
}

// -------- 8. Disk Space Usage Analyzer (Pure Rust) --------
fn calc_dir_size(path: &Path, depth: u8) -> u64 {
    if depth > 6 { return 0; }
    let s = path.to_string_lossy();
    if s.starts_with("/proc") || s.starts_with("/sys") || s.starts_with("/dev") {
        return 0;
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return 0,
    };
    if meta.file_type().is_symlink() { return 0; }
    if !meta.is_dir() { return meta.len(); }
    let mut total = 0u64;
    if let Ok(rd) = fs::read_dir(path) {
        for entry in rd.flatten() {
            total = total.saturating_add(calc_dir_size(&entry.path(), depth + 1));
        }
    }
    total
}

pub fn disk_usage_breakdown(raw_path: &str) -> Result<serde_json::Value, String> {
    let target = safe_path(if raw_path.trim().is_empty() { "/var/www" } else { raw_path });
    if !target.is_dir() {
        return Err(format!("Bukan direktori: {}", target.display()));
    }
    let mut items: Vec<serde_json::Value> = Vec::new();
    let mut grand_total = 0u64;
    let rd = fs::read_dir(&target).map_err(|e| e.to_string())?;
    for entry in rd.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_dir = p.is_dir();
        let size = calc_dir_size(&p, 0);
        grand_total = grand_total.saturating_add(size);
        items.push(json!({
            "name": name,
            "path": p.to_string_lossy(),
            "is_dir": is_dir,
            "size": size,
        }));
    }
    items.sort_by(|a, b| b["size"].as_u64().unwrap_or(0).cmp(&a["size"].as_u64().unwrap_or(0)));
    Ok(json!({
        "path": target.to_string_lossy(),
        "total": grand_total,
        "items": items,
    }))
}

// -------- 9. Directory Privacy (HTTP Basic Auth, Pure Rust SHA1 .htpasswd) --------
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirPrivacyRule {
    pub id: String,
    pub path: String,
    pub label: String,
    pub username: String,
    pub htpasswd_file: String,
}

fn privacy_db_path() -> PathBuf {
    data_dir().join("dir_privacy.json")
}

pub fn list_dir_privacy() -> Vec<DirPrivacyRule> {
    fs::read_to_string(privacy_db_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn sync_privacy_nginx(rules: &[DirPrivacyRule]) {
    let _ = fs::create_dir_all("/etc/nginx/snippets");
    let mut conf = String::from("# Auto-generated by Rust cPanel Directory Privacy\n");
    for r in rules {
        let loc = if r.path.starts_with('/') { r.path.clone() } else { format!("/{}", r.path) };
        conf.push_str(&format!(
            "location ^~ {} {{\n    auth_basic \"{}\";\n    auth_basic_user_file {};\n}}\n",
            loc,
            r.label.replace('"', ""),
            r.htpasswd_file
        ));
    }
    let _ = fs::write("/etc/nginx/snippets/rustpanel_privacy.conf", conf);
    let _ = Command::new("nginx").args(["-s", "reload"]).output();
}

pub fn save_dir_privacy(path: &str, label: &str, username: &str, password: &str) -> Result<DirPrivacyRule, String> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use sha1::{Digest, Sha1};

    let clean_path = path.trim().to_string();
    let clean_user: String = username.chars().filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-' || *c == '.').collect();
    if clean_path.is_empty() || clean_user.is_empty() || password.is_empty() {
        return Err("Path, username, dan password wajib diisi".into());
    }
    let id = format!("priv_{}", now_secs());
    let ht_dir = Path::new("/etc/nginx/htpasswd");
    fs::create_dir_all(ht_dir).map_err(|e| e.to_string())?;
    let ht_file = ht_dir.join(format!("{}.htpasswd", id));
    let mut hasher = Sha1::new();
    hasher.update(password.as_bytes());
    let digest = hasher.finalize();
    let line = format!("{}:{{SHA}}{}\n", clean_user, B64.encode(digest));
    fs::write(&ht_file, line).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&ht_file, fs::Permissions::from_mode(0o644));

    let rule = DirPrivacyRule {
        id,
        path: clean_path,
        label: if label.trim().is_empty() { "Restricted Area".into() } else { label.trim().into() },
        username: clean_user,
        htpasswd_file: ht_file.to_string_lossy().into_owned(),
    };
    let mut rules = list_dir_privacy();
    rules.push(rule.clone());
    let _ = fs::write(privacy_db_path(), serde_json::to_string_pretty(&rules).unwrap_or_default());
    sync_privacy_nginx(&rules);
    Ok(rule)
}

pub fn delete_dir_privacy(id: &str) -> Result<(), String> {
    let mut rules = list_dir_privacy();
    if let Some(r) = rules.iter().find(|x| x.id == id) {
        let _ = fs::remove_file(&r.htpasswd_file);
    }
    rules.retain(|x| x.id != id);
    let _ = fs::write(privacy_db_path(), serde_json::to_string_pretty(&rules).unwrap_or_default());
    sync_privacy_nginx(&rules);
    Ok(())
}

// -------- 10. Domain Redirects (301 / 302, Pure Rust) --------
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectRule {
    pub id: String,
    pub domain: String,
    pub source_path: String,
    pub target_url: String,
    pub code: u16,
}

fn redirects_db_path() -> PathBuf {
    data_dir().join("redirects.json")
}

pub fn list_redirects() -> Vec<RedirectRule> {
    fs::read_to_string(redirects_db_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn sync_redirects_nginx(rules: &[RedirectRule]) {
    let _ = fs::create_dir_all("/etc/nginx/snippets");
    let mut conf = String::from("# Auto-generated by Rust cPanel Redirects\n");
    for r in rules {
        let sp = if r.source_path.starts_with('/') { r.source_path.clone() } else { format!("/{}", r.source_path) };
        let code = if r.code == 302 { 302 } else { 301 };
        conf.push_str(&format!(
            "location = {} {{ return {} {}; }}\n",
            sp, code, r.target_url
        ));
    }
    let _ = fs::write("/etc/nginx/snippets/rustpanel_redirects.conf", conf);
    let _ = Command::new("nginx").args(["-s", "reload"]).output();
}

pub fn save_redirect(domain: &str, source_path: &str, target_url: &str, code: u16) -> Result<RedirectRule, String> {
    let dom = domain.trim().to_string();
    let sp = if source_path.trim().is_empty() { "/".into() } else { source_path.trim().to_string() };
    let tgt = target_url.trim().to_string();
    if tgt.is_empty() || (!tgt.starts_with("http://") && !tgt.starts_with("https://") && !tgt.starts_with('/')) {
        return Err("Target URL harus diawali http://, https://, atau /".into());
    }
    let rule = RedirectRule {
        id: format!("red_{}", now_secs()),
        domain: if dom.is_empty() { "all".into() } else { dom },
        source_path: sp,
        target_url: tgt,
        code: if code == 302 { 302 } else { 301 },
    };
    let mut rules = list_redirects();
    rules.push(rule.clone());
    let _ = fs::write(redirects_db_path(), serde_json::to_string_pretty(&rules).unwrap_or_default());
    sync_redirects_nginx(&rules);
    Ok(rule)
}

pub fn delete_redirect(id: &str) -> Result<(), String> {
    let mut rules = list_redirects();
    rules.retain(|x| x.id != id);
    let _ = fs::write(redirects_db_path(), serde_json::to_string_pretty(&rules).unwrap_or_default());
    sync_redirects_nginx(&rules);
    Ok(())
}

// -------- 11. Custom Error Pages (400, 401, 403, 404, 500, 503 — Pure Rust) --------
fn error_pages_dir() -> PathBuf {
    PathBuf::from("/var/www/error_pages")
}

pub fn get_error_page(code: &str) -> Result<serde_json::Value, String> {
    let allowed = ["400", "401", "403", "404", "500", "503"];
    if !allowed.contains(&code) {
        return Err("Kode error didukung: 400, 401, 403, 404, 500, 503".into());
    }
    let file = error_pages_dir().join(format!("{}.html", code));
    let exists = file.exists();
    let html = fs::read_to_string(&file).unwrap_or_else(|_| {
        format!(
            "<!DOCTYPE html>\n<html lang=\"id\"><head><meta charset=\"UTF-8\"><title>Error {}</title>\n<style>body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#141923;color:#f1f5f9;font-family:system-ui,sans-serif}}.box{{background:#1c2333;border:1px solid #2a3346;border-radius:12px;padding:36px 44px;text-align:center}}h1{{margin:0 0 8px;font-size:48px;color:#ff6c2c}}p{{color:#94a3b8}}</style></head>\n<body><div class=\"box\"><h1>{}</h1><p>Halaman tidak dapat diproses oleh server.</p></div></body></html>\n",
            code, code
        )
    });
    Ok(json!({ "code": code, "exists": exists, "path": file.to_string_lossy(), "html": html }))
}

pub fn save_error_page(code: &str, html: &str) -> Result<String, String> {
    let allowed = ["400", "401", "403", "404", "500", "503"];
    if !allowed.contains(&code) {
        return Err("Kode error tidak valid".into());
    }
    let dir = error_pages_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let file = dir.join(format!("{}.html", code));
    fs::write(&file, html).map_err(|e| e.to_string())?;

    let _ = fs::create_dir_all("/etc/nginx/snippets");
    let mut snippet = String::from("# Auto-generated by Rust cPanel Custom Error Pages\n");
    for c in allowed {
        if dir.join(format!("{}.html", c)).exists() {
            snippet.push_str(&format!("error_page {} /error_pages/{}.html;\n", c, c));
        }
    }
    snippet.push_str("location ^~ /error_pages/ {\n    root /var/www;\n    internal;\n}\n");
    let _ = fs::write("/etc/nginx/snippets/rustpanel_errors.conf", snippet);
    let _ = Command::new("nginx").args(["-s", "reload"]).output();
    Ok(file.to_string_lossy().into_owned())
}
