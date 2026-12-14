use axum::{
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use crate::config::data_dir;
use crate::security::audit_log;
use crate::state::{real_client_ip, require_auth, AppState};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        // PHP Version & php.ini Manager
        .route("/api/cpanel/runtimes/php", get(api_php_info))
        .route("/api/cpanel/runtimes/php/ini", post(api_php_ini_save))
        .route("/api/cpanel/runtimes/php/action", post(api_php_action))
        // Node.js Runtime Manager
        .route("/api/cpanel/runtimes/node", get(api_node_info).post(api_node_save))
        .route("/api/cpanel/runtimes/node/action", post(api_node_action))
        // Rust Toolchain Manager
        .route("/api/cpanel/runtimes/rust", get(api_rust_info).post(api_rust_save))
        .route("/api/cpanel/runtimes/rust/action", post(api_rust_action))
        // Per-Project Runtime Version Selector (PHP / Node.js / Rust)
        .route("/api/cpanel/runtimes/projects", get(api_projects_list).post(api_projects_set))
        .route("/api/cpanel/runtimes/projects/delete", post(api_projects_delete))
}

fn run_sh(cmd: &str) -> (bool, String) {
    match Command::new("bash")
        .args([
            "-c",
            &format!(
                "export PATH=\"$HOME/.cargo/bin:$HOME/.nvm/versions/node/$(ls $HOME/.nvm/versions/node 2>/dev/null | tail -n1)/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"; {}",
                cmd
            ),
        ])
        .output()
    {
        Ok(o) => {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            let e = String::from_utf8_lossy(&o.stderr);
            if !e.trim().is_empty() {
                if !s.is_empty() && !s.ends_with('\n') {
                    s.push('\n');
                }
                s.push_str(&e);
            }
            (o.status.success(), s.trim().to_string())
        }
        Err(e) => (false, e.to_string()),
    }
}

// =========================================================================
// 1. PHP VERSION & php.ini MANAGER (Ezyro Alter PHP Config + MultiPHP INI)
// =========================================================================

fn detect_php_versions() -> Vec<String> {
    let mut vers = Vec::new();
    if let Ok(rd) = fs::read_dir("/etc/php") {
        for e in rd.flatten() {
            if e.path().is_dir() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                    vers.push(name);
                }
            }
        }
    }
    vers.sort();
    vers
}

fn find_php_ini(ver: &str) -> Option<String> {
    let candidates = [
        format!("/etc/php/{}/fpm/php.ini", ver),
        format!("/etc/php/{}/cli/php.ini", ver),
        format!("/etc/php/{}/apache2/php.ini", ver),
        "/etc/php.ini".to_string(),
    ];
    for c in candidates {
        if Path::new(&c).exists() {
            return Some(c);
        }
    }
    None
}

fn parse_ini_values(content: &str) -> HashMap<String, String> {
    let keys = [
        "display_errors",
        "display_startup_errors",
        "log_errors",
        "expose_php",
        "file_uploads",
        "allow_url_fopen",
        "allow_url_include",
        "short_open_tag",
        "cgi.fix_pathinfo",
        "session.cookie_httponly",
        "session.use_strict_mode",
        "opcache.enable",
        "opcache.memory_consumption",
        "realpath_cache_size",
        "output_buffering",
        "memory_limit",
        "upload_max_filesize",
        "post_max_size",
        "max_execution_time",
        "max_input_vars",
        "date.timezone",
    ];
    let mut map = HashMap::new();
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with(';') || t.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim();
            if keys.contains(&key) {
                let val = v.split(';').next().unwrap_or("").trim().trim_matches('"').to_string();
                map.insert(key.to_string(), val);
            }
        }
    }
    map
}

fn update_ini_content(content: &str, updates: &HashMap<String, String>) -> String {
    let mut remaining = updates.clone();
    let mut out_lines: Vec<String> = Vec::new();
    for line in content.lines() {
        let t = line.trim();
        let uncommented = t.trim_start_matches(';').trim();
        let mut replaced = false;
        if let Some((k, _)) = uncommented.split_once('=') {
            let key = k.trim();
            if let Some(new_val) = remaining.get(key) {
                // Only replace active lines, or commented exact directive lines if not yet replaced
                if !t.starts_with(';') || uncommented.starts_with(&format!("{} =", key)) || uncommented.starts_with(&format!("{}=", key)) {
                    out_lines.push(format!("{} = {}", key, new_val));
                    remaining.remove(key);
                    replaced = true;
                }
            }
        }
        if !replaced {
            out_lines.push(line.to_string());
        }
    }
    if !remaining.is_empty() {
        out_lines.push("\n; Added by Rust cPanel PHP Manager".to_string());
        for (k, v) in remaining {
            out_lines.push(format!("{} = {}", k, v));
        }
    }
    out_lines.join("\n") + "\n"
}

async fn api_php_info(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let req_ver = q.get("version").cloned().unwrap_or_default();
    let res = tokio::task::spawn_blocking(move || {
        let versions = detect_php_versions();
        let (has_php, php_v) = run_sh("php -v 2>/dev/null | head -n 1");
        let active_ver = if !req_ver.is_empty() && versions.contains(&req_ver) {
            req_ver
        } else {
            versions.last().cloned().unwrap_or_default()
        };
        let ini_path = if active_ver.is_empty() { None } else { find_php_ini(&active_ver) };
        let ini_values = ini_path
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .map(|c| parse_ini_values(&c))
            .unwrap_or_default();
        let (_, mods_raw) = run_sh("php -m 2>/dev/null | grep -v '^\\[' | grep -v '^$'");
        let modules: Vec<String> = mods_raw.lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        serde_json::json!({
            "installed": has_php && !php_v.is_empty(),
            "cli_version": if php_v.is_empty() { "Belum terpasang".into() } else { php_v },
            "versions": versions,
            "selected_version": active_ver,
            "ini_path": ini_path.unwrap_or_default(),
            "ini": ini_values,
            "modules": modules,
        })
    })
    .await
    .unwrap_or_else(|_| serde_json::json!({"installed": false}));
    Json(res).into_response()
}

#[derive(Deserialize)]
struct PhpIniSaveReq {
    version: String,
    settings: HashMap<String, String>,
}

async fn api_php_ini_save(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<PhpIniSaveReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let ip = real_client_ip(&headers, addr);
    let ver: String = body.version.chars().filter(|c| c.is_ascii_digit() || *c == '.').collect();
    if ver.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "Versi PHP tidak valid (install PHP terlebih dahulu)"}))).into_response();
    }
    // Sanitize values to prevent newline injection in php.ini
    let mut clean_map = HashMap::new();
    for (k, v) in body.settings {
        let ck: String = k.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.').collect();
        let cv: String = v.chars().filter(|c| !['\n', '\r', ';'].contains(c)).collect();
        if !ck.is_empty() {
            clean_map.insert(ck, cv.trim().to_string());
        }
    }
    let targets = [
        format!("/etc/php/{}/fpm/php.ini", ver),
        format!("/etc/php/{}/cli/php.ini", ver),
    ];
    let mut updated_paths = Vec::new();
    for p in targets {
        if Path::new(&p).exists() {
            if let Ok(raw) = fs::read_to_string(&p) {
                let next = update_ini_content(&raw, &clean_map);
                if fs::write(&p, next).is_ok() {
                    updated_paths.push(p);
                }
            }
        }
    }
    if updated_paths.is_empty() {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"detail": "File php.ini tidak ditemukan untuk versi tersebut"}))).into_response();
    }
    // Reload php-fpm if running
    let _ = run_sh(&format!("pkill -USR2 -f 'php-fpm: master process.*{}' 2>/dev/null || true", ver));
    audit_log("php_ini_save", &sess.username, &ip, &updated_paths.join(", "));
    Json(serde_json::json!({"ok": true, "updated": updated_paths})).into_response()
}

#[derive(Deserialize)]
struct PhpActionReq {
    action: String, // "install_php", "switch_version", "install_ext", "toggle_ext"
    #[serde(default)]
    target: String,
    #[serde(default)]
    enable: bool,
}

async fn api_php_action(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<PhpActionReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let ip = real_client_ip(&headers, addr);
    let clean_target: String = body.target.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_').collect();
    let act = body.action.clone();
    let en = body.enable;

    let (ok, out) = tokio::task::spawn_blocking(move || match act.as_str() {
        "install_php" => {
            let pkg = if clean_target.is_empty() {
                "php-fpm php-cli php-mysql php-sqlite3 php-curl php-mbstring php-xml php-zip".to_string()
            } else {
                format!("php{}-fpm php{}-cli php{}-mysql php{}-sqlite3 php{}-curl php{}-mbstring php{}-xml php{}-zip", clean_target, clean_target, clean_target, clean_target, clean_target, clean_target, clean_target, clean_target)
            };
            run_sh(&format!("DEBIAN_FRONTEND=noninteractive apt-get update -qq && apt-get install -y {}", pkg))
        }
        "switch_version" => {
            if clean_target.is_empty() { return (false, "Pilih versi PHP".into()); }
            run_sh(&format!("update-alternatives --set php /usr/bin/php{} 2>&1 || ln -sf /usr/bin/php{} /usr/bin/php", clean_target, clean_target))
        }
        "install_ext" => {
            if clean_target.is_empty() { return (false, "Nama ekstensi kosong".into()); }
            run_sh(&format!("DEBIAN_FRONTEND=noninteractive apt-get install -y php-{}", clean_target))
        }
        "toggle_ext" => {
            if clean_target.is_empty() { return (false, "Nama ekstensi kosong".into()); }
            let cmd = if en { format!("phpenmod {}", clean_target) } else { format!("phpdismod {}", clean_target) };
            run_sh(&cmd)
        }
        "apply_modern_preset" => {
            let ver = if clean_target.is_empty() {
                detect_php_versions().last().cloned().unwrap_or_default()
            } else {
                clean_target.clone()
            };
            if ver.is_empty() {
                return (false, "PHP belum terpasang di server".into());
            }
            let preset_pairs: [(&str, &str); 21] = [
                ("expose_php", "Off"),
                ("display_errors", "Off"),
                ("display_startup_errors", "Off"),
                ("log_errors", "On"),
                ("file_uploads", "On"),
                ("allow_url_fopen", "On"),
                ("allow_url_include", "Off"),
                ("short_open_tag", "Off"),
                ("cgi.fix_pathinfo", "0"),
                ("session.cookie_httponly", "1"),
                ("session.cookie_samesite", "Lax"),
                ("session.use_strict_mode", "1"),
                ("session.use_only_cookies", "1"),
                ("output_buffering", "4096"),
                ("memory_limit", "256M"),
                ("upload_max_filesize", "64M"),
                ("post_max_size", "64M"),
                ("max_execution_time", "120"),
                ("max_input_vars", "5000"),
                ("date.timezone", "Asia/Jakarta"),
                ("opcache.enable", "1"),
            ];
            let mut map = HashMap::new();
            for (k, v) in preset_pairs {
                map.insert(k.to_string(), v.to_string());
            }
            map.insert("opcache.memory_consumption".into(), "128".into());
            map.insert("realpath_cache_size".into(), "4096K".into());

            let fpm_ini = format!("/etc/php/{}/fpm/php.ini", ver);
            let mut applied = Vec::new();
            if let Ok(raw) = fs::read_to_string(&fpm_ini) {
                let next = update_ini_content(&raw, &map);
                if fs::write(&fpm_ini, next).is_ok() {
                    applied.push(fpm_ini);
                }
            }
            let conf_d = format!("/etc/php/{}/fpm/conf.d/99-rustpanel-modern.ini", ver);
            let modern_conf = "; Rust cPanel - Modern Production Web Standard\nexpose_php = Off\ndisplay_errors = Off\ndisplay_startup_errors = Off\nlog_errors = On\nerror_reporting = E_ALL & ~E_DEPRECATED & ~E_STRICT\ndefault_charset = \"UTF-8\"\ndate.timezone = Asia/Jakarta\nmemory_limit = 256M\nupload_max_filesize = 64M\npost_max_size = 64M\nmax_execution_time = 120\nmax_input_time = 60\nmax_input_vars = 5000\nmax_file_uploads = 50\noutput_buffering = 4096\nfile_uploads = On\nallow_url_fopen = On\nallow_url_include = Off\nshort_open_tag = Off\ncgi.fix_pathinfo = 0\nsession.cookie_httponly = 1\nsession.cookie_samesite = Lax\nsession.use_strict_mode = 1\nsession.use_only_cookies = 1\nrealpath_cache_size = 4096K\nrealpath_cache_ttl = 600\nopcache.enable = 1\nopcache.memory_consumption = 128\nopcache.interned_strings_buffer = 16\nopcache.max_accelerated_files = 10000\nopcache.revalidate_freq = 2\nopcache.validate_timestamps = 1\nopcache.save_comments = 1\n";
            if fs::write(&conf_d, modern_conf).is_ok() {
                applied.push(conf_d);
            }
            let _ = run_sh(&format!("pkill -USR2 -f 'php-fpm: master process.*{}' 2>/dev/null || true", ver));
            (true, format!("Standar Web Modern diterapkan ke PHP {}:\n{}", ver, applied.join("\n")))
        }
        _ => (false, "Aksi PHP tidak dikenal".into()),
    })
    .await
    .unwrap_or((false, "Task error".into()));

    audit_log("php_action", &sess.username, &ip, &format!("{} {}", body.action, body.target));
    if ok {
        Json(serde_json::json!({"ok": true, "output": out})).into_response()
    } else {
        (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": out}))).into_response()
    }
}

// =========================================================================
// 2. NODE.JS RUNTIME & ENV MANAGER
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NodeRuntimeConfig {
    node_env: String,
    max_old_space_mb: u32,
    uv_threadpool_size: u32,
    tls_reject_unauthorized: bool,
    npm_loglevel: String,
}

impl Default for NodeRuntimeConfig {
    fn default() -> Self {
        Self {
            node_env: "production".into(),
            max_old_space_mb: 512,
            uv_threadpool_size: 4,
            tls_reject_unauthorized: true,
            npm_loglevel: "warn".into(),
        }
    }
}

fn load_node_cfg() -> NodeRuntimeConfig {
    fs::read_to_string(data_dir().join("node_runtime.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

async fn api_node_info(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let res = tokio::task::spawn_blocking(|| {
        let (has_node, node_v) = run_sh("node -v 2>/dev/null");
        let (_, npm_v) = run_sh("npm -v 2>/dev/null");
        let (_, pm2_v) = run_sh("pm2 -v 2>/dev/null");
        let (_, pnpm_v) = run_sh("pnpm -v 2>/dev/null");
        let (_, nvm_list) = run_sh("[ -s \"$HOME/.nvm/nvm.sh\" ] && . \"$HOME/.nvm/nvm.sh\" && nvm ls --no-colors 2>/dev/null | head -n 15 || true");
        serde_json::json!({
            "installed": has_node && !node_v.is_empty(),
            "node_version": if node_v.is_empty() { "Belum terpasang".into() } else { node_v },
            "npm_version": if npm_v.is_empty() { "N/A".into() } else { npm_v },
            "pm2_version": if pm2_v.is_empty() { "Belum terpasang".into() } else { pm2_v },
            "pnpm_version": if pnpm_v.is_empty() { "Belum terpasang".into() } else { pnpm_v },
            "nvm_versions": nvm_list,
            "config": load_node_cfg(),
        })
    })
    .await
    .unwrap_or_else(|_| serde_json::json!({"installed": false}));
    Json(res).into_response()
}

async fn api_node_save(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<NodeRuntimeConfig>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let ip = real_client_ip(&headers, addr);
    let _ = fs::create_dir_all(data_dir());
    let _ = fs::write(data_dir().join("node_runtime.json"), serde_json::to_string_pretty(&body).unwrap_or_default());
    let profile_sh = format!(
        "# Auto-generated by Rust cPanel Node.js Manager\nexport NODE_ENV=\"{}\"\nexport NODE_OPTIONS=\"--max-old-space-size={}\"\nexport UV_THREADPOOL_SIZE=\"{}\"\nexport NODE_TLS_REJECT_UNAUTHORIZED=\"{}\"\nexport NPM_CONFIG_LOGLEVEL=\"{}\"\n",
        if body.node_env == "development" { "development" } else { "production" },
        body.max_old_space_mb.clamp(128, 8192),
        body.uv_threadpool_size.clamp(1, 64),
        if body.tls_reject_unauthorized { "1" } else { "0" },
        if ["silent", "warn", "info"].contains(&body.npm_loglevel.as_str()) { body.npm_loglevel.as_str() } else { "warn" },
    );
    let _ = fs::create_dir_all("/etc/profile.d");
    let _ = fs::write("/etc/profile.d/rustpanel_node.sh", profile_sh);
    audit_log("node_config_save", &sess.username, &ip, &body.node_env);
    Json(serde_json::json!({"ok": true, "path": "/etc/profile.d/rustpanel_node.sh"})).into_response()
}

#[derive(Deserialize)]
struct RuntimeActionReq {
    action: String,
    #[serde(default)]
    target: String,
}

async fn api_node_action(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<RuntimeActionReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let ip = real_client_ip(&headers, addr);
    let clean_t: String = body.target.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_').collect();
    let act = body.action.clone();
    let (ok, out) = tokio::task::spawn_blocking(move || match act.as_str() {
        "install_node" => run_sh("DEBIAN_FRONTEND=noninteractive apt-get update -qq && apt-get install -y nodejs npm"),
        "install_global" => {
            if !["pm2", "pnpm", "yarn", "typescript", "nodemon"].contains(&clean_t.as_str()) {
                return (false, "Paket global didukung: pm2, pnpm, yarn, typescript, nodemon".into());
            }
            run_sh(&format!("npm install -g {}", clean_t))
        }
        "nvm_use" => {
            if clean_t.is_empty() { return (false, "Masukkan versi Node (mis. 20 atau 22)".into()); }
            run_sh(&format!("[ -s \"$HOME/.nvm/nvm.sh\" ] && . \"$HOME/.nvm/nvm.sh\" && nvm install {} && nvm alias default {}", clean_t, clean_t))
        }
        _ => (false, "Aksi Node.js tidak dikenal".into()),
    })
    .await
    .unwrap_or((false, "Task error".into()));

    audit_log("node_action", &sess.username, &ip, &format!("{} {}", body.action, body.target));
    if ok {
        Json(serde_json::json!({"ok": true, "output": out})).into_response()
    } else {
        (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": out}))).into_response()
    }
}

// =========================================================================
// 3. RUST TOOLCHAIN & CARGO CONFIG MANAGER
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RustRuntimeConfig {
    rust_log: String,
    rust_backtrace: String,
    cargo_build_jobs: u32,
    cargo_incremental: bool,
    cargo_offline: bool,
}

impl Default for RustRuntimeConfig {
    fn default() -> Self {
        Self {
            rust_log: "info".into(),
            rust_backtrace: "1".into(),
            cargo_build_jobs: 2,
            cargo_incremental: true,
            cargo_offline: false,
        }
    }
}

fn load_rust_cfg() -> RustRuntimeConfig {
    fs::read_to_string(data_dir().join("rust_runtime.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

async fn api_rust_info(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let res = tokio::task::spawn_blocking(|| {
        let (has_rust, rustc_v) = run_sh("rustc -V 2>/dev/null");
        let (_, cargo_v) = run_sh("cargo -V 2>/dev/null");
        let (_, toolchains) = run_sh("rustup toolchain list 2>/dev/null");
        let (_, components) = run_sh("rustup component list --installed 2>/dev/null");
        serde_json::json!({
            "installed": has_rust && !rustc_v.is_empty(),
            "rustc_version": if rustc_v.is_empty() { "Belum terpasang".into() } else { rustc_v },
            "cargo_version": if cargo_v.is_empty() { "N/A".into() } else { cargo_v },
            "toolchains": toolchains.lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect::<Vec<_>>(),
            "components": components.lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect::<Vec<_>>(),
            "config": load_rust_cfg(),
        })
    })
    .await
    .unwrap_or_else(|_| serde_json::json!({"installed": false}));
    Json(res).into_response()
}

async fn api_rust_save(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<RustRuntimeConfig>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let ip = real_client_ip(&headers, addr);
    let _ = fs::create_dir_all(data_dir());
    let _ = fs::write(data_dir().join("rust_runtime.json"), serde_json::to_string_pretty(&body).unwrap_or_default());

    let log_lvl = if ["error", "warn", "info", "debug", "trace"].contains(&body.rust_log.as_str()) { body.rust_log.as_str() } else { "info" };
    let bt = if ["0", "1", "full"].contains(&body.rust_backtrace.as_str()) { body.rust_backtrace.as_str() } else { "1" };
    let jobs = body.cargo_build_jobs.clamp(1, 16);

    let profile_sh = format!(
        "# Auto-generated by Rust cPanel Rust Manager\nexport RUST_LOG=\"{}\"\nexport RUST_BACKTRACE=\"{}\"\nexport CARGO_BUILD_JOBS=\"{}\"\nexport CARGO_INCREMENTAL=\"{}\"\nexport CARGO_NET_OFFLINE=\"{}\"\n",
        log_lvl, bt, jobs, if body.cargo_incremental { "1" } else { "0" }, if body.cargo_offline { "true" } else { "false" }
    );
    let _ = fs::create_dir_all("/etc/profile.d");
    let _ = fs::write("/etc/profile.d/rustpanel_rust.sh", profile_sh);

    let _ = fs::create_dir_all("/root/.cargo");
    let cargo_toml = format!(
        "# Auto-generated by Rust cPanel\n[build]\njobs = {}\nincremental = {}\n\n[net]\noffline = {}\n",
        jobs, body.cargo_incremental, body.cargo_offline
    );
    let _ = fs::write("/root/.cargo/config.toml", cargo_toml);

    audit_log("rust_config_save", &sess.username, &ip, &format!("log={} jobs={}", log_lvl, jobs));
    Json(serde_json::json!({"ok": true, "path": "/root/.cargo/config.toml"})).into_response()
}

async fn api_rust_action(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<RuntimeActionReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let ip = real_client_ip(&headers, addr);
    let clean_t: String = body.target.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.').collect();
    let act = body.action.clone();
    let (ok, out) = tokio::task::spawn_blocking(move || match act.as_str() {
        "switch_toolchain" => {
            if !["stable", "nightly", "beta"].contains(&clean_t.as_str()) {
                return (false, "Toolchain didukung: stable, nightly, beta".into());
            }
            run_sh(&format!("rustup toolchain install {} && rustup default {}", clean_t, clean_t))
        }
        "update" => run_sh("rustup update"),
        "add_component" => {
            if !["rustfmt", "clippy", "rust-src"].contains(&clean_t.as_str()) {
                return (false, "Komponen didukung: rustfmt, clippy, rust-src".into());
            }
            run_sh(&format!("rustup component add {}", clean_t))
        }
        "remove_component" => {
            if !["rustfmt", "clippy", "rust-src"].contains(&clean_t.as_str()) {
                return (false, "Komponen didukung: rustfmt, clippy, rust-src".into());
            }
            run_sh(&format!("rustup component remove {}", clean_t))
        }
        _ => (false, "Aksi Rust tidak dikenal".into()),
    })
    .await
    .unwrap_or((false, "Task error".into()));

    audit_log("rust_action", &sess.username, &ip, &format!("{} {}", body.action, body.target));
    if ok {
        Json(serde_json::json!({"ok": true, "output": out})).into_response()
    } else {
        (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": out}))).into_response()
    }
}

// =========================================================================
// 4. PER-PROJECT RUNTIME VERSION SELECTOR (PHP / Node.js / Rust)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProjectRuntimeEntry {
    name: String,
    path: String,
    #[serde(default)]
    php_version: String,
    #[serde(default)]
    node_version: String,
    #[serde(default)]
    rust_version: String,
    #[serde(default)]
    nginx_synced: bool,
}

fn load_saved_projects() -> Vec<ProjectRuntimeEntry> {
    fs::read_to_string(data_dir().join("project_runtimes.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_projects(list: &[ProjectRuntimeEntry]) {
    let _ = fs::create_dir_all(data_dir());
    let _ = fs::write(
        data_dir().join("project_runtimes.json"),
        serde_json::to_string_pretty(list).unwrap_or_default(),
    );
}

fn read_project_files(entry: &mut ProjectRuntimeEntry) {
    let base = Path::new(&entry.path);
    if let Ok(v) = fs::read_to_string(base.join(".php-version")) {
        let t = v.trim().to_string();
        if !t.is_empty() {
            entry.php_version = t;
        }
    }
    if let Ok(v) = fs::read_to_string(base.join(".nvmrc"))
        .or_else(|_| fs::read_to_string(base.join(".node-version")))
    {
        let t = v.trim().to_string();
        if !t.is_empty() {
            entry.node_version = t;
        }
    }
    if let Ok(v) = fs::read_to_string(base.join("rust-toolchain.toml")) {
        for line in v.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("channel") {
                if let Some((_, val)) = rest.split_once('=') {
                    let ch = val.trim().trim_matches('"').trim_matches('\'').to_string();
                    if !ch.is_empty() {
                        entry.rust_version = ch;
                    }
                }
            }
        }
    }
    let vhost = format!("/etc/nginx/sites-available/{}", entry.name);
    entry.nginx_synced = Path::new(&vhost).exists();
}

fn detect_node_versions() -> Vec<String> {
    let mut vers = Vec::new();
    let (_, cur) = run_sh("node -v 2>/dev/null");
    if !cur.is_empty() {
        vers.push(cur);
    }
    let (_, nvm_raw) = run_sh("ls -1 $HOME/.nvm/versions/node 2>/dev/null || true");
    for line in nvm_raw.lines() {
        let v = line.trim().to_string();
        if !v.is_empty() && !vers.contains(&v) {
            vers.push(v);
        }
    }
    for common in ["22", "20", "18"] {
        if !vers.iter().any(|x| x == common) {
            vers.push(common.to_string());
        }
    }
    vers
}

fn detect_rust_toolchains() -> Vec<String> {
    let mut list = Vec::new();
    let (_, raw) = run_sh("rustup toolchain list 2>/dev/null");
    for line in raw.lines() {
        let first = line.split_whitespace().next().unwrap_or("").trim().to_string();
        if !first.is_empty() && !list.contains(&first) {
            list.push(first);
        }
    }
    for ch in ["stable", "nightly", "beta"] {
        if !list.iter().any(|x| x == ch) {
            list.push(ch.to_string());
        }
    }
    list
}

async fn api_projects_list(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) {
        return e.into_response();
    }
    let res = tokio::task::spawn_blocking(|| {
        let mut projects = load_saved_projects();
        // Auto-discover directories inside /var/www
        if let Ok(rd) = fs::read_dir("/var/www") {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    let path_str = p.to_string_lossy().into_owned();
                    let name = e.file_name().to_string_lossy().into_owned();
                    if name.starts_with('.') || name == "html" {
                        continue;
                    }
                    if !projects.iter().any(|x| x.path == path_str) {
                        projects.push(ProjectRuntimeEntry {
                            name,
                            path: path_str,
                            php_version: String::new(),
                            node_version: String::new(),
                            rust_version: String::new(),
                            nginx_synced: false,
                        });
                    }
                }
            }
        }
        for p in &mut projects {
            read_project_files(p);
        }
        projects.sort_by(|a, b| a.name.cmp(&b.name));
        serde_json::json!({
            "projects": projects,
            "php_versions": detect_php_versions(),
            "node_versions": detect_node_versions(),
            "rust_toolchains": detect_rust_toolchains(),
        })
    })
    .await
    .unwrap_or_else(|_| serde_json::json!({"projects": []}));
    Json(res).into_response()
}

#[derive(Deserialize)]
struct ProjectSetReq {
    path: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    php_version: Option<String>,
    #[serde(default)]
    node_version: Option<String>,
    #[serde(default)]
    rust_version: Option<String>,
}

fn clean_ver(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect()
}

fn update_nginx_php_sock(site_name: &str, php_ver: &str) -> bool {
    let vhost = format!("/etc/nginx/sites-available/{}", site_name);
    let Ok(raw) = fs::read_to_string(&vhost) else {
        return false;
    };
    let mut changed = false;
    let mut out = Vec::new();
    for line in raw.lines() {
        if line.contains("fastcgi_pass") && line.contains("php") && line.contains("-fpm.sock") {
            let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
            out.push(format!("{}fastcgi_pass unix:/run/php/php{}-fpm.sock;", indent, php_ver));
            changed = true;
        } else {
            out.push(line.to_string());
        }
    }
    if changed {
        if fs::write(&vhost, out.join("\n") + "\n").is_ok() {
            let (ok, _) = run_sh("nginx -t && nginx -s reload");
            return ok;
        }
    }
    false
}

async fn api_projects_set(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<ProjectSetReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let ip = real_client_ip(&headers, addr);
    let raw_path = body.path.trim().trim_end_matches('/').to_string();
    if !raw_path.starts_with('/') || raw_path.contains("..") || raw_path.len() < 2 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "Path project harus absolut (mis. /var/www/proyek-saya)"})),
        )
            .into_response();
    }
    let proj_dir = Path::new(&raw_path);
    if !proj_dir.exists() {
        if raw_path.starts_with("/var/www/") || raw_path.starts_with("/root/") {
            if let Err(e) = fs::create_dir_all(proj_dir) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"detail": format!("Gagal membuat folder: {}", e)})),
                )
                    .into_response();
            }
        } else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"detail": "Folder project tidak ditemukan"})),
            )
                .into_response();
        }
    }

    let proj_name = if body.name.trim().is_empty() {
        proj_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "project".into())
    } else {
        clean_ver(body.name.trim())
    };

    let mut notes: Vec<String> = Vec::new();
    let mut projects = load_saved_projects();
    let idx = projects.iter().position(|x| x.path == raw_path);
    let mut entry = idx
        .map(|i| projects[i].clone())
        .unwrap_or_else(|| ProjectRuntimeEntry {
            name: proj_name.clone(),
            path: raw_path.clone(),
            php_version: String::new(),
            node_version: String::new(),
            rust_version: String::new(),
            nginx_synced: false,
        });
    read_project_files(&mut entry);

    if let Some(pv) = body.php_version {
        let v = clean_ver(&pv);
        if v.is_empty() || v == "default" {
            let _ = fs::remove_file(proj_dir.join(".php-version"));
            entry.php_version.clear();
            notes.push("PHP: default server".into());
        } else {
            let _ = fs::write(proj_dir.join(".php-version"), format!("{}\n", v));
            entry.php_version = v.clone();
            if update_nginx_php_sock(&entry.name, &v) {
                notes.push(format!("PHP {} (.php-version + Nginx reload OK)", v));
            } else {
                notes.push(format!("PHP {} (.php-version disimpan)", v));
            }
        }
    }

    if let Some(nv) = body.node_version {
        let v = clean_ver(&nv);
        if v.is_empty() || v == "default" {
            let _ = fs::remove_file(proj_dir.join(".nvmrc"));
            let _ = fs::remove_file(proj_dir.join(".node-version"));
            entry.node_version.clear();
            notes.push("Node.js: default server".into());
        } else {
            let _ = fs::write(proj_dir.join(".nvmrc"), format!("{}\n", v));
            let _ = fs::write(proj_dir.join(".node-version"), format!("{}\n", v));
            entry.node_version = v.clone();
            notes.push(format!("Node.js {} (.nvmrc & .node-version disimpan)", v));
        }
    }

    if let Some(rv) = body.rust_version {
        let v = clean_ver(&rv);
        if v.is_empty() || v == "default" {
            let _ = fs::remove_file(proj_dir.join("rust-toolchain.toml"));
            entry.rust_version.clear();
            notes.push("Rust: default server".into());
        } else {
            let toml = format!("# Managed by Rust cPanel\n[toolchain]\nchannel = \"{}\"\n", v);
            let _ = fs::write(proj_dir.join("rust-toolchain.toml"), toml);
            entry.rust_version = v.clone();
            notes.push(format!("Rust {} (rust-toolchain.toml disimpan)", v));
        }
    }

    if let Some(i) = idx {
        projects[i] = entry.clone();
    } else {
        projects.push(entry.clone());
    }
    save_projects(&projects);

    let summary = notes.join(" • ");
    audit_log("project_runtime_set", &sess.username, &ip, &format!("{} => {}", raw_path, summary));
    Json(serde_json::json!({"ok": true, "project": entry, "summary": summary})).into_response()
}

#[derive(Deserialize)]
struct ProjectDelReq {
    path: String,
}

async fn api_projects_delete(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<ProjectDelReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let ip = real_client_ip(&headers, addr);
    let mut projects = load_saved_projects();
    projects.retain(|x| x.path != body.path.trim());
    save_projects(&projects);
    audit_log("project_runtime_del", &sess.username, &ip, body.path.trim());
    Json(serde_json::json!({"ok": true})).into_response()
}
