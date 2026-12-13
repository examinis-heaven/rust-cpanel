mod config;
mod cpanel;
mod ftp;
mod security;
mod system_info;
mod terminal;

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, DefaultBodyLimit, Multipart, Path as AxumPath, Query, State,
    },
    http::{header, HeaderMap, Method, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use config::{load_config, save_config, static_dir, templates_dir, PanelConfig};
use security::{
    audit_log, generate_totp_secret, has_admin, hash_password, load_users, read_audit_logs,
    save_users, validate_ws_origin, verify_password, verify_totp, SecurityState, UserRecord,
};
use system_info::{list_packages, MetricsCollector};
use terminal::TerminalManager;

const SESSION_COOKIE: &str = "panel_session";

struct AppState {
    sec: SecurityState,
    metrics: MetricsCollector,
    term: TerminalManager,
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--setup") {
        run_setup_cli(&args);
        return;
    }

    let cfg = load_config();
    let addr: SocketAddr = format!("{}:{}", cfg.host, cfg.port)
        .parse()
        .expect("Host/Port tidak valid");

    if cfg.host == "0.0.0.0" {
        eprintln!(
            "[PERINGATAN KEAMANAN] Server bind ke 0.0.0.0:{}! Gunakan hanya di jaringan tepercaya / Tailscale / Cloudflare Tunnel / SSH Tunnel.",
            cfg.port
        );
    }
    if !has_admin() {
        eprintln!("[PERINGATAN] Belum ada user admin! Jalankan: ./rust-panel --setup");
    }

    let state = Arc::new(AppState {
        sec: SecurityState::new(),
        metrics: MetricsCollector::new(),
        term: TerminalManager::new(),
    });

    // Start built-in Pure Rust FTP Server (port 2121)
    ftp::spawn_ftp_server();

    let app = Router::new()
        .route("/", get(serve_index))
        .route("/filemanager", get(serve_filemanager))
        .route("/static/*path", get(serve_static))
        .route("/api/auth/status", get(api_auth_status))
        .route("/api/auth/login", post(api_login))
        .route("/api/auth/logout", post(api_logout))
        .route("/api/overview", get(api_overview))
        .route("/api/metrics", get(api_metrics))
        .route("/ws/metrics", get(ws_metrics))
        .route("/api/processes", get(api_processes))
        .route("/api/processes/:pid/kill", post(api_kill_proc))
        .route("/api/packages/:pkg_type", get(api_packages))
        .route("/ws/packages/action", get(ws_pkg_action))
        .route("/api/network", get(api_network))
        .route("/api/services/:id/:action", post(api_service_action))
        .route("/ws/logs", get(ws_logs))
        .route("/api/terminal/sessions", get(api_term_list).post(api_term_create))
        .route("/api/terminal/sessions/:id", put(api_term_rename).delete(api_term_close))
        .route("/ws/terminal/:id", get(ws_terminal))
        .route("/api/files/list", get(api_files_list))
        .route("/api/files/read", get(api_files_read))
        .route("/api/files/write", post(api_files_write))
        .route("/api/files/mkdir", post(api_files_mkdir))
        .route("/api/files/rename", post(api_files_rename))
        .route("/api/files/delete", delete(api_files_delete))
        .route("/api/files/compress", post(api_files_compress))
        .route("/api/files/extract", post(api_files_extract))
        .route("/api/files/chmod", post(api_files_chmod))
        .route("/api/files/copy_move", post(api_files_copy_move))
        .route("/api/files/upload", post(api_files_upload).layer(DefaultBodyLimit::max(256 * 1024 * 1024)))
        .route("/api/files/download", get(api_files_download))
        // cPanel Admin APIs
        .route("/api/cpanel/domains", get(api_domains_list).post(api_domains_create).delete(api_domains_delete))
        .route("/api/cpanel/ssl/selfsigned", post(api_ssl_selfsigned))
        .route("/api/cpanel/ssl/certbot", post(api_ssl_certbot))
        .route("/api/cpanel/sqlite/scan", get(api_sqlite_scan))
        .route("/api/cpanel/sqlite/create", post(api_sqlite_create))
        .route("/api/cpanel/sqlite/tables", get(api_sqlite_tables))
        .route("/api/cpanel/sqlite/query", post(api_sqlite_query))
        .route("/api/cpanel/sqlite/export", get(api_sqlite_export))
        .route("/api/cpanel/smtp", get(api_smtp_get).post(api_smtp_save))
        .route("/api/cpanel/smtp/test", post(api_smtp_test))
        .route("/api/cpanel/backups", get(api_backups_list).delete(api_backups_delete))
        .route("/api/cpanel/backups/create", post(api_backups_create))
        .route("/api/cpanel/backups/download", get(api_backups_download))
        .route("/api/cpanel/apps", get(api_apps_list).post(api_apps_save))
        .route("/api/cpanel/apps/:id", delete(api_apps_delete))
        .route("/api/cpanel/apps/:id/:action", post(api_apps_action))
        .route("/api/cpanel/cloudflare/config", get(api_cf_get).post(api_cf_save))
        .route("/api/cpanel/cloudflare/records", get(api_cf_records).post(api_cf_add_record))
        .route("/api/cpanel/cloudflare/records/:id", delete(api_cf_del_record))
        .route("/api/cpanel/stack/install", post(api_stack_install))
        .route("/api/cpanel/security/ipblock", get(api_ipblock_get).post(api_ipblock_save))
        .route("/api/cpanel/nginx", get(api_nginx_list).post(api_nginx_save))
        .route("/api/cpanel/sshkeys", get(api_ssh_list).post(api_ssh_add))
        .route("/api/cpanel/cron", get(api_cron_list).post(api_cron_save))
        // Ezyro Core Parity APIs (100% Pure Rust)
        .route("/api/cpanel/disk-usage", get(api_disk_usage))
        .route("/api/cpanel/dir-privacy", get(api_dir_privacy_list).post(api_dir_privacy_save))
        .route("/api/cpanel/dir-privacy/:id", delete(api_dir_privacy_del))
        .route("/api/cpanel/redirects", get(api_redirects_list).post(api_redirects_save))
        .route("/api/cpanel/redirects/:id", delete(api_redirects_del))
        .route("/api/cpanel/error-pages", get(api_error_page_get).post(api_error_page_save))
        .route("/api/cpanel/ftp", get(api_ftp_list).post(api_ftp_create))
        .route("/api/cpanel/ftp/:id", delete(api_ftp_delete))
        .route("/api/account/info", get(api_account_info))
        .route("/api/account/password", post(api_account_password))
        .route("/api/account/2fa", post(api_account_2fa))
        .route("/api/settings", get(api_get_settings).post(api_save_settings))
        .route("/api/utils/clean-apt", post(api_clean_apt))
        .route("/api/audit", get(api_audit))
        .with_state(state);

    println!("[OK] Rust Server Panel berjalan di http://{}", addr);
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .unwrap();
}

fn run_setup_cli(args: &[String]) {
    use std::io::{self, Write};
    let mut username = String::from("admin");
    let mut password = String::new();
    let mut enable_totp = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--username" if i + 1 < args.len() => {
                username = args[i + 1].clone();
                i += 1;
            }
            "--password" if i + 1 < args.len() => {
                password = args[i + 1].clone();
                i += 1;
            }
            "--enable-totp" => enable_totp = true,
            _ => {}
        }
        i += 1;
    }

    if password.is_empty() {
        print!("Username admin [admin]: ");
        let _ = io::stdout().flush();
        let mut u = String::new();
        let _ = io::stdin().read_line(&mut u);
        if !u.trim().is_empty() {
            username = u.trim().to_string();
        }
        loop {
            print!("Password admin (min 8 karakter): ");
            let _ = io::stdout().flush();
            let mut p = String::new();
            let _ = io::stdin().read_line(&mut p);
            let p = p.trim().to_string();
            if p.len() < 8 {
                println!("Minimal 8 karakter!");
                continue;
            }
            password = p;
            break;
        }
    }

    let mut totp_secret = String::new();
    if enable_totp {
        totp_secret = generate_totp_secret();
        println!("[2FA TOTP] Secret Base32: {}", totp_secret);
    }

    let mut users = load_users();
    users.insert(
        username.clone(),
        UserRecord {
            password_hash: hash_password(&password),
            totp_secret,
        },
    );
    save_users(&users).expect("Gagal menyimpan users.json");
    audit_log("setup_admin", &username, "local", "Admin configured");
    println!("[OK] User admin '{}' tersimpan.", username);
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> String {
    let Some(raw) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) else {
        return String::new();
    };
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k == name {
                return v.to_string();
            }
        }
    }
    String::new()
}

fn require_auth(state: &AppState, headers: &HeaderMap, method: &Method) -> Result<security::SessionInfo, (StatusCode, Json<serde_json::Value>)> {
    let cfg = load_config();
    let token = extract_cookie(headers, SESSION_COOKIE);
    let sess = state
        .sec
        .get_session(&token, cfg.session_timeout_minutes)
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"detail": "Sesi tidak valid"}))))?;

    if matches!(*method, Method::POST | Method::PUT | Method::DELETE | Method::PATCH) {
        let csrf = headers
            .get("X-CSRF-Token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if csrf != sess.csrf_token {
            return Err((StatusCode::FORBIDDEN, Json(serde_json::json!({"detail": "CSRF token tidak valid"}))));
        }
    }
    Ok(sess)
}

fn require_ws_auth(state: &AppState, headers: &HeaderMap) -> Option<security::SessionInfo> {
    let cfg = load_config();
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    if !validate_ws_origin(origin, host, &cfg.allowed_origins) {
        return None;
    }
    let token = extract_cookie(headers, SESSION_COOKIE);
    state.sec.get_session(&token, cfg.session_timeout_minutes)
}

async fn serve_index() -> impl IntoResponse {
    match tokio::fs::read_to_string(templates_dir().join("index.html")).await {
        Ok(html) => Html(html).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "index.html tidak ditemukan").into_response(),
    }
}

async fn serve_filemanager() -> impl IntoResponse {
    match tokio::fs::read_to_string(templates_dir().join("filemanager.html")).await {
        Ok(html) => Html(html).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "filemanager.html tidak ditemukan").into_response(),
    }
}

async fn serve_static(AxumPath(path): AxumPath<String>) -> impl IntoResponse {
    if path.contains("..") {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let full = static_dir().join(&path);
    match tokio::fs::read(&full).await {
        Ok(bytes) => {
            let mime = if path.ends_with(".js") {
                "application/javascript; charset=utf-8"
            } else if path.ends_with(".css") {
                "text/css; charset=utf-8"
            } else {
                "application/octet-stream"
            };
            ([(header::CONTENT_TYPE, mime)], bytes).into_response()
        }
        Err(_) => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}

// -------- AUTH --------
async fn api_auth_status(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Json<serde_json::Value> {
    let cfg = load_config();
    let token = extract_cookie(&headers, SESSION_COOKIE);
    let sess = st.sec.get_session(&token, cfg.session_timeout_minutes);
    Json(serde_json::json!({
        "configured": has_admin(),
        "authenticated": sess.is_some(),
        "username": sess.as_ref().map(|s| &s.username),
        "csrf_token": sess.as_ref().map(|s| &s.csrf_token),
    }))
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
    #[serde(default)]
    totp: String,
}

async fn api_login(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(body): Json<LoginReq>,
) -> Response {
    let ip = addr.ip().to_string();
    if let Err(wait) = st.sec.check_rate_limit(&ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({"detail": format!("Terkunci sementara. Coba lagi dalam {} detik.", wait)})),
        ).into_response();
    }
    if !has_admin() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "Admin belum dibuat. Jalankan ./rust-panel --setup"})),
        ).into_response();
    }

    let users = load_users();
    let ok = users
        .get(body.username.trim())
        .map(|u| verify_password(&body.password, &u.password_hash))
        .unwrap_or(false);
    if !ok {
        let lock = st.sec.record_fail(&ip);
        audit_log("login_failed", &body.username, &ip, "Wrong password");
        let msg = if lock > 0 {
            format!("Username atau password salah (terkunci {} detik)", lock)
        } else {
            "Username atau password salah".into()
        };
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"detail": msg}))).into_response();
    }

    let u = &users[body.username.trim()];
    if !u.totp_secret.is_empty() && !verify_totp(&u.totp_secret, &body.totp) {
        st.sec.record_fail(&ip);
        audit_log("login_failed_totp", &body.username, &ip, "Invalid TOTP");
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"detail": "Kode 2FA TOTP tidak valid"}))).into_response();
    }

    st.sec.clear_fail(&ip);
    let (token, csrf) = st.sec.create_session(body.username.trim());
    audit_log("login_success", body.username.trim(), &ip, "");
    let cookie = format!("{}={}; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400", SESSION_COOKIE, token);
    (
        [(header::SET_COOKIE, cookie)],
        Json(serde_json::json!({"ok": true, "username": body.username.trim(), "csrf_token": csrf})),
    ).into_response()
}

async fn api_logout(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Ok(sess) = require_auth(&st, &headers, &method) {
        let token = extract_cookie(&headers, SESSION_COOKIE);
        st.sec.destroy_session(&token);
        audit_log("logout", &sess.username, &addr.ip().to_string(), "");
    }
    let cookie = format!("{}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0", SESSION_COOKIE);
    ([(header::SET_COOKIE, cookie)], Json(serde_json::json!({"ok": true}))).into_response()
}

// -------- OVERVIEW & METRICS --------
async fn api_overview(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(st.metrics.overview()).into_response()
}

async fn api_metrics(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(st.metrics.live_metrics()).into_response()
}

async fn ws_metrics(ws: WebSocketUpgrade, State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if require_ws_auth(&st, &headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    ws.on_upgrade(move |mut socket: WebSocket| async move {
        loop {
            let cfg = load_config();
            let interval = cfg.refresh_interval.clamp(1, 15);
            let data = st.metrics.live_metrics();
            if socket.send(Message::Text(data.to_string())).await.is_err() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
        }
    })
}

// -------- PROCESSES --------
async fn api_processes(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(serde_json::json!({"processes": st.metrics.list_processes()})).into_response()
}

#[derive(Deserialize)]
struct KillReq {
    #[serde(default)]
    force: bool,
}

async fn api_kill_proc(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    AxumPath(pid): AxumPath<i32>,
    Json(body): Json<KillReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    if pid <= 1 || pid == std::process::id() as i32 {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "Tidak boleh mematikan PID sistem/panel"}))).into_response();
    }
    let sig = if body.force { libc::SIGKILL } else { libc::SIGTERM };
    let rc = unsafe { libc::kill(pid, sig) };
    if rc == 0 {
        audit_log("process_kill", &sess.username, &addr.ip().to_string(), &format!("pid={} sig={}", pid, sig));
        Json(serde_json::json!({"ok": true})).into_response()
    } else {
        (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"detail": "Gagal mengirim sinyal ke proses"}))).into_response()
    }
}

// -------- PACKAGES --------
async fn api_packages(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(pkg_type): AxumPath<String>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let items = tokio::task::spawn_blocking(move || list_packages(&pkg_type))
        .await
        .unwrap_or_default();
    let count = items.len();
    Json(serde_json::json!({"count": count, "items": items})).into_response()
}

async fn ws_pkg_action(ws: WebSocketUpgrade, State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let Some(sess) = require_ws_auth(&st, &headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    ws.on_upgrade(move |mut socket: WebSocket| async move {
        let Some(Ok(Message::Text(raw))) = socket.recv().await else { return; };
        let Ok(req) = serde_json::from_str::<serde_json::Value>(&raw) else { return; };
        if req["csrf_token"].as_str().unwrap_or("") != sess.csrf_token {
            let _ = socket.send(Message::Text("[ERROR] CSRF tidak valid\n".into())).await;
            return;
        }
        let ptype = req["type"].as_str().unwrap_or("");
        let action = req["action"].as_str().unwrap_or("");
        let name = req["name"].as_str().unwrap_or("").trim();
        if name.is_empty() || name.chars().any(|c| ";|&$`><\n\r".contains(c)) {
            let _ = socket.send(Message::Text("[ERROR] Nama paket tidak valid\n".into())).await;
            return;
        }
        let args: Vec<&str> = match (ptype, action) {
            ("apt", "install") => vec!["apt-get", "install", "-y", name],
            ("apt", "uninstall") => vec!["apt-get", "remove", "-y", name],
            ("apt", "upgrade") => vec!["apt-get", "install", "--only-upgrade", "-y", name],
            ("pip", "install") => vec!["python3", "-m", "pip", "install", name],
            ("pip", "uninstall") => vec!["python3", "-m", "pip", "uninstall", "-y", name],
            ("pip", "upgrade") => vec!["python3", "-m", "pip", "install", "--upgrade", name],
            ("npm", "install") => vec!["npm", "install", "-g", name],
            ("npm", "uninstall") => vec!["npm", "uninstall", "-g", name],
            ("npm", "upgrade") => vec!["npm", "update", "-g", name],
            _ => return,
        };
        audit_log("package_action", &sess.username, "ws", &format!("{} {} {}", ptype, action, name));
        let _ = socket.send(Message::Text(format!("$ {}\n", args.join(" ")))).await;
        if let Ok(mut child) = Command::new(args[0])
            .args(&args[1..])
            .env("DEBIAN_FRONTEND", "noninteractive")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            if let Some(stdout) = child.stdout.take() {
                let mut reader = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    if socket.send(Message::Text(line + "\n")).await.is_err() {
                        break;
                    }
                }
            }
            let code = child.wait().await.map(|s| s.code().unwrap_or(-1)).unwrap_or(-1);
            let _ = socket.send(Message::Text(format!("\n[Selesai exit code {}]\n", code))).await;
        }
    })
}

// -------- NETWORK, SERVICES & LOGS --------
async fn api_network(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let cfg = load_config();
    let mut data = st.metrics.network_and_services(&cfg.services);
    data["log_files"] = serde_json::json!(cfg.log_files);
    Json(data).into_response()
}

async fn api_service_action(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    AxumPath((id, action)): AxumPath<(String, String)>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let cfg = load_config();
    let Some(svc) = cfg.services.iter().find(|s| s.id == id) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"detail": "Service tidak ditemukan"}))).into_response();
    };
    let cmd = match action.as_str() {
        "start" => &svc.start_cmd,
        "stop" => &svc.stop_cmd,
        "restart" => &svc.restart_cmd,
        _ => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "Aksi tidak valid"}))).into_response(),
    };
    let out = std::process::Command::new("bash").args(["-c", cmd]).output();
    match out {
        Ok(o) => {
            audit_log("service_action", &sess.username, &addr.ip().to_string(), &format!("{} {}", id, action));
            Json(serde_json::json!({
                "ok": o.status.success(),
                "output": format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
            })).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"detail": e.to_string()}))).into_response(),
    }
}

async fn ws_logs(
    ws: WebSocketUpgrade,
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if require_ws_auth(&st, &headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let path = q.get("path").cloned().unwrap_or_default();
    ws.on_upgrade(move |mut socket: WebSocket| async move {
        if !Path::new(&path).is_file() {
            let _ = socket.send(Message::Text(format!("[INFO] File log tidak ditemukan: {}\n", path))).await;
            return;
        }
        if let Ok(mut child) = Command::new("tail")
            .args(["-n", "100", "-f", &path])
            .stdout(Stdio::piped())
            .spawn()
        {
            if let Some(stdout) = child.stdout.take() {
                let mut reader = BufReader::new(stdout).lines();
                loop {
                    tokio::select! {
                        line = reader.next_line() => {
                            match line {
                                Ok(Some(l)) => {
                                    if socket.send(Message::Text(l + "\n")).await.is_err() { break; }
                                }
                                _ => break,
                            }
                        }
                        msg = socket.recv() => {
                            if msg.is_none() { break; }
                        }
                    }
                }
            }
            let _ = child.kill().await;
        }
    })
}

// -------- TERMINAL PTY --------
async fn api_term_list(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(serde_json::json!({"sessions": st.term.list()})).into_response()
}

async fn api_term_create(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    match st.term.create(None) {
        Ok(t) => {
            audit_log("terminal_open", &sess.username, &addr.ip().to_string(), &t.id);
            Json(serde_json::json!({"id": t.id, "name": t.name.lock().unwrap().clone()})).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct RenameReq {
    name: String,
}

async fn api_term_rename(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<RenameReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    if st.term.rename(&id, &body.name) {
        Json(serde_json::json!({"ok": true})).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn api_term_close(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    st.term.close(&id);
    audit_log("terminal_close", &sess.username, &addr.ip().to_string(), &id);
    Json(serde_json::json!({"ok": true})).into_response()
}

async fn ws_terminal(
    ws: WebSocketUpgrade,
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if require_ws_auth(&st, &headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(pty_sess) = st.term.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    ws.on_upgrade(move |mut socket: WebSocket| async move {
        let (history, mut rx) = pty_sess.subscribe();
        if !history.is_empty() {
            let _ = socket.send(Message::Binary(history)).await;
        }
        loop {
            tokio::select! {
                chunk = rx.recv() => {
                    match chunk {
                        Ok(bytes) => {
                            if socket.send(Message::Binary(bytes)).await.is_err() { break; }
                        }
                        Err(_) => break,
                    }
                }
                msg = socket.recv() => {
                    match msg {
                        Some(Ok(Message::Text(txt))) => {
                            if txt.starts_with("{\"type\":") {
                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
                                    if v["type"] == "resize" {
                                        let rows = v["rows"].as_u64().unwrap_or(24) as u16;
                                        let cols = v["cols"].as_u64().unwrap_or(80) as u16;
                                        pty_sess.resize(rows, cols);
                                        continue;
                                    }
                                }
                            }
                            pty_sess.write_bytes(txt.as_bytes());
                        }
                        Some(Ok(Message::Binary(b))) => pty_sess.write_bytes(&b),
                        _ => break,
                    }
                }
            }
        }
    })
}

// -------- FILE MANAGER --------
async fn api_files_list(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::list_dir(q.get("path").map(|s| s.as_str()).unwrap_or("")) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_files_read(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let p = cpanel::safe_path(q.get("path").map(|s| s.as_str()).unwrap_or(""));
    match tokio::fs::read_to_string(&p).await {
        Ok(content) => Json(serde_json::json!({
            "path": p.to_string_lossy(),
            "name": p.file_name().map(|s| s.to_string_lossy()).unwrap_or_default(),
            "content": content,
        })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize)]
struct WriteFileReq {
    path: String,
    content: String,
}

async fn api_files_write(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<WriteFileReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let p = cpanel::safe_path(&body.path);
    match tokio::fs::write(&p, &body.content).await {
        Ok(_) => {
            audit_log("file_edit", &sess.username, &addr.ip().to_string(), &body.path);
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize)]
struct MkdirReq {
    path: String,
    name: String,
}

async fn api_files_mkdir(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<MkdirReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let p = cpanel::safe_path(&body.path).join(Path::new(&body.name).file_name().unwrap_or_default());
    match tokio::fs::create_dir_all(&p).await {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize)]
struct FileRenameReq {
    path: String,
    new_name: String,
}

async fn api_files_rename(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<FileRenameReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let src = cpanel::safe_path(&body.path);
    let dst = src.parent().unwrap_or(Path::new("/")).join(Path::new(&body.new_name).file_name().unwrap_or_default());
    match tokio::fs::rename(&src, &dst).await {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e.to_string()}))).into_response(),
    }
}

async fn api_files_delete(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let p = cpanel::safe_path(q.get("path").map(|s| s.as_str()).unwrap_or(""));
    let s = p.to_string_lossy().into_owned();
    if ["/", "/root", "/home", "/etc", "/usr", "/var"].contains(&s.as_str()) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"detail": "Direktori sistem dilindungi"}))).into_response();
    }
    let res = if p.is_dir() { tokio::fs::remove_dir_all(&p).await } else { tokio::fs::remove_file(&p).await };
    match res {
        Ok(_) => {
            audit_log("file_delete", &sess.username, &addr.ip().to_string(), &s);
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize)]
struct CompressReq { path: String, format: String }
async fn api_files_compress(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<CompressReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match tokio::task::spawn_blocking(move || cpanel::compress_files(&body.path, &body.format)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(out) => Json(serde_json::json!({"ok": true, "output": out})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct ExtractReq { path: String, #[serde(default)] dest: String }
async fn api_files_extract(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<ExtractReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match tokio::task::spawn_blocking(move || cpanel::extract_archive(&body.path, &body.dest)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(out) => Json(serde_json::json!({"ok": true, "output": out})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct ChmodReq { path: String, mode: String }
async fn api_files_chmod(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<ChmodReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::chmod_path(&body.path, &body.mode) {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct CopyMoveReq { src: String, dst_dir: String, #[serde(default)] r#move: bool }
async fn api_files_copy_move(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<CopyMoveReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match tokio::task::spawn_blocking(move || cpanel::copy_or_move_path(&body.src, &body.dst_dir, body.r#move)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(out) => Json(serde_json::json!({"ok": true, "path": out})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct StackReq { stack: String }
async fn api_stack_install(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<StackReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match tokio::task::spawn_blocking(move || cpanel::install_stack(&body.stack)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(out) => Json(serde_json::json!({"ok": true, "output": out})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_ipblock_get(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(serde_json::json!({"ips": cpanel::get_ip_blocklist()})).into_response()
}

#[derive(Deserialize)]
struct IpBlockReq { ips: Vec<String> }
async fn api_ipblock_save(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<IpBlockReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::save_ip_blocklist(&body.ips) {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_files_upload(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    mut mp: Multipart,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let mut dest_dir = String::from("/root");
    let mut unzip = false;
    let mut rel_paths: Vec<String> = Vec::new();
    let mut saved: Vec<String> = Vec::new();
    let mut extracted_msgs: Vec<String> = Vec::new();
    let mut file_idx: usize = 0;

    while let Ok(Some(field)) = mp.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "path" {
            if let Ok(t) = field.text().await {
                if !t.trim().is_empty() {
                    dest_dir = t;
                }
            }
        } else if name == "unzip" {
            if let Ok(t) = field.text().await {
                unzip = t == "1" || t.eq_ignore_ascii_case("true");
            }
        } else if name == "relpath" {
            if let Ok(t) = field.text().await {
                rel_paths.push(t);
            }
        } else if name == "file" {
            let fname = field.file_name().unwrap_or("upload.bin").to_string();
            let rel_hint = rel_paths.get(file_idx).cloned().unwrap_or_else(|| fname.clone());
            file_idx += 1;

            // Sanitize relative path segments (supports folder upload without path traversal)
            let mut safe_rel = std::path::PathBuf::new();
            for comp in Path::new(&rel_hint.replace('\\', "/")).components() {
                if let std::path::Component::Normal(seg) = comp {
                    safe_rel.push(seg);
                }
            }
            if safe_rel.as_os_str().is_empty() {
                safe_rel.push(Path::new(&fname).file_name().unwrap_or_default());
            }

            if let Ok(bytes) = field.bytes().await {
                let base = cpanel::safe_path(&dest_dir);
                let target = base.join(&safe_rel);
                if let Some(parent) = target.parent() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }
                if let Err(e) = tokio::fs::write(&target, &bytes).await {
                    return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e.to_string()}))).into_response();
                }
                let target_str = target.to_string_lossy().into_owned();
                audit_log("file_upload", &sess.username, &addr.ip().to_string(), &target_str);

                if unzip {
                    let lower = target_str.to_lowercase();
                    if lower.ends_with(".zip") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz") || lower.ends_with(".tar") {
                        let t_clone = target_str.clone();
                        let d_clone = dest_dir.clone();
                        match tokio::task::spawn_blocking(move || cpanel::extract_archive(&t_clone, &d_clone))
                            .await
                            .unwrap_or_else(|e| Err(e.to_string()))
                        {
                            Ok(msg) => {
                                let _ = tokio::fs::remove_file(&target).await;
                                extracted_msgs.push(msg);
                            }
                            Err(e) => {
                                return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": format!("Upload berhasil tetapi gagal ekstrak: {}", e)}))).into_response();
                            }
                        }
                    }
                }
                saved.push(target_str);
            }
        }
    }

    if saved.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "Tidak ada file yang diupload"}))).into_response();
    }
    Json(serde_json::json!({
        "ok": true,
        "count": saved.len(),
        "files": saved,
        "extracted": extracted_msgs,
    })).into_response()
}

async fn api_files_download(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let raw = q.get("path").map(|s| s.as_str()).unwrap_or("").to_string();
    let p = cpanel::safe_path(&raw);
    if p.is_dir() {
        let p_str = p.to_string_lossy().into_owned();
        let zipped = tokio::task::spawn_blocking(move || cpanel::zip_dir_to_temp(&p_str))
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
        match zipped {
            Ok((tmp_path, dl_name)) => {
                let bytes = tokio::fs::read(&tmp_path).await;
                let _ = tokio::fs::remove_file(&tmp_path).await;
                match bytes {
                    Ok(b) => (
                        [
                            (header::CONTENT_TYPE, "application/zip".to_string()),
                            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", dl_name)),
                        ],
                        b,
                    ).into_response(),
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                }
            }
            Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
        }
    } else {
        match tokio::fs::read(&p).await {
            Ok(bytes) => {
                let fname = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
                (
                    [
                        (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                        (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", fname)),
                    ],
                    bytes,
                ).into_response()
            }
            Err(_) => StatusCode::NOT_FOUND.into_response(),
        }
    }
}

// -------- CPANEL: DOMAINS, SSL, SQLITE, SMTP, BACKUP, APPS, CLOUDFLARE --------
async fn api_domains_list(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(cpanel::list_domains()).into_response()
}

#[derive(Deserialize)]
struct DomainCreateReq {
    domain: String,
    mode: String,
    #[serde(default)]
    proxy_port: u16,
    #[serde(default)]
    listen_port: u16,
    #[serde(default)]
    add_hosts: bool,
    #[serde(default)]
    auto_cf_dns: bool,
}

async fn api_domains_create(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<DomainCreateReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let dom = body.domain.clone();
    let res = tokio::task::spawn_blocking(move || {
        cpanel::create_domain(&body.domain, &body.mode, body.proxy_port, body.listen_port, body.add_hosts, body.auto_cf_dns)
    }).await.unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(msg) => {
            audit_log("domain_create", &sess.username, &addr.ip().to_string(), &dom);
            Json(serde_json::json!({"ok": true, "output": msg})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_domains_delete(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let domain = q.get("domain").map(|s| s.as_str()).unwrap_or("");
    let del_files = q.get("delete_files").map(|s| s == "true").unwrap_or(false);
    match cpanel::delete_domain(domain, del_files) {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct SslSelfReq {
    domain: String,
    #[serde(default)]
    ssl_port: u16,
}

async fn api_ssl_selfsigned(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<SslSelfReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::generate_ssl_selfsigned(&body.domain, body.ssl_port) {
        Ok(msg) => Json(serde_json::json!({"ok": true, "output": msg})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct CertbotReq {
    domain: String,
    email: String,
}

async fn api_ssl_certbot(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<CertbotReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match tokio::task::spawn_blocking(move || cpanel::run_certbot(&body.domain, &body.email)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(msg) => Json(serde_json::json!({"ok": true, "output": msg})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_sqlite_scan(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let dbs = tokio::task::spawn_blocking(cpanel::scan_sqlite_dbs).await.unwrap_or_default();
    Json(serde_json::json!({"databases": dbs})).into_response()
}

#[derive(Deserialize)]
struct SqliteCreateReq {
    db: String,
}

async fn api_sqlite_create(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<SqliteCreateReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::create_sqlite_db(&body.db) {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_sqlite_export(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Query(q): Query<HashMap<String, String>>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let p = cpanel::safe_path(q.get("db").map(|s| s.as_str()).unwrap_or(""));
    match tokio::fs::read(&p).await {
        Ok(bytes) => {
            let fname = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "database.db".into());
            ([(header::CONTENT_TYPE, "application/octet-stream".to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", fname))], bytes).into_response()
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn api_smtp_get(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(load_config().smtp).into_response()
}

async fn api_smtp_save(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<config::SmtpConfig>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let mut cfg = load_config();
    cfg.smtp = body;
    let _ = save_config(&cfg);
    Json(serde_json::json!({"ok": true})).into_response()
}

#[derive(Deserialize)]
struct SmtpTestReq {
    subject: String,
    body: String,
}

async fn api_smtp_test(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<SmtpTestReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let cfg = load_config().smtp;
    match tokio::task::spawn_blocking(move || cpanel::send_smtp_email(&cfg, &body.subject, &body.body)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(msg) => Json(serde_json::json!({"ok": true, "output": msg})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_backups_list(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(serde_json::json!({"backups": cpanel::list_backups()})).into_response()
}

async fn api_backups_create(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match tokio::task::spawn_blocking(cpanel::create_backup).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(name) => Json(serde_json::json!({"ok": true, "name": name})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_backups_download(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Query(q): Query<HashMap<String, String>>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let name = Path::new(q.get("name").map(|s| s.as_str()).unwrap_or("")).file_name().unwrap_or_default().to_owned();
    let p = config::backups_dir().join(&name);
    match tokio::fs::read(&p).await {
        Ok(bytes) => ([(header::CONTENT_TYPE, "application/gzip".to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", name.to_string_lossy()))], bytes).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn api_backups_delete(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Query(q): Query<HashMap<String, String>>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let name = Path::new(q.get("name").map(|s| s.as_str()).unwrap_or("")).file_name().unwrap_or_default().to_owned();
    let _ = tokio::fs::remove_file(config::backups_dir().join(name)).await;
    Json(serde_json::json!({"ok": true})).into_response()
}

async fn api_apps_list(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(serde_json::json!({"apps": cpanel::app_status_list()})).into_response()
}

async fn api_apps_save(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<cpanel::AppEntry>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let mut apps = cpanel::load_apps();
    apps.retain(|a| a.id != body.id);
    apps.push(body);
    let _ = cpanel::save_apps(&apps);
    Json(serde_json::json!({"ok": true})).into_response()
}

async fn api_apps_delete(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, AxumPath(id): AxumPath<String>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let _ = cpanel::control_app(&id, "stop");
    let mut apps = cpanel::load_apps();
    apps.retain(|a| a.id != id);
    let _ = cpanel::save_apps(&apps);
    Json(serde_json::json!({"ok": true})).into_response()
}

async fn api_apps_action(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, AxumPath((id, action)): AxumPath<(String, String)>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match tokio::task::spawn_blocking(move || cpanel::control_app(&id, &action)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(msg) => Json(serde_json::json!({"ok": true, "output": msg})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_cf_get(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(load_config().cloudflare).into_response()
}

async fn api_cf_save(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<config::CloudflareConfig>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let mut cfg = load_config();
    cfg.cloudflare = body;
    let _ = save_config(&cfg);
    Json(serde_json::json!({"ok": true})).into_response()
}

async fn api_cf_records(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let cfg = load_config().cloudflare;
    match tokio::task::spawn_blocking(move || cpanel::cf_request(&cfg, "GET", "/dns_records?per_page=50", None)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct CfAddReq {
    rtype: String,
    name: String,
    content: String,
    proxied: bool,
}

async fn api_cf_add_record(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<CfAddReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let cfg = load_config().cloudflare;
    let payload = serde_json::json!({"type": body.rtype, "name": body.name, "content": body.content, "ttl": 1, "proxied": body.proxied}).to_string();
    match tokio::task::spawn_blocking(move || cpanel::cf_request(&cfg, "POST", "/dns_records", Some(&payload))).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_cf_del_record(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, AxumPath(id): AxumPath<String>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let cfg = load_config().cloudflare;
    match tokio::task::spawn_blocking(move || cpanel::cf_request(&cfg, "DELETE", &format!("/dns_records/{}", id), None)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_sqlite_tables(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let db = q.get("db").map(|s| s.as_str()).unwrap_or("");
    match cpanel::sqlite_tables(db) {
        Ok(tables) => Json(serde_json::json!({"tables": tables})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct SqliteQueryReq {
    db: String,
    sql: String,
}

async fn api_sqlite_query(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<SqliteQueryReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::sqlite_query(&body.db, &body.sql) {
        Ok(res) => Json(res).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_nginx_list(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(cpanel::list_nginx_sites()).into_response()
}

#[derive(Deserialize)]
struct NginxSaveReq {
    name: String,
    content: String,
    enable: bool,
}

async fn api_nginx_save(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<NginxSaveReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::save_nginx_site(&body.name, &body.content, body.enable) {
        Ok(msg) => Json(serde_json::json!({"ok": true, "output": msg})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_ssh_list(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(serde_json::json!({"keys": cpanel::list_ssh_keys()})).into_response()
}

#[derive(Deserialize)]
struct SshKeyReq {
    key: String,
}

async fn api_ssh_add(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<SshKeyReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::add_ssh_key(&body.key) {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_cron_list(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(serde_json::json!({"jobs": cpanel::list_cron_jobs()})).into_response()
}

#[derive(Deserialize)]
struct CronReq {
    jobs: Vec<String>,
}

async fn api_cron_save(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<CronReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::save_cron_jobs(&body.jobs) {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

// -------- SETTINGS & AUDIT --------
async fn api_get_settings(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(load_config()).into_response()
}

async fn api_save_settings(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<PanelConfig>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    match save_config(&body) {
        Ok(_) => {
            audit_log("settings_update", &sess.username, &addr.ip().to_string(), "");
            Json(serde_json::json!({"ok": true, "config": body})).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_clean_apt(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let _ = std::process::Command::new("bash")
        .args(["-c", "apt-get clean && rm -rf /var/lib/apt/lists/*"])
        .output();
    audit_log("clean_apt_cache", &sess.username, &addr.ip().to_string(), "");
    Json(serde_json::json!({"ok": true, "output": "Cache APT dibersihkan"})).into_response()
}

async fn api_audit(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let limit = q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(50);
    Json(serde_json::json!({"logs": read_audit_logs(limit)})).into_response()
}

// -------- EZYRO CORE PARITY HANDLERS (100% PURE RUST) --------
async fn api_disk_usage(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let path = q.get("path").cloned().unwrap_or_else(|| "/var/www".into());
    match tokio::task::spawn_blocking(move || cpanel::disk_usage_breakdown(&path))
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_dir_privacy_list(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(serde_json::json!({"rules": cpanel::list_dir_privacy()})).into_response()
}

#[derive(Deserialize)]
struct DirPrivacyReq {
    path: String,
    #[serde(default)]
    label: String,
    username: String,
    password: String,
}

async fn api_dir_privacy_save(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<DirPrivacyReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::save_dir_privacy(&body.path, &body.label, &body.username, &body.password) {
        Ok(r) => Json(serde_json::json!({"ok": true, "rule": r})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_dir_privacy_del(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::delete_dir_privacy(&id) {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_redirects_list(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(serde_json::json!({"rules": cpanel::list_redirects()})).into_response()
}

#[derive(Deserialize)]
struct RedirectReq {
    #[serde(default)]
    domain: String,
    source_path: String,
    target_url: String,
    #[serde(default = "default_301")]
    code: u16,
}
fn default_301() -> u16 { 301 }

async fn api_redirects_save(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<RedirectReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::save_redirect(&body.domain, &body.source_path, &body.target_url, body.code) {
        Ok(r) => Json(serde_json::json!({"ok": true, "rule": r})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_redirects_del(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::delete_redirect(&id) {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_error_page_get(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let code = q.get("code").map(|s| s.as_str()).unwrap_or("404");
    match cpanel::get_error_page(code) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct ErrorPageReq {
    code: String,
    html: String,
}

async fn api_error_page_save(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<ErrorPageReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::save_error_page(&body.code, &body.html) {
        Ok(p) => Json(serde_json::json!({"ok": true, "path": p})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_account_info(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let users = load_users();
    let totp_enabled = users.get(&sess.username).map(|u| !u.totp_secret.is_empty()).unwrap_or(false);
    Json(serde_json::json!({ "username": sess.username, "totp_enabled": totp_enabled })).into_response()
}

#[derive(Deserialize)]
struct ChangePassReq {
    current_password: String,
    new_password: String,
}

async fn api_account_password(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<ChangePassReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    if body.new_password.len() < 6 {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "Password baru minimal 6 karakter"}))).into_response();
    }
    let mut users = load_users();
    let Some(u) = users.get_mut(&sess.username) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"detail": "User tidak ditemukan"}))).into_response();
    };
    if !verify_password(&body.current_password, &u.password_hash) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "Password saat ini salah"}))).into_response();
    }
    u.password_hash = hash_password(&body.new_password);
    let _ = save_users(&users);
    audit_log("password_changed", &sess.username, &addr.ip().to_string(), "via web UI");
    Json(serde_json::json!({"ok": true})).into_response()
}

#[derive(Deserialize)]
struct Toggle2faReq {
    enable: bool,
}

async fn api_account_2fa(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<Toggle2faReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let mut users = load_users();
    let Some(u) = users.get_mut(&sess.username) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"detail": "User tidak ditemukan"}))).into_response();
    };
    if body.enable {
        let secret = generate_totp_secret();
        let uri = format!("otpauth://totp/RustCPanel:{}?secret={}&issuer=RustCPanel", sess.username, secret);
        u.totp_secret = secret.clone();
        let _ = save_users(&users);
        audit_log("2fa_enabled", &sess.username, &addr.ip().to_string(), "");
        Json(serde_json::json!({"ok": true, "totp_enabled": true, "secret": secret, "otpauth_uri": uri})).into_response()
    } else {
        u.totp_secret = String::new();
        let _ = save_users(&users);
        audit_log("2fa_disabled", &sess.username, &addr.ip().to_string(), "");
        Json(serde_json::json!({"ok": true, "totp_enabled": false})).into_response()
    }
}

// -------- PURE RUST FTP ACCOUNTS API --------
async fn api_ftp_list(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let accounts: Vec<serde_json::Value> = ftp::list_accounts()
        .into_iter()
        .map(|a| serde_json::json!({
            "id": a.id,
            "username": a.username,
            "home_dir": a.home_dir,
            "created_at": a.created_at,
        }))
        .collect();
    Json(serde_json::json!({
        "port": ftp::FTP_PORT,
        "running": true,
        "accounts": accounts,
    })).into_response()
}

#[derive(Deserialize)]
struct FtpCreateReq {
    username: String,
    password: String,
    #[serde(default)]
    home_dir: String,
}

async fn api_ftp_create(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<FtpCreateReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    match ftp::create_account(&body.username, &body.password, &body.home_dir) {
        Ok(acc) => {
            audit_log("ftp_create", &sess.username, &addr.ip().to_string(), &acc.username);
            Json(serde_json::json!({"ok": true, "username": acc.username, "home_dir": acc.home_dir})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_ftp_delete(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    match ftp::delete_account(&id) {
        Ok(_) => {
            audit_log("ftp_delete", &sess.username, &addr.ip().to_string(), &id);
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}
