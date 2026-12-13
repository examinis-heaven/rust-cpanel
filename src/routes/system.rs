use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Path as AxumPath, Query, State,
    },
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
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

use crate::config::{load_config, save_config, PanelConfig};
use crate::security::{audit_log, read_audit_logs};
use crate::state::{require_auth, require_ws_auth, AppState};
use crate::system_info::list_packages;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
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
        .route("/api/settings", get(api_get_settings).post(api_save_settings))
        .route("/api/utils/clean-apt", post(api_clean_apt))
        .route("/api/audit", get(api_audit))
}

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
