use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Multipart, Query, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use crate::cpanel;
use crate::security::audit_log;
use crate::state::{require_auth, AppState};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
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
        .route(
            "/api/files/upload",
            post(api_files_upload).layer(DefaultBodyLimit::max(256 * 1024 * 1024)),
        )
        .route("/api/files/download", get(api_files_download))
}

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
        }))
        .into_response(),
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
struct CompressReq {
    path: String,
    format: String,
}

async fn api_files_compress(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<CompressReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match tokio::task::spawn_blocking(move || cpanel::compress_files(&body.path, &body.format))
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
    {
        Ok(out) => Json(serde_json::json!({"ok": true, "output": out})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct ExtractReq {
    path: String,
    #[serde(default)]
    dest: String,
}

async fn api_files_extract(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<ExtractReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match tokio::task::spawn_blocking(move || cpanel::extract_archive(&body.path, &body.dest))
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
    {
        Ok(out) => Json(serde_json::json!({"ok": true, "output": out})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct ChmodReq {
    path: String,
    mode: String,
}

async fn api_files_chmod(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<ChmodReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::chmod_path(&body.path, &body.mode) {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct CopyMoveReq {
    src: String,
    dst_dir: String,
    #[serde(default)]
    r#move: bool,
}

async fn api_files_copy_move(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<CopyMoveReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match tokio::task::spawn_blocking(move || cpanel::copy_or_move_path(&body.src, &body.dst_dir, body.r#move))
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
    {
        Ok(out) => Json(serde_json::json!({"ok": true, "path": out})).into_response(),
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
                if !t.trim().is_empty() { dest_dir = t; }
            }
        } else if name == "unzip" {
            if let Ok(t) = field.text().await {
                unzip = t == "1" || t.eq_ignore_ascii_case("true");
            }
        } else if name == "relpath" {
            if let Ok(t) = field.text().await { rel_paths.push(t); }
        } else if name == "file" {
            let fname = field.file_name().unwrap_or("upload.bin").to_string();
            let rel_hint = rel_paths.get(file_idx).cloned().unwrap_or_else(|| fname.clone());
            file_idx += 1;

            let mut safe_rel = std::path::PathBuf::new();
            for comp in Path::new(&rel_hint.replace('\\', "/")).components() {
                if let std::path::Component::Normal(seg) = comp { safe_rel.push(seg); }
            }
            if safe_rel.as_os_str().is_empty() {
                safe_rel.push(Path::new(&fname).file_name().unwrap_or_default());
            }

            if let Ok(bytes) = field.bytes().await {
                let base = cpanel::safe_path(&dest_dir);
                let target = base.join(&safe_rel);
                if let Some(parent) = target.parent() { let _ = tokio::fs::create_dir_all(parent).await; }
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
        "ok": true, "count": saved.len(), "files": saved, "extracted": extracted_msgs,
    }))
    .into_response()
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
