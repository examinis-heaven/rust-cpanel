use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use crate::config;
use crate::cpanel;
use crate::state::{require_auth, AppState};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/cpanel/sqlite/scan", get(api_sqlite_scan))
        .route("/api/cpanel/sqlite/create", post(api_sqlite_create))
        .route("/api/cpanel/sqlite/tables", get(api_sqlite_tables))
        .route("/api/cpanel/sqlite/query", post(api_sqlite_query))
        .route("/api/cpanel/sqlite/export", get(api_sqlite_export))
        .route("/api/cpanel/backups", get(api_backups_list).delete(api_backups_delete))
        .route("/api/cpanel/backups/create", post(api_backups_create))
        .route("/api/cpanel/backups/download", get(api_backups_download))
        .route("/api/cpanel/apps", get(api_apps_list).post(api_apps_save))
        .route("/api/cpanel/apps/:id", delete(api_apps_delete))
        .route("/api/cpanel/apps/:id/:action", post(api_apps_action))
        .route("/api/cpanel/stack/install", post(api_stack_install))
        .route("/api/cpanel/sshkeys", get(api_ssh_list).post(api_ssh_add))
        .route("/api/cpanel/cron", get(api_cron_list).post(api_cron_save))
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

async fn api_sqlite_tables(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Query(q): Query<HashMap<String, String>>) -> Response {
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

async fn api_sqlite_query(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<SqliteQueryReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::sqlite_query(&body.db, &body.sql) {
        Ok(res) => Json(res).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_sqlite_export(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Query(q): Query<HashMap<String, String>>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let p = cpanel::safe_path(q.get("db").map(|s| s.as_str()).unwrap_or(""));
    match tokio::fs::read(&p).await {
        Ok(bytes) => {
            let fname = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "database.db".into());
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
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/gzip".to_string()),
                (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", name.to_string_lossy())),
            ],
            bytes,
        ).into_response(),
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

#[derive(Deserialize)]
struct StackReq {
    stack: String,
}

async fn api_stack_install(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<StackReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match tokio::task::spawn_blocking(move || cpanel::install_stack(&body.stack)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(out) => Json(serde_json::json!({"ok": true, "output": out})).into_response(),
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

async fn api_ssh_add(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<SshKeyReq>) -> Response {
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

async fn api_cron_save(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<CronReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::save_cron_jobs(&body.jobs) {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}
