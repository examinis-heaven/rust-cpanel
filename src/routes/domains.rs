use axum::{
    extract::{ConnectInfo, Path as AxumPath, Query, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::config::{self, load_config, save_config};
use crate::cpanel;
use crate::security::audit_log;
use crate::state::{require_auth, AppState};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/cpanel/domains", get(api_domains_list).post(api_domains_create).delete(api_domains_delete))
        .route("/api/cpanel/ssl/selfsigned", post(api_ssl_selfsigned))
        .route("/api/cpanel/ssl/certbot", post(api_ssl_certbot))
        .route("/api/cpanel/cloudflare/config", get(api_cf_get).post(api_cf_save))
        .route("/api/cpanel/cloudflare/records", get(api_cf_records).post(api_cf_add_record))
        .route("/api/cpanel/cloudflare/records/:id", delete(api_cf_del_record))
        .route("/api/cpanel/nginx", get(api_nginx_list).post(api_nginx_save))
        .route("/api/cpanel/security/ipblock", get(api_ipblock_get).post(api_ipblock_save))
        .route("/api/cpanel/disk-usage", get(api_disk_usage))
        .route("/api/cpanel/dir-privacy", get(api_dir_privacy_list).post(api_dir_privacy_save))
        .route("/api/cpanel/dir-privacy/:id", delete(api_dir_privacy_del))
        .route("/api/cpanel/redirects", get(api_redirects_list).post(api_redirects_save))
        .route("/api/cpanel/redirects/:id", delete(api_redirects_del))
        .route("/api/cpanel/error-pages", get(api_error_page_get).post(api_error_page_save))
}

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

async fn api_nginx_save(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<NginxSaveReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::save_nginx_site(&body.name, &body.content, body.enable) {
        Ok(msg) => Json(serde_json::json!({"ok": true, "output": msg})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_ipblock_get(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(serde_json::json!({"ips": cpanel::get_ip_blocklist()})).into_response()
}

#[derive(Deserialize)]
struct IpBlockReq {
    ips: Vec<String>,
}

async fn api_ipblock_save(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<IpBlockReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::save_ip_blocklist(&body.ips) {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_disk_usage(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Query(q): Query<HashMap<String, String>>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let path = q.get("path").cloned().unwrap_or_else(|| "/var/www".into());
    match tokio::task::spawn_blocking(move || cpanel::disk_usage_breakdown(&path)).await.unwrap_or_else(|e| Err(e.to_string())) {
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

async fn api_dir_privacy_save(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<DirPrivacyReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::save_dir_privacy(&body.path, &body.label, &body.username, &body.password) {
        Ok(r) => Json(serde_json::json!({"ok": true, "rule": r})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_dir_privacy_del(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, AxumPath(id): AxumPath<String>) -> Response {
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

async fn api_redirects_save(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<RedirectReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::save_redirect(&body.domain, &body.source_path, &body.target_url, body.code) {
        Ok(r) => Json(serde_json::json!({"ok": true, "rule": r})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_redirects_del(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, AxumPath(id): AxumPath<String>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::delete_redirect(&id) {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_error_page_get(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Query(q): Query<HashMap<String, String>>) -> Response {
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

async fn api_error_page_save(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<ErrorPageReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    match cpanel::save_error_page(&body.code, &body.html) {
        Ok(p) => Json(serde_json::json!({"ok": true, "path": p})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}
