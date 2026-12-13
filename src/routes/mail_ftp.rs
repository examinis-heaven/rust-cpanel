use axum::{
    extract::{ConnectInfo, Path as AxumPath, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::config::{self, load_config, save_config};
use crate::cpanel;
use crate::ftp;
use crate::security::audit_log;
use crate::state::{require_auth, AppState};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/cpanel/smtp", get(api_smtp_get).post(api_smtp_save))
        .route("/api/cpanel/smtp/test", post(api_smtp_test))
        .route("/api/cpanel/email/google-workspace", post(api_email_google_workspace))
        .route("/api/cpanel/email/dns", post(api_email_dns_add))
        .route("/api/cpanel/ftp", get(api_ftp_list).post(api_ftp_create))
        .route("/api/cpanel/ftp/:id", delete(api_ftp_delete))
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
    match tokio::task::spawn_blocking(move || cpanel::send_smtp_email(&cfg, &body.subject, &body.body))
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
    {
        Ok(msg) => Json(serde_json::json!({"ok": true, "output": msg})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct GoogleWorkspaceReq {
    domain: String,
    #[serde(default)]
    verify_token: String,
    #[serde(default)]
    dkim_key: String,
    #[serde(default)]
    apply_mx: bool,
    #[serde(default)]
    apply_spf: bool,
    #[serde(default)]
    apply_dmarc: bool,
}

async fn api_email_google_workspace(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<GoogleWorkspaceReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let cfg = load_config().cloudflare;
    let dom = body.domain.trim().to_lowercase();
    if dom.is_empty() || !dom.contains('.') {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "Domain tidak valid"}))).into_response();
    }

    let res = tokio::task::spawn_blocking(move || -> Result<Vec<String>, String> {
        let mut results = Vec::new();
        let mut add_rec = |label: &str, payload: serde_json::Value| {
            let s = payload.to_string();
            match cpanel::cf_request(&cfg, "POST", "/dns_records", Some(&s)) {
                Ok(v) if v["success"].as_bool().unwrap_or(false) => {
                    results.push(format!("OK: {}", label));
                }
                Ok(v) => {
                    let msg = v["errors"][0]["message"].as_str().unwrap_or("Sudah ada / ditolak Cloudflare");
                    results.push(format!("INFO ({}): {}", label, msg));
                }
                Err(e) => results.push(format!("ERR ({}): {}", label, e)),
            }
        };

        if body.apply_mx {
            add_rec(
                "MX smtp.google.com (Priority 1)",
                serde_json::json!({ "type": "MX", "name": dom, "content": "smtp.google.com", "priority": 1, "ttl": 1 }),
            );
        }
        if body.apply_spf {
            add_rec(
                "TXT SPF (include:_spf.google.com)",
                serde_json::json!({ "type": "TXT", "name": dom, "content": "v=spf1 include:_spf.google.com ~all", "ttl": 1 }),
            );
        }
        if body.apply_dmarc {
            add_rec(
                "TXT DMARC (_dmarc)",
                serde_json::json!({ "type": "TXT", "name": format!("_dmarc.{}", dom), "content": format!("v=DMARC1; p=none; rua=mailto:postmaster@{}", dom), "ttl": 1 }),
            );
        }
        let vt = body.verify_token.trim();
        if !vt.is_empty() {
            let val = if vt.starts_with("google-site-verification=") {
                vt.to_string()
            } else {
                format!("google-site-verification={}", vt)
            };
            add_rec(
                "TXT Google Site Verification",
                serde_json::json!({ "type": "TXT", "name": dom, "content": val, "ttl": 1 }),
            );
        }
        let dk = body.dkim_key.trim();
        if !dk.is_empty() {
            add_rec(
                "TXT DKIM (google._domainkey)",
                serde_json::json!({ "type": "TXT", "name": format!("google._domainkey.{}", dom), "content": dk, "ttl": 1 }),
            );
        }
        if results.is_empty() {
            return Err("Pilih minimal 1 record untuk diterapkan".into());
        }
        Ok(results)
    }).await.unwrap_or_else(|e| Err(e.to_string()));

    match res {
        Ok(results) => {
            audit_log("email_gworkspace_dns", &sess.username, &addr.ip().to_string(), &results.join(" | "));
            Json(serde_json::json!({"ok": true, "results": results})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct EmailDnsAddReq {
    rtype: String,
    name: String,
    content: String,
    #[serde(default)]
    priority: u16,
}

async fn api_email_dns_add(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<EmailDnsAddReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let cfg = load_config().cloudflare;
    let rtype = body.rtype.trim().to_uppercase();
    let payload = if rtype == "MX" {
        serde_json::json!({
            "type": "MX",
            "name": body.name.trim(),
            "content": body.content.trim(),
            "priority": body.priority.max(1),
            "ttl": 1
        })
    } else {
        serde_json::json!({
            "type": "TXT",
            "name": body.name.trim(),
            "content": body.content.trim(),
            "ttl": 1
        })
    }.to_string();
    match tokio::task::spawn_blocking(move || cpanel::cf_request(&cfg, "POST", "/dns_records", Some(&payload)))
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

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
