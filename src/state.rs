use axum::{
    extract::Request,
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::Response,
    Json,
};
use std::net::SocketAddr;

use crate::config::load_config;
use crate::security::{constant_time_eq, validate_ws_origin, SecurityState, SessionInfo};
use crate::system_info::MetricsCollector;
use crate::terminal::TerminalManager;

pub const SESSION_COOKIE: &str = "panel_session";

pub struct AppState {
    pub sec: SecurityState,
    pub metrics: MetricsCollector,
    pub term: TerminalManager,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            sec: SecurityState::new(),
            metrics: MetricsCollector::new(),
            term: TerminalManager::new(),
        }
    }
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> String {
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

/// Extracts real client IP behind Cloudflare Tunnel / reverse proxies (`CF-Connecting-IP` -> `X-Forwarded-For` -> peer IP).
pub fn real_client_ip(headers: &HeaderMap, peer: SocketAddr) -> String {
    if let Some(cf) = headers.get("CF-Connecting-IP").and_then(|v| v.to_str().ok()) {
        let trimmed = cf.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(xff) = headers.get("X-Forwarded-For").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next().map(|s| s.trim()) {
            if !first.is_empty() {
                return first.to_string();
            }
        }
    }
    peer.ip().to_string()
}

pub fn is_https_request(headers: &HeaderMap) -> bool {
    if let Some(proto) = headers.get("X-Forwarded-Proto").and_then(|v| v.to_str().ok()) {
        if proto.eq_ignore_ascii_case("https") {
            return true;
        }
    }
    if let Some(cfv) = headers.get("CF-Visitor").and_then(|v| v.to_str().ok()) {
        if cfv.contains("\"https\"") {
            return true;
        }
    }
    false
}

pub fn require_auth(
    state: &AppState,
    headers: &HeaderMap,
    method: &Method,
) -> Result<SessionInfo, (StatusCode, Json<serde_json::Value>)> {
    let cfg = load_config();
    let token = extract_cookie(headers, SESSION_COOKIE);
    let sess = state
        .sec
        .get_session(&token, cfg.session_timeout_minutes)
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"detail": "Sesi tidak valid"})),
            )
        })?;

    if matches!(*method, Method::POST | Method::PUT | Method::DELETE | Method::PATCH) {
        let csrf = headers
            .get("X-CSRF-Token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !constant_time_eq(csrf.as_bytes(), sess.csrf_token.as_bytes()) {
            return Err((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"detail": "CSRF token tidak valid"})),
            ));
        }
    }
    Ok(sess)
}

pub fn require_ws_auth(state: &AppState, headers: &HeaderMap) -> Option<SessionInfo> {
    let cfg = load_config();
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    if !validate_ws_origin(origin, host, &cfg.allowed_origins) {
        return None;
    }
    let token = extract_cookie(headers, SESSION_COOKIE);
    state.sec.get_session(&token, cfg.session_timeout_minutes)
}

/// Global hardened security headers middleware (OWASP recommended).
pub async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let is_https = is_https_request(req.headers());
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    h.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("geolocation=(), microphone=(), camera=()"),
    );
    if is_https {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    res
}
