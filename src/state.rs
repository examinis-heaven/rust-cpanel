use axum::{
    http::{header, HeaderMap, Method, StatusCode},
    Json,
};

use crate::config::load_config;
use crate::security::{validate_ws_origin, SecurityState, SessionInfo};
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
        if csrf != sess.csrf_token {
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
