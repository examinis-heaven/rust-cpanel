use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::load_config;
use crate::security::{constant_time_eq, validate_ws_origin, SecurityState, SessionInfo};
use crate::system_info::MetricsCollector;
use crate::terminal::TerminalManager;

pub const SESSION_COOKIE: &str = "panel_session";

pub struct RateBucket {
    pub count: u32,
    pub window_start: Instant,
}

pub struct AppState {
    pub sec: SecurityState,
    pub metrics: MetricsCollector,
    pub term: TerminalManager,
    pub rate_limits: Mutex<HashMap<String, RateBucket>>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            sec: SecurityState::new(),
            metrics: MetricsCollector::new(),
            term: TerminalManager::new(),
            rate_limits: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_rate_limit(&self, key: &str, max_req: u32, window: Duration) -> Result<(), u64> {
        let now = Instant::now();
        let mut map = self.rate_limits.lock().unwrap();
        if map.len() > 4096 {
            map.retain(|_, b| now.duration_since(b.window_start) < Duration::from_secs(120));
        }
        let entry = map.entry(key.to_string()).or_insert(RateBucket {
            count: 0,
            window_start: now,
        });
        let elapsed = now.duration_since(entry.window_start);
        if elapsed >= window {
            entry.count = 1;
            entry.window_start = now;
            Ok(())
        } else if entry.count >= max_req {
            let retry_after = (window - elapsed).as_secs().max(1);
            Err(retry_after)
        } else {
            entry.count += 1;
            Ok(())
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

/// Global rate-limiting middleware (returns 429 Too Many Requests + Retry-After on flood / brute-force).
pub async fn rate_limit_middleware(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let ip = real_client_ip(req.headers(), addr);
    let is_auth = path == "/api/login" || path == "/api/auth/verify-2fa";
    let (bucket_key, limit, window) = if is_auth {
        (format!("auth:{}", ip), 15u32, Duration::from_secs(60))
    } else {
        (format!("gen:{}", ip), 150u32, Duration::from_secs(10))
    };
    if let Err(retry_after) = st.check_rate_limit(&bucket_key, limit, window) {
        let mut res = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "detail": "Terlalu banyak permintaan (Rate limit aktif). Coba lagi sebentar.",
                "retry_after": retry_after
            })),
        )
            .into_response();
        if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
            res.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return res;
    }
    next.run(req).await
}

/// Global hardened security headers middleware (OWASP recommended + CSP).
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
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        ),
    );
    if is_https {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    res
}
