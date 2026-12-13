use axum::{
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::config::load_config;
use crate::security::{
    audit_log, generate_totp_secret, has_admin, hash_password, load_users, save_users,
    verify_password, verify_totp,
};
use crate::state::{extract_cookie, require_auth, AppState, SESSION_COOKIE};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/auth/status", get(api_auth_status))
        .route("/api/auth/login", post(api_login))
        .route("/api/auth/logout", post(api_logout))
        .route("/api/account/info", get(api_account_info))
        .route("/api/account/password", post(api_account_password))
        .route("/api/account/2fa", post(api_account_2fa))
}

async fn api_auth_status(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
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
        )
            .into_response();
    }
    if !has_admin() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "Admin belum dibuat. Jalankan ./rust-panel --setup"})),
        )
            .into_response();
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
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"detail": "Kode 2FA TOTP tidak valid"})),
        )
            .into_response();
    }

    st.sec.clear_fail(&ip);
    let (token, csrf) = st.sec.create_session(body.username.trim());
    audit_log("login_success", body.username.trim(), &ip, "");
    let cookie = format!(
        "{}={}; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400",
        SESSION_COOKIE, token
    );
    (
        [(header::SET_COOKIE, cookie)],
        Json(serde_json::json!({"ok": true, "username": body.username.trim(), "csrf_token": csrf})),
    )
        .into_response()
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

async fn api_account_info(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let users = load_users();
    let totp_enabled = users
        .get(&sess.username)
        .map(|u| !u.totp_secret.is_empty())
        .unwrap_or(false);
    Json(serde_json::json!({ "username": sess.username, "totp_enabled": totp_enabled }))
        .into_response()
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
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    if body.new_password.len() < 6 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "Password baru minimal 6 karakter"})),
        )
            .into_response();
    }
    let mut users = load_users();
    let Some(u) = users.get_mut(&sess.username) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"detail": "User tidak ditemukan"})),
        )
            .into_response();
    };
    if !verify_password(&body.current_password, &u.password_hash) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "Password saat ini salah"})),
        )
            .into_response();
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
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let mut users = load_users();
    let Some(u) = users.get_mut(&sess.username) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"detail": "User tidak ditemukan"})),
        )
            .into_response();
    };
    if body.enable {
        let secret = generate_totp_secret();
        let uri = format!(
            "otpauth://totp/RustCPanel:{}?secret={}&issuer=RustCPanel",
            sess.username, secret
        );
        u.totp_secret = secret.clone();
        let _ = save_users(&users);
        audit_log("2fa_enabled", &sess.username, &addr.ip().to_string(), "");
        Json(serde_json::json!({"ok": true, "totp_enabled": true, "secret": secret, "otpauth_uri": uri}))
            .into_response()
    } else {
        u.totp_secret = String::new();
        let _ = save_users(&users);
        audit_log("2fa_disabled", &sess.username, &addr.ip().to_string(), "");
        Json(serde_json::json!({"ok": true, "totp_enabled": false})).into_response()
    }
}
