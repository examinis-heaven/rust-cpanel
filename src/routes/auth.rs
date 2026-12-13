use axum::{
    extract::{ConnectInfo, Path as AxumPath, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::config::load_config;
use crate::security::{
    audit_log, consume_recovery_code, generate_recovery_codes, generate_totp_secret, has_admin,
    hash_password, load_users, save_users, verify_dummy_password, verify_password,
    verify_totp_step,
};
use crate::state::{
    extract_cookie, is_https_request, real_client_ip, require_auth, AppState, SESSION_COOKIE,
};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/auth/status", get(api_auth_status))
        .route("/api/auth/login", post(api_login))
        .route("/api/auth/logout", post(api_logout))
        .route("/api/account/info", get(api_account_info))
        .route("/api/account/password", post(api_account_password))
        .route("/api/account/2fa", post(api_account_2fa))
        .route("/api/account/sessions", get(api_sessions_list))
        .route("/api/account/sessions/:id", delete(api_sessions_revoke))
        .route("/api/account/sessions/revoke-others", post(api_sessions_revoke_others))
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
    headers: HeaderMap,
    Json(body): Json<LoginReq>,
) -> Response {
    let ip = real_client_ip(&headers, addr);
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let uname = body.username.trim();
    let rate_key = format!("{}|{}", ip, uname.to_lowercase());

    if let Err(wait) = st.sec.check_rate_limit(&rate_key) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, wait.to_string())],
            Json(serde_json::json!({"detail": format!("Terkunci sementara (backoff). Coba lagi dalam {} detik.", wait), "retry_after": wait})),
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

    let mut users = load_users();
    let pass_ok = match users.get(uname) {
        Some(u) => verify_password(&body.password, &u.password_hash),
        None => {
            verify_dummy_password(&body.password);
            false
        }
    };
    if !pass_ok {
        let lock = st.sec.record_fail(&rate_key);
        audit_log("login_failed", uname, &ip, "Wrong credentials");
        let msg = if lock > 0 {
            format!("Username atau password salah (terkunci {} detik)", lock)
        } else {
            "Username atau password salah".into()
        };
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"detail": msg}))).into_response();
    }

    // 2FA TOTP (with replay protection) OR One-Time Recovery Code
    let mut users_dirty = false;
    let mut used_recovery = false;
    if let Some(u) = users.get_mut(uname) {
        if !u.totp_secret.is_empty() {
            let code = body.totp.trim();
            if let Some(step) = verify_totp_step(&u.totp_secret, code, u.last_totp_step) {
                u.last_totp_step = step;
                users_dirty = true;
            } else if consume_recovery_code(&mut u.recovery_codes, code) {
                used_recovery = true;
                users_dirty = true;
            } else {
                let lock = st.sec.record_fail(&rate_key);
                audit_log("login_failed_2fa", uname, &ip, "Invalid/replayed TOTP or recovery code");
                let msg = if lock > 0 {
                    format!("Kode 2FA / Recovery tidak valid (terkunci {} detik)", lock)
                } else {
                    "Kode 2FA TOTP atau Recovery Code tidak valid".into()
                };
                return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"detail": msg}))).into_response();
            }
        }
    }
    if users_dirty {
        let _ = save_users(&users);
    }

    st.sec.clear_fail(&rate_key);
    let (token, csrf) = st.sec.create_session(uname, &ip, ua);
    audit_log(
        if used_recovery { "login_recovery_code" } else { "login_success" },
        uname,
        &ip,
        ua,
    );
    let secure_flag = if is_https_request(&headers) { "; Secure" } else { "" };
    let cookie = format!(
        "{}={}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800{}",
        SESSION_COOKIE, token, secure_flag
    );
    (
        [(header::SET_COOKIE, cookie)],
        Json(serde_json::json!({
            "ok": true,
            "username": uname,
            "csrf_token": csrf,
            "used_recovery": used_recovery,
        })),
    )
        .into_response()
}

async fn api_logout(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let ip = real_client_ip(&headers, addr);
    if let Ok(sess) = require_auth(&st, &headers, &method) {
        let token = extract_cookie(&headers, SESSION_COOKIE);
        st.sec.destroy_session(&token);
        audit_log("logout", &sess.username, &ip, "");
    }
    let secure_flag = if is_https_request(&headers) { "; Secure" } else { "" };
    let cookie = format!(
        "{}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{}",
        SESSION_COOKIE, secure_flag
    );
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
    let (totp_enabled, recovery_remaining) = users
        .get(&sess.username)
        .map(|u| (!u.totp_secret.is_empty(), u.recovery_codes.len()))
        .unwrap_or((false, 0));
    Json(serde_json::json!({
        "username": sess.username,
        "totp_enabled": totp_enabled,
        "recovery_remaining": recovery_remaining,
    }))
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
    if body.new_password.len() < 8 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "Password baru minimal 8 karakter"})),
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
    // Auto-revoke all other active sessions on password change
    let cur_tok = extract_cookie(&headers, SESSION_COOKIE);
    let revoked = st.sec.revoke_other_sessions(&sess.username, &cur_tok);
    let ip = real_client_ip(&headers, addr);
    audit_log(
        "password_changed",
        &sess.username,
        &ip,
        &format!("revoked {} other session(s)", revoked),
    );
    Json(serde_json::json!({"ok": true, "revoked_others": revoked})).into_response()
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
    let ip = real_client_ip(&headers, addr);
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
        let (plain_codes, hashed_codes) = generate_recovery_codes(8);
        let uri = format!(
            "otpauth://totp/RustCPanel:{}?secret={}&issuer=RustCPanel",
            sess.username, secret
        );
        u.totp_secret = secret.clone();
        u.recovery_codes = hashed_codes;
        u.last_totp_step = 0;
        let _ = save_users(&users);
        audit_log("2fa_enabled", &sess.username, &ip, "with 8 recovery codes");
        Json(serde_json::json!({
            "ok": true,
            "totp_enabled": true,
            "secret": secret,
            "otpauth_uri": uri,
            "recovery_codes": plain_codes,
        }))
        .into_response()
    } else {
        u.totp_secret = String::new();
        u.recovery_codes.clear();
        u.last_totp_step = 0;
        let _ = save_users(&users);
        audit_log("2fa_disabled", &sess.username, &ip, "");
        Json(serde_json::json!({"ok": true, "totp_enabled": false})).into_response()
    }
}

async fn api_sessions_list(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let cur_tok = extract_cookie(&headers, SESSION_COOKIE);
    let sessions = st.sec.list_user_sessions(&sess.username, &cur_tok);
    Json(serde_json::json!({ "sessions": sessions })).into_response()
}

async fn api_sessions_revoke(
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
    let removed = st.sec.revoke_session_by_id(&sess.username, &id);
    if removed {
        let ip = real_client_ip(&headers, addr);
        audit_log("session_revoked", &sess.username, &ip, &id);
    }
    Json(serde_json::json!({ "ok": removed })).into_response()
}

async fn api_sessions_revoke_others(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let cur_tok = extract_cookie(&headers, SESSION_COOKIE);
    let count = st.sec.revoke_other_sessions(&sess.username, &cur_tok);
    let ip = real_client_ip(&headers, addr);
    audit_log("sessions_revoked_others", &sess.username, &ip, &format!("count={}", count));
    Json(serde_json::json!({ "ok": true, "revoked": count })).into_response()
}
