use axum::{
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, Method, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;
use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{load_config, save_config};
use crate::security::audit_log;
use crate::state::{require_auth, AppState};

// Cache: (client_email, access_token, expires_at_unix)
static GSC_TOKEN_CACHE: OnceLock<Mutex<Option<(String, String, u64)>>> = OnceLock::new();

fn token_cache() -> &'static Mutex<Option<(String, String, u64)>> {
    GSC_TOKEN_CACHE.get_or_init(|| Mutex::new(None))
}

fn clear_token_cache() {
    if let Ok(mut g) = token_cache().lock() {
        *g = None;
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn extract_client_email(sa_json: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(sa_json).ok()?;
    v.get("client_email")?.as_str().map(|s| s.to_string())
}

fn exchange_service_account_token(sa_json: &str) -> Result<String, String> {
    let v: serde_json::Value = serde_json::from_str(sa_json)
        .map_err(|e| format!("Service Account JSON tidak valid: {}", e))?;
    let client_email = v
        .get("client_email")
        .and_then(|x| x.as_str())
        .ok_or("Field 'client_email' tidak ditemukan di Service Account JSON")?;
    let private_key = v
        .get("private_key")
        .and_then(|x| x.as_str())
        .ok_or("Field 'private_key' tidak ditemukan di Service Account JSON")?;
    let token_uri = v
        .get("token_uri")
        .and_then(|x| x.as_str())
        .unwrap_or("https://oauth2.googleapis.com/token");

    let now = now_unix();
    if let Ok(g) = token_cache().lock() {
        if let Some((ref email, ref tok, exp)) = *g {
            if email == client_email && exp > now + 60 {
                return Ok(tok.clone());
            }
        }
    }

    let header = serde_json::json!({"alg": "RS256", "typ": "JWT"});
    let claims = serde_json::json!({
        "iss": client_email,
        "scope": "https://www.googleapis.com/auth/webmasters",
        "aud": token_uri,
        "iat": now,
        "exp": now + 3600
    });
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).map_err(|e| e.to_string())?);
    let c_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).map_err(|e| e.to_string())?);
    let signing_input = format!("{}.{}", h_b64, c_b64);

    // Write temporary private key file with strict 0600 permissions and delete immediately after signing
    let tmp_path = std::env::temp_dir().join(format!("rp_gsc_key_{}_{}.pem", std::process::id(), now));
    {
        let mut f = std::fs::File::create(&tmp_path)
            .map_err(|e| format!("Gagal membuat temp key file: {}", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }
        f.write_all(private_key.as_bytes())
            .map_err(|e| format!("Gagal menulis temp key file: {}", e))?;
    }

    let mut sign_cmd = Command::new("openssl");
    sign_cmd
        .args(["dgst", "-sha256", "-sign"])
        .arg(&tmp_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let sign_res = (|| -> Result<Vec<u8>, String> {
        let mut child = sign_cmd
            .spawn()
            .map_err(|e| format!("openssl tidak tersedia di server: {}", e))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(signing_input.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "Gagal menandatangani JWT dengan openssl: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(out.stdout)
    })();

    let _ = std::fs::remove_file(&tmp_path);
    let sig = sign_res?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    let jwt = format!("{}.{}", signing_input, sig_b64);

    let form_body = format!(
        "grant_type={}&assertion={}",
        pct_encode("urn:ietf:params:oauth:grant-type:jwt-bearer"),
        pct_encode(&jwt)
    );

    let out = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "15",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/x-www-form-urlencoded",
            "-d",
            &form_body,
            token_uri,
        ])
        .output()
        .map_err(|e| format!("curl gagal dijalankan: {}", e))?;

    let txt = String::from_utf8_lossy(&out.stdout).into_owned();
    let tok_val: serde_json::Value =
        serde_json::from_str(&txt).map_err(|_| format!("OAuth2 response non-JSON: {}", txt))?;

    if let Some(tok) = tok_val.get("access_token").and_then(|x| x.as_str()) {
        let expires_in = tok_val
            .get("expires_in")
            .and_then(|x| x.as_u64())
            .unwrap_or(3600);
        if let Ok(mut g) = token_cache().lock() {
            *g = Some((client_email.to_string(), tok.to_string(), now + expires_in));
        }
        Ok(tok.to_string())
    } else {
        let err = tok_val
            .get("error_description")
            .or_else(|| tok_val.get("error"))
            .and_then(|x| x.as_str())
            .unwrap_or(&txt);
        Err(format!("Google OAuth2 gagal: {}", err))
    }
}

fn exchange_oauth_refresh_token(client_id: &str, client_secret: &str, refresh_token: &str) -> Result<String, String> {
    let cache_key = format!("oauth:{}", client_id);
    let now = now_unix();
    if let Ok(g) = token_cache().lock() {
        if let Some((ref k, ref tok, exp)) = *g {
            if k == &cache_key && exp > now + 60 {
                return Ok(tok.clone());
            }
        }
    }
    let form_body = format!(
        "client_id={}&client_secret={}&refresh_token={}&grant_type=refresh_token",
        pct_encode(client_id),
        pct_encode(client_secret),
        pct_encode(refresh_token)
    );
    let out = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "15",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/x-www-form-urlencoded",
            "-d",
            &form_body,
            "https://oauth2.googleapis.com/token",
        ])
        .output()
        .map_err(|e| format!("curl gagal dijalankan: {}", e))?;
    let txt = String::from_utf8_lossy(&out.stdout).into_owned();
    let v: serde_json::Value =
        serde_json::from_str(&txt).map_err(|_| format!("OAuth2 refresh non-JSON: {}", txt))?;
    if let Some(tok) = v.get("access_token").and_then(|x| x.as_str()) {
        let expires_in = v.get("expires_in").and_then(|x| x.as_u64()).unwrap_or(3600);
        if let Ok(mut g) = token_cache().lock() {
            *g = Some((cache_key, tok.to_string(), now + expires_in));
        }
        Ok(tok.to_string())
    } else {
        let err = v
            .get("error_description")
            .or_else(|| v.get("error"))
            .and_then(|x| x.as_str())
            .unwrap_or(&txt);
        Err(format!("OAuth2 refresh token gagal: {}", err))
    }
}

fn resolve_gsc_token() -> Result<String, String> {
    let gsc = load_config().gsc;
    let cid = gsc.oauth_client_id.trim();
    let csec = gsc.oauth_client_secret.trim();
    let rtok = gsc.oauth_refresh_token.trim();
    if !cid.is_empty() && !csec.is_empty() && !rtok.is_empty() {
        return exchange_oauth_refresh_token(cid, csec, rtok);
    }
    let sa = gsc.service_account_json.trim();
    if !sa.is_empty() {
        return exchange_service_account_token(sa);
    }
    let tok = gsc.access_token.trim();
    if !tok.is_empty() {
        return Ok(tok.to_string());
    }
    Err("Google Search Console belum dikonfigurasi. Hubungkan OAuth2 Permanen atau tempel Service Account JSON terlebih dahulu.".into())
}

fn gsc_api_call(
    token: &str,
    method: &str,
    url: &str,
    body: Option<&str>,
) -> Result<(u16, serde_json::Value), String> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "--max-time",
        "20",
        "-X",
        method,
        "-w",
        "\n__HTTP_CODE__:%{http_code}",
        "-H",
        &format!("Authorization: Bearer {}", token),
        "-H",
        "Content-Type: application/json",
    ]);
    if let Some(b) = body {
        cmd.args(["-d", b]);
    }
    cmd.arg(url);

    let out = cmd.output().map_err(|e| e.to_string())?;
    let raw = String::from_utf8_lossy(&out.stdout).into_owned();
    let (body_txt, code_str) = match raw.rsplit_once("\n__HTTP_CODE__:") {
        Some((b, c)) => (b.trim(), c.trim()),
        None => (raw.trim(), "0"),
    };
    let status: u16 = code_str.parse().unwrap_or(0);
    let val = if body_txt.is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_str(body_txt)
            .unwrap_or_else(|_| serde_json::json!({"raw": body_txt}))
    };

    if status >= 400 || status == 0 {
        let msg = val
            .pointer("/error/message")
            .and_then(|x| x.as_str())
            .or_else(|| val.get("raw").and_then(|x| x.as_str()))
            .unwrap_or("Permintaan ke Google Search Console API gagal");
        return Err(format!("HTTP {} — {}", status, msg));
    }
    Ok((status, val))
}

fn fmt_date_days_ago(days_ago: i64) -> String {
    // Simple UTC date calculator without adding chrono crate
    let secs = (now_unix() as i64) - (days_ago * 86400);
    let z = secs.div_euclid(86400) + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}", yr, m, d)
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/cpanel/gsc/config", get(api_gsc_get).post(api_gsc_save))
        .route("/api/cpanel/gsc/oauth-url", post(api_gsc_oauth_url))
        .route("/api/cpanel/gsc/oauth-callback", get(api_gsc_oauth_callback))
        .route(
            "/api/cpanel/gsc/sites",
            get(api_gsc_sites_list)
                .post(api_gsc_sites_add)
                .delete(api_gsc_sites_del),
        )
        .route("/api/cpanel/gsc/analytics", post(api_gsc_analytics))
        .route(
            "/api/cpanel/gsc/sitemaps",
            get(api_gsc_sitemaps_list)
                .post(api_gsc_sitemaps_submit)
                .delete(api_gsc_sitemaps_del),
        )
        .route("/api/cpanel/gsc/inspect", post(api_gsc_inspect))
        .route("/api/cpanel/gsc/batch-inspect", post(api_gsc_batch_inspect))
}

async fn api_gsc_get(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) {
        return e.into_response();
    }
    let gsc = load_config().gsc;
    let has_sa = !gsc.service_account_json.trim().is_empty();
    let has_tok = !gsc.access_token.trim().is_empty();
    let has_oauth_client =
        !gsc.oauth_client_id.trim().is_empty() && !gsc.oauth_client_secret.trim().is_empty();
    let has_oauth_refresh = has_oauth_client && !gsc.oauth_refresh_token.trim().is_empty();
    let client_email = if has_sa {
        extract_client_email(gsc.service_account_json.trim()).unwrap_or_default()
    } else {
        String::new()
    };
    let auth_mode = if has_oauth_refresh {
        "oauth2_refresh"
    } else if has_sa {
        "service_account"
    } else if has_tok {
        "access_token"
    } else {
        "none"
    };
    Json(serde_json::json!({
        "configured": has_oauth_refresh || has_sa || has_tok,
        "auth_mode": auth_mode,
        "has_oauth_client": has_oauth_client,
        "has_oauth_refresh": has_oauth_refresh,
        "oauth_client_id": gsc.oauth_client_id,
        "has_service_account": has_sa,
        "client_email": client_email,
        "has_access_token": has_tok,
        "default_site": gsc.default_site,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct GscSaveReq {
    #[serde(default)]
    service_account_json: String,
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    oauth_client_id: String,
    #[serde(default)]
    oauth_client_secret: String,
    #[serde(default)]
    oauth_refresh_token: String,
    #[serde(default)]
    default_site: String,
    #[serde(default)]
    clear_credentials: bool,
}

async fn api_gsc_save(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<GscSaveReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let mut cfg = load_config();
    if body.clear_credentials {
        cfg.gsc.service_account_json.clear();
        cfg.gsc.access_token.clear();
        cfg.gsc.oauth_client_id.clear();
        cfg.gsc.oauth_client_secret.clear();
        cfg.gsc.oauth_refresh_token.clear();
        clear_token_cache();
    } else {
        if !body.oauth_client_id.trim().is_empty() {
            cfg.gsc.oauth_client_id = body.oauth_client_id.trim().to_string();
            clear_token_cache();
        }
        if !body.oauth_client_secret.trim().is_empty() {
            cfg.gsc.oauth_client_secret = body.oauth_client_secret.trim().to_string();
            clear_token_cache();
        }
        if !body.oauth_refresh_token.trim().is_empty() {
            cfg.gsc.oauth_refresh_token = body.oauth_refresh_token.trim().to_string();
            clear_token_cache();
        }
        let sa = body.service_account_json.trim();
        if !sa.is_empty() {
            let v: serde_json::Value = match serde_json::from_str(sa) {
                Ok(v) => v,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"detail": format!("Service Account JSON tidak valid: {}", e)})),
                    )
                        .into_response();
                }
            };
            if v.get("client_email").and_then(|x| x.as_str()).is_none()
                || v.get("private_key").and_then(|x| x.as_str()).is_none()
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"detail": "Service Account JSON wajib memiliki 'client_email' dan 'private_key'."})),
                )
                    .into_response();
            }
            cfg.gsc.service_account_json = sa.to_string();
            clear_token_cache();
        }
        let tok = body.access_token.trim();
        if !tok.is_empty() {
            cfg.gsc.access_token = tok.to_string();
        }
    }
    if !body.default_site.trim().is_empty() || body.clear_credentials {
        cfg.gsc.default_site = body.default_site.trim().to_string();
    }
    if let Err(e) = save_config(&cfg) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"detail": e})),
        )
            .into_response();
    }
    audit_log(
        "gsc_config_save",
        &sess.username,
        &addr.ip().to_string(),
        &format!("default_site={}", cfg.gsc.default_site),
    );
    let client_email = extract_client_email(cfg.gsc.service_account_json.trim()).unwrap_or_default();
    let has_oauth_client =
        !cfg.gsc.oauth_client_id.trim().is_empty() && !cfg.gsc.oauth_client_secret.trim().is_empty();
    let has_oauth_refresh = has_oauth_client && !cfg.gsc.oauth_refresh_token.trim().is_empty();
    Json(serde_json::json!({
        "ok": true,
        "has_oauth_client": has_oauth_client,
        "has_oauth_refresh": has_oauth_refresh,
        "has_service_account": !cfg.gsc.service_account_json.trim().is_empty(),
        "client_email": client_email,
        "has_access_token": !cfg.gsc.access_token.trim().is_empty(),
        "default_site": cfg.gsc.default_site,
    }))
    .into_response()
}

fn build_redirect_uri(headers: &HeaderMap) -> String {
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("panel.danuseptiadi.my.id");
    let scheme = if host.starts_with("127.0.0.1") || host.starts_with("localhost") {
        "http"
    } else {
        "https"
    };
    format!("{}://{}/api/cpanel/gsc/oauth-callback", scheme, host)
}

async fn api_gsc_oauth_url(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) {
        return e.into_response();
    }
    let gsc = load_config().gsc;
    let cid = gsc.oauth_client_id.trim();
    let csec = gsc.oauth_client_secret.trim();
    if cid.is_empty() || csec.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "Simpan OAuth2 Client ID dan Client Secret terlebih dahulu."})),
        )
            .into_response();
    }
    let redirect = build_redirect_uri(&headers);
    let auth_url = format!(
        "https://accounts.google.com/o/oauth2/v2/auth?client_id={}&redirect_uri={}&response_type=code&scope={}&access_type=offline&prompt=consent",
        pct_encode(cid),
        pct_encode(&redirect),
        pct_encode("https://www.googleapis.com/auth/webmasters")
    );
    Json(serde_json::json!({
        "ok": true,
        "auth_url": auth_url,
        "redirect_uri": redirect,
    }))
    .into_response()
}

async fn api_gsc_oauth_callback(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    // Require authenticated panel session cookie so random visitors cannot hijack callback
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(_) => {
            return Html("<h3>Sesi panel habis. Silakan login kembali ke Rust cPanel lalu ulangi koneksi OAuth2.</h3>".to_string()).into_response();
        }
    };
    if let Some(err) = q.get("error") {
        return Html(format!(
            "<h3>Otorisasi Google dibatalkan / gagal: {}</h3><p><a href=\"/#gsc\">Kembali ke #gsc</a></p>",
            err
        ))
        .into_response();
    }
    let code = q.get("code").cloned().unwrap_or_default();
    if code.is_empty() {
        return Html("<h3>Parameter code tidak ditemukan.</h3><p><a href=\"/#gsc\">Kembali ke #gsc</a></p>".to_string()).into_response();
    }
    let redirect = build_redirect_uri(&headers);
    let res = tokio::task::spawn_blocking(move || {
        let mut cfg = load_config();
        let cid = cfg.gsc.oauth_client_id.trim().to_string();
        let csec = cfg.gsc.oauth_client_secret.trim().to_string();
        if cid.is_empty() || csec.is_empty() {
            return Err("Client ID / Client Secret belum tersimpan.".to_string());
        }
        let form_body = format!(
            "code={}&client_id={}&client_secret={}&redirect_uri={}&grant_type=authorization_code",
            pct_encode(&code),
            pct_encode(&cid),
            pct_encode(&csec),
            pct_encode(&redirect)
        );
        let out = Command::new("curl")
            .args([
                "-sS",
                "--max-time",
                "15",
                "-X",
                "POST",
                "-H",
                "Content-Type: application/x-www-form-urlencoded",
                "-d",
                &form_body,
                "https://oauth2.googleapis.com/token",
            ])
            .output()
            .map_err(|e| e.to_string())?;
        let txt = String::from_utf8_lossy(&out.stdout).into_owned();
        let v: serde_json::Value =
            serde_json::from_str(&txt).map_err(|_| format!("Token response non-JSON: {}", txt))?;
        let rtok = v
            .get("refresh_token")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let atok = v
            .get("access_token")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        if rtok.is_empty() && atok.is_empty() {
            let err = v
                .get("error_description")
                .or_else(|| v.get("error"))
                .and_then(|x| x.as_str())
                .unwrap_or(&txt);
            return Err(format!("Pertukaran token gagal: {}", err));
        }
        if !rtok.is_empty() {
            cfg.gsc.oauth_refresh_token = rtok;
        }
        if !atok.is_empty() {
            let expires_in = v.get("expires_in").and_then(|x| x.as_u64()).unwrap_or(3600);
            if let Ok(mut g) = token_cache().lock() {
                *g = Some((format!("oauth:{}", cid), atok, now_unix() + expires_in));
            }
        }
        save_config(&cfg)?;
        Ok::<bool, String>(!cfg.gsc.oauth_refresh_token.trim().is_empty())
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));

    match res {
        Ok(has_refresh) => {
            audit_log(
                "gsc_oauth_connected",
                &sess.username,
                &addr.ip().to_string(),
                &format!("has_refresh={}", has_refresh),
            );
            Html(r#"<!doctype html><meta http-equiv="refresh" content="1;url=/#gsc"><body style="background:#0b1120;color:#e2e8f0;font-family:sans-serif;padding:40px;text-align:center"><h2>✅ Google Search Console Berhasil Terhubung (OAuth2 Permanen)!</h2><p>Mengalihkan kembali ke panel...</p><p><a style="color:#38bdf8" href="/#gsc">Klik di sini jika tidak otomatis kembali</a></p></body>"#.to_string()).into_response()
        }
        Err(e) => Html(format!(
            r#"<!doctype html><body style="background:#0b1120;color:#e2e8f0;font-family:sans-serif;padding:40px"><h2>❌ Gagal Menghubungkan OAuth2</h2><p style="color:#f87171">{}</p><p><a style="color:#38bdf8" href="/#gsc">← Kembali ke #gsc</a></p></body>"#,
            e
        ))
        .into_response(),
    }
}

async fn api_gsc_sites_list(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) {
        return e.into_response();
    }
    let res = tokio::task::spawn_blocking(|| {
        let tok = resolve_gsc_token()?;
        let (_, v) = gsc_api_call(&tok, "GET", "https://www.googleapis.com/webmasters/v3/sites", None)?;
        Ok::<serde_json::Value, String>(v)
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));

    match res {
        Ok(v) => {
            let mut sites = v
                .get("siteEntry")
                .and_then(|x| x.as_array())
                .cloned()
                .unwrap_or_default();
            sites.sort_by(|a, b| {
                let sa = a.get("siteUrl").and_then(|x| x.as_str()).unwrap_or("");
                let sb = b.get("siteUrl").and_then(|x| x.as_str()).unwrap_or("");
                sa.cmp(sb)
            });
            Json(serde_json::json!({"ok": true, "sites": sites})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct SiteReq {
    site_url: String,
}

async fn api_gsc_sites_add(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<SiteReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let site = body.site_url.trim().to_string();
    if site.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "site_url wajib diisi (mis. sc-domain:domain.com atau https://domain.com/)"})),
        )
            .into_response();
    }
    let site_c = site.clone();
    let res = tokio::task::spawn_blocking(move || {
        let tok = resolve_gsc_token()?;
        let url = format!(
            "https://www.googleapis.com/webmasters/v3/sites/{}",
            pct_encode(&site_c)
        );
        gsc_api_call(&tok, "PUT", &url, None)?;
        Ok::<(), String>(())
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(_) => {
            audit_log("gsc_site_add", &sess.username, &addr.ip().to_string(), &site);
            Json(serde_json::json!({"ok": true, "site_url": site})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_gsc_sites_del(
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
    let site = q.get("site").cloned().unwrap_or_default().trim().to_string();
    if site.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "Parameter site wajib diisi"})),
        )
            .into_response();
    }
    let site_c = site.clone();
    let res = tokio::task::spawn_blocking(move || {
        let tok = resolve_gsc_token()?;
        let url = format!(
            "https://www.googleapis.com/webmasters/v3/sites/{}",
            pct_encode(&site_c)
        );
        gsc_api_call(&tok, "DELETE", &url, None)?;
        Ok::<(), String>(())
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(_) => {
            audit_log("gsc_site_delete", &sess.username, &addr.ip().to_string(), &site);
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct AnalyticsReq {
    site_url: String,
    #[serde(default = "default_days")]
    days: i64,
    #[serde(default)]
    start_date: String,
    #[serde(default)]
    end_date: String,
    #[serde(default = "default_dim")]
    dimension: String,
    #[serde(default = "default_type")]
    search_type: String,
    #[serde(default)]
    query_filter: String,
    #[serde(default = "default_limit")]
    row_limit: u32,
}
fn default_days() -> i64 { 28 }
fn default_dim() -> String { "query".into() }
fn default_type() -> String { "web".into() }
fn default_limit() -> u32 { 25 }

async fn api_gsc_analytics(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<AnalyticsReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) {
        return e.into_response();
    }
    let site = body.site_url.trim().to_string();
    if site.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "Pilih property GSC terlebih dahulu."})),
        )
            .into_response();
    }
    let days = body.days.clamp(1, 500);
    let end_date = if !body.end_date.trim().is_empty() {
        body.end_date.trim().to_string()
    } else {
        fmt_date_days_ago(2) // GSC data usually lags ~2 days
    };
    let start_date = if !body.start_date.trim().is_empty() {
        body.start_date.trim().to_string()
    } else {
        fmt_date_days_ago(days + 2)
    };
    let dim = match body.dimension.as_str() {
        "query" | "page" | "date" | "country" | "device" => body.dimension.clone(),
        _ => "query".to_string(),
    };
    let stype = match body.search_type.as_str() {
        "web" | "image" | "video" | "news" => body.search_type.clone(),
        _ => "web".to_string(),
    };
    let limit = body.row_limit.clamp(1, 100);
    let qfilter = body.query_filter.trim().to_string();

    let res = tokio::task::spawn_blocking(move || {
        let tok = resolve_gsc_token()?;
        let url = format!(
            "https://www.googleapis.com/webmasters/v3/sites/{}/searchAnalytics/query",
            pct_encode(&site)
        );
        let mut payload = serde_json::json!({
            "startDate": start_date,
            "endDate": end_date,
            "dimensions": [dim],
            "type": stype,
            "rowLimit": limit
        });
        if !qfilter.is_empty() {
            payload["dimensionFilterGroups"] = serde_json::json!([{
                "filters": [{
                    "dimension": "query",
                    "operator": "contains",
                    "expression": qfilter
                }]
            }]);
        }
        let body_str = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
        let (_, v) = gsc_api_call(&tok, "POST", &url, Some(&body_str))?;

        let rows = v
            .get("rows")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();

        let mut total_clicks = 0.0_f64;
        let mut total_impressions = 0.0_f64;
        let mut weighted_pos = 0.0_f64;
        for r in &rows {
            let c = r.get("clicks").and_then(|x| x.as_f64()).unwrap_or(0.0);
            let imp = r.get("impressions").and_then(|x| x.as_f64()).unwrap_or(0.0);
            let pos = r.get("position").and_then(|x| x.as_f64()).unwrap_or(0.0);
            total_clicks += c;
            total_impressions += imp;
            weighted_pos += pos * imp;
        }
        let avg_ctr = if total_impressions > 0.0 {
            (total_clicks / total_impressions) * 100.0
        } else {
            0.0
        };
        let avg_pos = if total_impressions > 0.0 {
            weighted_pos / total_impressions
        } else {
            0.0
        };

        Ok::<serde_json::Value, String>(serde_json::json!({
            "ok": true,
            "start_date": start_date,
            "end_date": end_date,
            "dimension": dim,
            "search_type": stype,
            "summary": {
                "clicks": total_clicks as u64,
                "impressions": total_impressions as u64,
                "ctr": format!("{:.2}", avg_ctr),
                "position": format!("{:.1}", avg_pos),
            },
            "rows": rows,
        }))
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));

    match res {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_gsc_sitemaps_list(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) {
        return e.into_response();
    }
    let site = q.get("site").cloned().unwrap_or_default().trim().to_string();
    if site.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "Parameter site wajib diisi"})),
        )
            .into_response();
    }
    let res = tokio::task::spawn_blocking(move || {
        let tok = resolve_gsc_token()?;
        let url = format!(
            "https://www.googleapis.com/webmasters/v3/sites/{}/sitemaps",
            pct_encode(&site)
        );
        let (_, v) = gsc_api_call(&tok, "GET", &url, None)?;
        let sitemaps = v
            .get("sitemap")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();
        Ok::<serde_json::Value, String>(serde_json::json!({"ok": true, "sitemaps": sitemaps}))
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));

    match res {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct SitemapReq {
    site_url: String,
    feedpath: String,
}

async fn api_gsc_sitemaps_submit(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<SitemapReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let site = body.site_url.trim().to_string();
    let feed = body.feedpath.trim().to_string();
    if site.is_empty() || feed.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "site_url dan feedpath wajib diisi"})),
        )
            .into_response();
    }
    let site_c = site.clone();
    let feed_c = feed.clone();
    let res = tokio::task::spawn_blocking(move || {
        let tok = resolve_gsc_token()?;
        let url = format!(
            "https://www.googleapis.com/webmasters/v3/sites/{}/sitemaps/{}",
            pct_encode(&site_c),
            pct_encode(&feed_c)
        );
        gsc_api_call(&tok, "PUT", &url, None)?;
        Ok::<(), String>(())
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(_) => {
            audit_log(
                "gsc_sitemap_submit",
                &sess.username,
                &addr.ip().to_string(),
                &format!("{} -> {}", site, feed),
            );
            Json(serde_json::json!({"ok": true, "feedpath": feed})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_gsc_sitemaps_del(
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
    let site = q.get("site").cloned().unwrap_or_default().trim().to_string();
    let feed = q.get("feedpath").cloned().unwrap_or_default().trim().to_string();
    if site.is_empty() || feed.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "site dan feedpath wajib diisi"})),
        )
            .into_response();
    }
    let site_c = site.clone();
    let feed_c = feed.clone();
    let res = tokio::task::spawn_blocking(move || {
        let tok = resolve_gsc_token()?;
        let url = format!(
            "https://www.googleapis.com/webmasters/v3/sites/{}/sitemaps/{}",
            pct_encode(&site_c),
            pct_encode(&feed_c)
        );
        gsc_api_call(&tok, "DELETE", &url, None)?;
        Ok::<(), String>(())
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(_) => {
            audit_log(
                "gsc_sitemap_delete",
                &sess.username,
                &addr.ip().to_string(),
                &format!("{} -> {}", site, feed),
            );
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct InspectReq {
    site_url: String,
    inspection_url: String,
    #[serde(default = "default_lang")]
    language_code: String,
}
fn default_lang() -> String { "id-ID".into() }

fn run_single_inspect(tok: &str, site: &str, target: &str, lang: &str) -> Result<serde_json::Value, String> {
    let payload = serde_json::json!({
        "inspectionUrl": target,
        "siteUrl": site,
        "languageCode": lang,
    });
    let body_str = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
    let (_, v) = gsc_api_call(
        tok,
        "POST",
        "https://searchconsole.googleapis.com/v1/urlInspection/index:inspect",
        Some(&body_str),
    )?;
    let ir = v.get("inspectionResult").cloned().unwrap_or(serde_json::json!({}));
    let idx = ir.get("indexStatusResult").cloned().unwrap_or(serde_json::json!({}));
    let mob = ir.get("mobileUsabilityResult").cloned().unwrap_or(serde_json::json!({}));
    let rich = ir.get("richResultsResult").cloned().unwrap_or(serde_json::json!({}));
    Ok(serde_json::json!({
        "url": target,
        "inspection_link": ir.get("inspectionResultLink").and_then(|x| x.as_str()).unwrap_or(""),
        "verdict": idx.get("verdict").and_then(|x| x.as_str()).unwrap_or("UNKNOWN"),
        "coverage_state": idx.get("coverageState").and_then(|x| x.as_str()).unwrap_or("-"),
        "robots_txt_state": idx.get("robotsTxtState").and_then(|x| x.as_str()).unwrap_or("-"),
        "indexing_state": idx.get("indexingState").and_then(|x| x.as_str()).unwrap_or("-"),
        "page_fetch_state": idx.get("pageFetchState").and_then(|x| x.as_str()).unwrap_or("-"),
        "last_crawl_time": idx.get("lastCrawlTime").and_then(|x| x.as_str()).unwrap_or("-"),
        "crawled_as": idx.get("crawledAs").and_then(|x| x.as_str()).unwrap_or("-"),
        "google_canonical": idx.get("googleCanonical").and_then(|x| x.as_str()).unwrap_or("-"),
        "user_canonical": idx.get("userCanonical").and_then(|x| x.as_str()).unwrap_or("-"),
        "sitemap": idx.get("sitemap").cloned().unwrap_or(serde_json::json!([])),
        "mobile_verdict": mob.get("verdict").and_then(|x| x.as_str()).unwrap_or("-"),
        "rich_verdict": rich.get("verdict").and_then(|x| x.as_str()).unwrap_or("-"),
        "rich_items": rich.get("detectedItems").cloned().unwrap_or(serde_json::json!([])),
    }))
}

async fn api_gsc_inspect(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<InspectReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) {
        return e.into_response();
    }
    let site = body.site_url.trim().to_string();
    let target = body.inspection_url.trim().to_string();
    let lang = body.language_code.trim().to_string();
    if site.is_empty() || target.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "site_url dan inspection_url wajib diisi"})),
        )
            .into_response();
    }
    let res = tokio::task::spawn_blocking(move || {
        let tok = resolve_gsc_token()?;
        let data = run_single_inspect(&tok, &site, &target, &lang)?;
        Ok::<serde_json::Value, String>(serde_json::json!({"ok": true, "result": data}))
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct BatchInspectReq {
    site_url: String,
    urls: Vec<String>,
    #[serde(default = "default_lang")]
    language_code: String,
}

async fn api_gsc_batch_inspect(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<BatchInspectReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) {
        return e.into_response();
    }
    let site = body.site_url.trim().to_string();
    let lang = body.language_code.trim().to_string();
    let urls: Vec<String> = body
        .urls
        .into_iter()
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .take(10)
        .collect();
    if site.is_empty() || urls.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "site_url dan minimal 1 URL wajib diisi (maks 10 URL per batch)"})),
        )
            .into_response();
    }
    let res = tokio::task::spawn_blocking(move || {
        let tok = resolve_gsc_token()?;
        let mut results = Vec::with_capacity(urls.len());
        for u in urls {
            match run_single_inspect(&tok, &site, &u, &lang) {
                Ok(r) => results.push(r),
                Err(e) => results.push(serde_json::json!({
                    "url": u,
                    "verdict": "ERROR",
                    "coverage_state": e,
                })),
            }
        }
        Ok::<serde_json::Value, String>(serde_json::json!({"ok": true, "results": results}))
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}
