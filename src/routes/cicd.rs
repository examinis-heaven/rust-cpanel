use axum::{
    body::Bytes,
    extract::{ConnectInfo, Path as AxumPath, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use crate::config::{load_config, save_config, CiCdSite};
use crate::security::{audit_log, constant_time_eq, now_secs};
use crate::state::{require_auth, AppState};

type HmacSha256 = Hmac<Sha256>;

const WEB_BASE: &str = "/var/www";
const MAX_TIMESTAMP_SKEW_SECS: i64 = 300; // 5 minutes anti-replay window
const MAX_DELIVERY_CACHE: usize = 512;

fn active_deploys() -> &'static Mutex<HashSet<String>> {
    static LOCK: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(HashSet::new()))
}

fn seen_deliveries() -> &'static Mutex<HashMap<String, u64>> {
    static LOCK: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        // Authenticated admin endpoints (CSRF + Session protected)
        .route("/api/cpanel/cicd/sites", get(api_list_sites).post(api_upsert_site))
        .route("/api/cpanel/cicd/sites/:id", delete(api_delete_site))
        .route("/api/cpanel/cicd/sites/:id/rotate", post(api_rotate_secret))
        .route("/api/cpanel/cicd/sites/:id/deploy", post(api_manual_deploy))
        // Public webhook endpoint (HMAC-SHA256 + anti-replay + rate-limit protected)
        .route("/api/webhook/deploy/:id", post(api_webhook_deploy))
}

#[derive(Serialize)]
struct MaskedCiCdSite {
    id: String,
    domain: String,
    repo: String,
    branch: String,
    target_dir: String,
    has_secret: bool,
    secret_prefix: String,
    purge_cf: bool,
    last_deploy_at: u64,
    last_status: String,
    last_commit: String,
    last_message: String,
}

fn mask_site(s: &CiCdSite) -> MaskedCiCdSite {
    let prefix = if s.secret.len() >= 10 {
        format!("{}...", &s.secret[..10])
    } else if !s.secret.is_empty() {
        "***".to_string()
    } else {
        String::new()
    };
    MaskedCiCdSite {
        id: s.id.clone(),
        domain: s.domain.clone(),
        repo: s.repo.clone(),
        branch: s.branch.clone(),
        target_dir: s.target_dir.clone(),
        has_secret: !s.secret.is_empty(),
        secret_prefix: prefix,
        purge_cf: s.purge_cf,
        last_deploy_at: s.last_deploy_at,
        last_status: s.last_status.clone(),
        last_commit: s.last_commit.clone(),
        last_message: s.last_message.clone(),
    }
}

fn generate_webhook_secret() -> String {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    let mut out = String::with_capacity(70);
    out.push_str("whsec_");
    for b in buf {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn is_valid_id(id: &str) -> bool {
    let len = id.len();
    (2..=48).contains(&len)
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && id.as_bytes()[0].is_ascii_alphanumeric()
}

fn is_valid_branch(branch: &str) -> bool {
    let len = branch.len();
    (1..=64).contains(&len)
        && !branch.contains("..")
        && !branch.starts_with('/')
        && !branch.starts_with('-')
        && branch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

fn is_valid_domain(domain: &str) -> bool {
    let len = domain.len();
    (3..=120).contains(&len)
        && domain.contains('.')
        && !domain.contains("..")
        && domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// Strictly validates that target_dir is inside `/var/www/` (never `/var/www` itself or escaping via `..`/symlink).
fn validate_target_dir(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\0') {
        return Err("target_dir tidak valid".into());
    }
    let p = Path::new(trimmed);
    if !p.is_absolute() || !p.starts_with(WEB_BASE) || p == Path::new(WEB_BASE) {
        return Err("target_dir wajib berada di dalam /var/www/<domain>".into());
    }
    if p.exists() {
        let base_canon = fs::canonicalize(WEB_BASE).map_err(|e| format!("Gagal akses /var/www: {e}"))?;
        let canon = fs::canonicalize(p).map_err(|e| format!("target_dir tidak dapat diakses: {e}"))?;
        if !canon.starts_with(&base_canon) || canon == base_canon {
            return Err("target_dir keluar dari batas /var/www/".into());
        }
        Ok(canon)
    } else {
        Ok(p.to_path_buf())
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

fn verify_hmac_signature(secret: &str, sig_header: &str, message: &[u8]) -> bool {
    let hex_part = match sig_header.trim().strip_prefix("sha256=") {
        Some(h) if !h.is_empty() => h,
        _ => return false,
    };
    let provided = match hex_decode(hex_part) {
        Some(b) if b.len() == 32 => b,
        _ => return false,
    };
    let mut mac = match HmacSha256::new_from_slice(secret.as_bytes()) {
        Ok(m) => m,
        Err(_) => return false,
    };
    mac.update(message);
    let expected = mac.finalize().into_bytes();
    constant_time_eq(&expected, &provided)
}

fn check_and_record_delivery(delivery_id: &str) -> bool {
    let now = now_secs();
    let mut map = seen_deliveries().lock().unwrap();
    // Prune entries older than 15 minutes or cap size
    map.retain(|_, ts| now.saturating_sub(*ts) < 900);
    if map.len() >= MAX_DELIVERY_CACHE {
        if let Some(oldest_k) = map.iter().min_by_key(|(_, ts)| *ts).map(|(k, _)| k.clone()) {
            map.remove(&oldest_k);
        }
    }
    if map.contains_key(delivery_id) {
        return false; // Replay detected!
    }
    map.insert(delivery_id.to_string(), now);
    true
}

fn extract_client_ip(headers: &HeaderMap, addr: &SocketAddr) -> String {
    if let Some(v) = headers.get("cf-connecting-ip").and_then(|v| v.to_str().ok()) {
        let ip = v.trim();
        if !ip.is_empty() && ip.len() <= 64 {
            return ip.to_string();
        }
    }
    addr.ip().to_string()
}

/// Walks target_dir setting 0o644 on files and 0o755 on directories, skipping `.git`.
fn fix_web_permissions(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            if name == ".git" {
                continue;
            }
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue; // Never follow symlinks when changing permissions
            }
            if ft.is_dir() {
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o755));
                stack.push(path);
            } else if ft.is_file() {
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
            }
        }
    }
}

/// Purges Cloudflare cache for a domain using the panel's local API token (NEVER printed/exposed).
fn purge_cloudflare_for_domain(domain: &str) -> Result<bool, String> {
    let cfg = load_config();
    let token = cfg.cloudflare.api_token.trim();
    if token.is_empty() {
        return Err("Cloudflare API token belum disetel di panel".into());
    }
    // Look up zone ID by domain name (supports subdomains like ketuk2x.is-fast.my.id -> is-fast.my.id)
    let mut candidates = vec![domain.to_string()];
    let parts: Vec<&str> = domain.split('.').collect();
    if parts.len() > 2 {
        candidates.push(parts[parts.len() - 3..].join("."));
        candidates.push(parts[parts.len() - 2..].join("."));
    }

    let auth_header = format!("Authorization: Bearer {token}");
    let mut found_zone: Option<String> = None;

    for cand in candidates {
        let url = format!("https://api.cloudflare.com/client/v4/zones?name={cand}");
        let out = Command::new("curl")
            .args(["-sS", "--max-time", "15", "-H", &auth_header, &url])
            .output()
            .map_err(|e| format!("curl error: {e}"))?;
        if !out.status.success() {
            continue;
        }
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
            if let Some(id) = v
                .get("result")
                .and_then(|r| r.as_array())
                .and_then(|a| a.first())
                .and_then(|z| z.get("id"))
                .and_then(|s| s.as_str())
            {
                found_zone = Some(id.to_string());
                break;
            }
        }
    }

    let zone_id = found_zone.ok_or_else(|| format!("Zone Cloudflare tidak ditemukan untuk {domain}"))?;
    let purge_url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/purge_cache");
    let out = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "15",
            "-X",
            "POST",
            "-H",
            &auth_header,
            "-H",
            "Content-Type: application/json",
            "-d",
            r#"{"purge_everything":true}"#,
            &purge_url,
        ])
        .output()
        .map_err(|e| format!("curl purge error: {e}"))?;

    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).map_err(|_| "Respons Cloudflare tidak valid".to_string())?;
    let ok = v.get("success").and_then(|b| b.as_bool()).unwrap_or(false);
    if ok {
        Ok(true)
    } else {
        Err("Cloudflare purge gagal".into())
    }
}

/// Executes `git fetch` + `git reset --hard FETCH_HEAD` safely with zero shell interpolation.
fn execute_deploy(site_id: &str) -> Result<(String, bool, String), (StatusCode, String)> {
    // Acquire per-site concurrency lock
    {
        let mut active = active_deploys().lock().unwrap();
        if !active.insert(site_id.to_string()) {
            return Err((
                StatusCode::CONFLICT,
                "Deploy untuk situs ini sedang berjalan".into(),
            ));
        }
    }

    struct Guard(String);
    impl Drop for Guard {
        fn drop(&mut self) {
            if let Ok(mut active) = active_deploys().lock() {
                active.remove(&self.0);
            }
        }
    }
    let _guard = Guard(site_id.to_string());

    let cfg = load_config();
    let site = cfg
        .cicd_sites
        .iter()
        .find(|s| s.id == site_id)
        .cloned()
        .ok_or_else(|| (StatusCode::NOT_FOUND, "CI/CD site tidak ditemukan".into()))?;

    let target = validate_target_dir(&site.target_dir)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    if !target.join(".git").exists() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Folder {} belum diinisialisasi sebagai repo Git", target.display()),
        ));
    }

    let target_str = target.to_string_lossy().to_string();

    // 1. git fetch origin <branch>
    let fetch = Command::new("git")
        .args(["-C", &target_str, "fetch", "--depth", "1", "origin", &site.branch])
        .output()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Gagal jalankan git fetch: {e}")))?;
    if !fetch.status.success() {
        let msg = String::from_utf8_lossy(&fetch.stderr).chars().take(240).collect::<String>();
        update_site_telemetry(site_id, "error", "", &msg);
        return Err((StatusCode::BAD_GATEWAY, format!("git fetch gagal: {msg}")));
    }

    // 2. git reset --hard FETCH_HEAD
    let reset = Command::new("git")
        .args(["-C", &target_str, "reset", "--hard", "FETCH_HEAD"])
        .output()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Gagal jalankan git reset: {e}")))?;
    if !reset.status.success() {
        let msg = String::from_utf8_lossy(&reset.stderr).chars().take(240).collect::<String>();
        update_site_telemetry(site_id, "error", "", &msg);
        return Err((StatusCode::BAD_GATEWAY, format!("git reset gagal: {msg}")));
    }

    // 3. Read deployed commit SHA
    let sha = Command::new("git")
        .args(["-C", &target_str, "rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();

    // 4. Safe web permissions (skip .git & symlinks)
    fix_web_permissions(&target);

    // 5. Optional local Cloudflare cache purge (never exposes token)
    let mut purged = false;
    let mut msg = format!("Deploy {} selesai", sha);
    if site.purge_cf {
        match purge_cloudflare_for_domain(&site.domain) {
            Ok(_) => {
                purged = true;
                msg = format!("Deploy {} selesai + cache Cloudflare di-purge", sha);
            }
            Err(e) => {
                msg = format!("Deploy {} selesai (purge dilewati: {})", sha, e);
            }
        }
    }

    update_site_telemetry(site_id, "ok", &sha, &msg);
    Ok((sha, purged, msg))
}

fn update_site_telemetry(site_id: &str, status: &str, commit: &str, message: &str) {
    let mut cfg = load_config();
    if let Some(s) = cfg.cicd_sites.iter_mut().find(|x| x.id == site_id) {
        s.last_deploy_at = now_secs();
        s.last_status = status.to_string();
        if !commit.is_empty() {
            s.last_commit = commit.to_string();
        }
        s.last_message = message.to_string();
        let _ = save_config(&cfg);
    }
}

// =========================================================================
// Authenticated Admin API Endpoints
// =========================================================================

async fn api_list_sites(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) {
        return e.into_response();
    }
    let cfg = load_config();
    let sites: Vec<MaskedCiCdSite> = cfg.cicd_sites.iter().map(mask_site).collect();
    Json(serde_json::json!({ "ok": true, "sites": sites })).into_response()
}

#[derive(Deserialize)]
struct UpsertSiteReq {
    id: String,
    domain: String,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    branch: String,
    target_dir: String,
    #[serde(default = "default_true_val")]
    purge_cf: bool,
}

fn default_true_val() -> bool {
    true
}

async fn api_upsert_site(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<UpsertSiteReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let id = req.id.trim().to_lowercase();
    let domain = req.domain.trim().to_lowercase();
    let branch = if req.branch.trim().is_empty() {
        "main".to_string()
    } else {
        req.branch.trim().to_string()
    };

    if !is_valid_id(&id) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "id hanya boleh huruf kecil, angka, - atau _" }))).into_response();
    }
    if !is_valid_domain(&domain) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "domain tidak valid" }))).into_response();
    }
    if !is_valid_branch(&branch) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "branch tidak valid" }))).into_response();
    }
    let target = match validate_target_dir(&req.target_dir) {
        Ok(p) => p.to_string_lossy().to_string(),
        Err(e) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))).into_response(),
    };

    let mut cfg = load_config();
    let mut created_secret: Option<String> = None;

    if let Some(existing) = cfg.cicd_sites.iter_mut().find(|s| s.id == id) {
        existing.domain = domain;
        existing.repo = req.repo.trim().to_string();
        existing.branch = branch;
        existing.target_dir = target;
        existing.purge_cf = req.purge_cf;
    } else {
        let secret = generate_webhook_secret();
        created_secret = Some(secret.clone());
        cfg.cicd_sites.push(CiCdSite {
            id: id.clone(),
            domain,
            repo: req.repo.trim().to_string(),
            branch,
            target_dir: target,
            secret,
            purge_cf: req.purge_cf,
            ..Default::default()
        });
    }

    if let Err(e) = save_config(&cfg) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": format!("Gagal simpan config: {e}") }))).into_response();
    }

    let ip = extract_client_ip(&headers, &addr);
    audit_log("cicd_site_save", &sess.username, &ip, &format!("site={id}"));

    let site = cfg.cicd_sites.iter().find(|s| s.id == id).map(mask_site);
    Json(serde_json::json!({
        "ok": true,
        "site": site,
        "webhook_path": format!("/api/webhook/deploy/{id}"),
        "secret_once": created_secret,
    }))
    .into_response()
}

async fn api_rotate_secret(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let mut cfg = load_config();
    let Some(site) = cfg.cicd_sites.iter_mut().find(|s| s.id == id) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "site tidak ditemukan" }))).into_response();
    };
    let new_secret = generate_webhook_secret();
    site.secret = new_secret.clone();
    if let Err(e) = save_config(&cfg) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": format!("Gagal simpan config: {e}") }))).into_response();
    }
    let ip = extract_client_ip(&headers, &addr);
    audit_log("cicd_secret_rotate", &sess.username, &ip, &format!("site={id}"));
    Json(serde_json::json!({ "ok": true, "id": id, "secret_once": new_secret })).into_response()
}

async fn api_delete_site(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let mut cfg = load_config();
    let before = cfg.cicd_sites.len();
    cfg.cicd_sites.retain(|s| s.id != id);
    if cfg.cicd_sites.len() == before {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "site tidak ditemukan" }))).into_response();
    }
    if let Err(e) = save_config(&cfg) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": format!("Gagal simpan config: {e}") }))).into_response();
    }
    let ip = extract_client_ip(&headers, &addr);
    audit_log("cicd_site_delete", &sess.username, &ip, &format!("site={id}"));
    Json(serde_json::json!({ "ok": true, "deleted": id })).into_response()
}

async fn api_manual_deploy(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let ip = extract_client_ip(&headers, &addr);
    let id_clone = id.clone();
    let res = tokio::task::spawn_blocking(move || execute_deploy(&id_clone)).await;
    match res {
        Ok(Ok((sha, purged, msg))) => {
            audit_log("cicd_deploy", &sess.username, &ip, &format!("site={id} manual=true sha={sha} purged={purged}"));
            Json(serde_json::json!({ "ok": true, "commit": sha, "cf_purged": purged, "message": msg })).into_response()
        }
        Ok(Err((code, err))) => {
            audit_log("cicd_deploy_fail", &sess.username, &ip, &format!("site={id} manual=true err={err}"));
            (code, Json(serde_json::json!({ "ok": false, "error": err }))).into_response()
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "ok": false, "error": "deploy task panic" }))).into_response(),
    }
}

// =========================================================================
// Public Hardened Webhook Endpoint (HMAC-SHA256 + Anti-Replay + Rate Limit)
// =========================================================================

async fn api_webhook_deploy(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let ip = extract_client_ip(&headers, &addr);
    let rl_key = format!("webhook:{ip}");

    if let Err(wait) = st.sec.check_rate_limit(&rl_key) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "ok": false, "error": "Rate limit aktif", "retry_after": wait })),
        )
            .into_response();
    }

    if !is_valid_id(&id) {
        st.sec.record_fail(&rl_key);
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "ok": false, "error": "Unknown site" }))).into_response();
    }

    let cfg = load_config();
    let Some(site) = cfg.cicd_sites.iter().find(|s| s.id == id).cloned() else {
        st.sec.record_fail(&rl_key);
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "ok": false, "error": "Unknown site" }))).into_response();
    };

    if site.secret.is_empty() {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({ "ok": false, "error": "Webhook secret belum disetel" }))).into_response();
    }

    let sig_header = match headers.get("x-hub-signature-256").and_then(|v| v.to_str().ok()) {
        Some(s) => s,
        None => {
            st.sec.record_fail(&rl_key);
            audit_log("cicd_webhook_deny", "webhook", &ip, &format!("site={id} reason=missing_signature"));
            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "ok": false, "error": "Missing X-Hub-Signature-256" }))).into_response();
        }
    };

    // Support both:
    //  (1) Custom CI/CD Actions with X-Deploy-Timestamp (signs "<ts>.<raw_body>", rejects >5 min skew)
    //  (2) Native GitHub Webhook (signs "<raw_body>" + X-GitHub-Delivery dedup)
    let ts_header = headers.get("x-deploy-timestamp").and_then(|v| v.to_str().ok());
    let sig_ok = if let Some(ts_str) = ts_header {
        let Ok(ts_val) = ts_str.trim().parse::<i64>() else {
            st.sec.record_fail(&rl_key);
            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "ok": false, "error": "Invalid X-Deploy-Timestamp" }))).into_response();
        };
        let now_i = now_secs() as i64;
        if (now_i - ts_val).abs() > MAX_TIMESTAMP_SKEW_SECS {
            st.sec.record_fail(&rl_key);
            audit_log("cicd_webhook_deny", "webhook", &ip, &format!("site={id} reason=timestamp_expired"));
            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "ok": false, "error": "Timestamp expired" }))).into_response();
        }
        let mut msg = Vec::with_capacity(ts_str.len() + 1 + body.len());
        msg.extend_from_slice(ts_str.trim().as_bytes());
        msg.push(b'.');
        msg.extend_from_slice(&body);
        verify_hmac_signature(&site.secret, sig_header, &msg)
    } else {
        verify_hmac_signature(&site.secret, sig_header, &body)
    };

    if !sig_ok {
        st.sec.record_fail(&rl_key);
        audit_log("cicd_webhook_deny", "webhook", &ip, &format!("site={id} reason=bad_signature"));
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "ok": false, "error": "Invalid signature" }))).into_response();
    }

    // Anti-replay UUID deduplication (supports GitHub X-GitHub-Delivery or custom X-Deploy-Nonce)
    let delivery_id = headers
        .get("x-github-delivery")
        .or_else(|| headers.get("x-deploy-nonce"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim());
    if let Some(did) = delivery_id {
        if !did.is_empty() && !check_and_record_delivery(&format!("{id}:{did}")) {
            audit_log("cicd_webhook_deny", "webhook", &ip, &format!("site={id} reason=replay"));
            return (StatusCode::CONFLICT, Json(serde_json::json!({ "ok": false, "error": "Duplicate delivery (replay blocked)" }))).into_response();
        }
    }

    st.sec.clear_fail(&rl_key);

    // Handle GitHub ping safely
    let event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("push");
    if event == "ping" {
        return Json(serde_json::json!({ "ok": true, "pong": true, "site": id })).into_response();
    }
    if event != "push" && event != "workflow_dispatch" && event != "deploy" {
        return Json(serde_json::json!({ "ok": true, "ignored": true, "event": event })).into_response();
    }

    // Optional branch check on push payload
    if event == "push" && !body.is_empty() {
        if let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&body) {
            if let Some(r) = payload.get("ref").and_then(|x| x.as_str()) {
                let expected_ref = format!("refs/heads/{}", site.branch);
                if r != expected_ref {
                    return Json(serde_json::json!({
                        "ok": true,
                        "ignored": true,
                        "reason": format!("ref {r} != {expected_ref}"),
                    }))
                    .into_response();
                }
            }
        }
    }

    let id_clone = id.clone();
    let res = tokio::task::spawn_blocking(move || execute_deploy(&id_clone)).await;
    match res {
        Ok(Ok((sha, purged, msg))) => {
            audit_log("cicd_deploy", "webhook", &ip, &format!("site={id} sha={sha} purged={purged}"));
            Json(serde_json::json!({ "ok": true, "commit": sha, "cf_purged": purged, "message": msg })).into_response()
        }
        Ok(Err((code, err))) => {
            audit_log("cicd_deploy_fail", "webhook", &ip, &format!("site={id} err={err}"));
            (code, Json(serde_json::json!({ "ok": false, "error": err }))).into_response()
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "ok": false, "error": "deploy task panic" }))).into_response(),
    }
}
