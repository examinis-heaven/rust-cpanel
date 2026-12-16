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
        .route("/api/cpanel/domains/dns-refresh", post(api_domains_dns_refresh))
        .route("/api/cpanel/domains/onboard", post(api_domains_onboard))
        .route("/api/cpanel/ssl/selfsigned", post(api_ssl_selfsigned))
        .route("/api/cpanel/ssl/certbot", post(api_ssl_certbot))
        .route("/api/cpanel/cloudflare/config", get(api_cf_get).post(api_cf_save))
        .route("/api/cpanel/cloudflare/zones", get(api_cf_zones))
        .route("/api/cpanel/cloudflare/purge", post(api_cf_purge))
        .route("/api/cpanel/cloudflare/settings", get(api_cf_settings_get).post(api_cf_settings_set))
        .route("/api/cpanel/cloudflare/preset-optimal", post(api_cf_preset_optimal))
        .route("/api/cpanel/cloudflare/activation-check", post(api_cf_activation_check))
        .route("/api/cpanel/cloudflare/records", get(api_cf_records).post(api_cf_add_record))
        .route("/api/cpanel/cloudflare/records/:id", delete(api_cf_del_record).patch(api_cf_patch_record))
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
    let dom = clean_domain_name(&body.domain);
    let auto_cf = body.auto_cf_dns;
    let res = tokio::task::spawn_blocking(move || {
        cpanel::create_domain(&body.domain, &body.mode, body.proxy_port, body.listen_port, body.add_hosts, body.auto_cf_dns)
    }).await.unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(msg) => {
            let dom_cf = dom.clone();
            let extra = tokio::task::spawn_blocking(move || {
                let mut parts: Vec<String> = Vec::new();
                if auto_cf {
                    let cf = load_config().cloudflare;
                    let tok = cf.api_token.trim().to_string();
                    let tid = if !cf.tunnel_id.trim().is_empty() { cf.tunnel_id.trim().to_string() } else { detect_tunnel_id_from_cfg() };
                    if !tok.is_empty() && !tid.is_empty() {
                        if let Ok(zv) = cf_api_call(&tok, "GET", "/zones?per_page=50", None) {
                            if let Some(arr) = zv.get("result").and_then(|r| r.as_array()) {
                                // Find longest matching zone suffix (supports multi-domain subdomains!)
                                let matched = arr.iter()
                                    .filter_map(|z| {
                                        let name = z.get("name")?.as_str()?;
                                        let id = z.get("id")?.as_str()?;
                                        if dom_cf == name || dom_cf.ends_with(&format!(".{}", name)) {
                                            Some((name.len(), id.to_string(), name.to_string()))
                                        } else { None }
                                    })
                                    .max_by_key(|x| x.0);
                                if let Some((_, zid, zname)) = matched {
                                    let target = format!("{}.cfargotunnel.com", tid);
                                    let payload = serde_json::json!({
                                        "type": "CNAME",
                                        "name": dom_cf,
                                        "content": target,
                                        "ttl": 1,
                                        "proxied": true
                                    }).to_string();
                                    if let Ok(cr) = cf_api_call(&tok, "POST", &format!("/zones/{}/dns_records", zid), Some(&payload)) {
                                        if cr.get("success").and_then(|x| x.as_bool()) == Some(true) {
                                            parts.push(format!("CF API DNS ({}): {} -> {} OK", zname, dom_cf, target));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                let dns_info = refresh_dns_caches(&dom_cf);
                if let Some(s) = dns_info.get("summary").and_then(|v| v.as_str()) {
                    if !s.is_empty() { parts.push(s.to_string()); }
                }
                (parts.join(" | "), dns_info)
            }).await.unwrap_or_else(|_| (String::new(), serde_json::json!({})));
            let full_msg = if extra.0.is_empty() { msg } else { format!("{} | {}", msg, extra.0) };
            audit_log("domain_create", &sess.username, &addr.ip().to_string(), &dom);
            Json(serde_json::json!({"ok": true, "output": full_msg, "dns_refresh": extra.1})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

fn clean_domain_name(d: &str) -> String {
    d.trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect()
}

fn curl_dns(args: &[&str]) -> (bool, String) {
    match std::process::Command::new("curl")
        .args(["-sS", "--max-time", "5"])
        .args(args)
        .output()
    {
        Ok(o) => (o.status.success(), String::from_utf8_lossy(&o.stdout).trim().to_string()),
        Err(e) => (false, e.to_string()),
    }
}

fn refresh_dns_caches(domain: &str) -> serde_json::Value {
    let dom = clean_domain_name(domain);
    if dom.is_empty() || !dom.contains('.') {
        return serde_json::json!({"ok": false, "summary": "Domain tidak valid"});
    }

    // 1. Purge Cloudflare 1.1.1.1 public resolver cache (A + CNAME)
    let (cf_a_ok, _) = curl_dns(&["-X", "POST", &format!("https://1.1.1.1/api/v1/purge?domain={}&type=A", dom)]);
    let _ = curl_dns(&["-X", "POST", &format!("https://1.1.1.1/api/v1/purge?domain={}&type=CNAME", dom)]);

    // 2. Flush Google Public DNS 8.8.8.8 cache (A + CNAME)
    let (gg_a_ok, _) = curl_dns(&["-X", "POST", &format!("https://dns.google/cache/flush?domain={}&type=A", dom)]);
    let _ = curl_dns(&["-X", "POST", &format!("https://dns.google/cache/flush?domain={}&type=CNAME", dom)]);

    // 3. Pre-warm & verify via DNS-over-HTTPS (Cloudflare 1.1.1.1, Google 8.8.8.8, Quad9 9.9.9.9)
    let (_, cf_doh) = curl_dns(&["-H", "accept: application/dns-json", &format!("https://cloudflare-dns.com/dns-query?name={}&type=A", dom)]);
    let (_, gg_doh) = curl_dns(&[&format!("https://dns.google/resolve?name={}&type=A", dom)]);
    let (_, q9_doh) = curl_dns(&["-H", "accept: application/dns-json", &format!("https://dns.quad9.net:5053/dns-query?name={}&type=A", dom)]);

    let extract_ip = |raw: &str| -> String {
        serde_json::from_str::<serde_json::Value>(raw)
            .ok()
            .and_then(|v| v.get("Answer")?.as_array().cloned())
            .and_then(|arr| arr.iter().find_map(|a| {
                let t = a.get("type").and_then(|x| x.as_u64()).unwrap_or(0);
                if t == 1 { a.get("data").and_then(|d| d.as_str()).map(|s| s.to_string()) } else { None }
            }))
            .unwrap_or_else(|| "pending".into())
    };

    let ip_cf = extract_ip(&cf_doh);
    let ip_gg = extract_ip(&gg_doh);
    let ip_q9 = extract_ip(&q9_doh);

    // 4. Flush local server DNS cache if available
    let _ = std::process::Command::new("bash")
        .args(["-c", "resolvectl flush-caches 2>/dev/null || systemd-resolve --flush-caches 2>/dev/null || true"])
        .output();

    let summary = format!(
        "DNS Cache Refresh: 1.1.1.1={} | 8.8.8.8={} | 9.9.9.9={}",
        ip_cf, ip_gg, ip_q9
    );

    serde_json::json!({
        "ok": true,
        "domain": dom,
        "cloudflare_purge": cf_a_ok,
        "google_flush": gg_a_ok,
        "resolvers": {
            "cloudflare_1_1_1_1": ip_cf,
            "google_8_8_8_8": ip_gg,
            "quad9_9_9_9": ip_q9,
        },
        "summary": summary,
    })
}

#[derive(Deserialize)]
struct DnsRefreshReq {
    domain: String,
}

async fn api_domains_dns_refresh(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<DnsRefreshReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let dom = body.domain.clone();
    let res = tokio::task::spawn_blocking(move || refresh_dns_caches(&dom))
        .await
        .unwrap_or_else(|e| serde_json::json!({"ok": false, "summary": e.to_string()}));
    audit_log("dns_cache_refresh", &sess.username, &addr.ip().to_string(), &body.domain);
    Json(res).into_response()
}

#[derive(Deserialize)]
struct DomainOnboardReq {
    domain: String,
    #[serde(default = "default_static_mode")]
    mode: String,
    #[serde(default)]
    proxy_port: u16,
    #[serde(default = "default_listen_8081")]
    listen_port: u16,
    #[serde(default)]
    account_id: String,
    #[serde(default)]
    tunnel_id: String,
}
fn default_static_mode() -> String { "static".into() }
fn default_listen_8081() -> u16 { 8081 }

fn cf_api_call(token: &str, method: &str, path: &str, body: Option<&str>) -> Result<serde_json::Value, String> {
    let url = format!("https://api.cloudflare.com/client/v4{}", path);
    let mut cmd = std::process::Command::new("curl");
    cmd.args([
        "-sS", "--max-time", "15", "-X", method,
        "-H", &format!("Authorization: Bearer {}", token),
        "-H", "Content-Type: application/json",
    ]);
    if let Some(b) = body {
        cmd.args(["-d", b]);
    }
    cmd.arg(&url);
    let out = cmd.output().map_err(|e| e.to_string())?;
    let txt = String::from_utf8_lossy(&out.stdout).into_owned();
    let v: serde_json::Value = serde_json::from_str(&txt).map_err(|_| format!("Cloudflare non-JSON: {}", txt))?;
    Ok(v)
}

fn detect_tunnel_id_from_cfg() -> String {
    let paths = [
        "/data/data/com.termux/files/home/.cloudflared/config.yml",
        "/root/.cloudflared/config.yml",
    ];
    for p in paths {
        if let Ok(raw) = std::fs::read_to_string(p) {
            for line in raw.lines() {
                if let Some(rest) = line.trim().strip_prefix("tunnel:") {
                    let id = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                    if !id.is_empty() {
                        return id;
                    }
                }
            }
        }
    }
    String::new()
}

fn ensure_cloudflared_ingress(domain: &str, listen_port: u16) -> Result<String, String> {
    let cfg_path = "/data/data/com.termux/files/home/.cloudflared/config.yml";
    let Ok(raw) = std::fs::read_to_string(cfg_path) else {
        return Ok("config.yml cloudflared tidak ditemukan (dilewati)".into());
    };
    let needle = format!("hostname: {}", domain);
    if raw.contains(&needle) {
        return Ok(format!("Ingress {} sudah ada di config.yml", domain));
    }
    let block = format!(
        "  - hostname: {}\n    service: http://127.0.0.1:{}\n  - hostname: \"*.{}\"\n    service: http://127.0.0.1:{}\n",
        domain, listen_port, domain, listen_port
    );
    let updated = if let Some(pos) = raw.find("  - service: http_status:404") {
        let mut s = String::with_capacity(raw.len() + block.len());
        s.push_str(&raw[..pos]);
        s.push_str(&block);
        s.push_str(&raw[pos..]);
        s
    } else {
        format!("{}\n{}", raw.trim_end(), block)
    };
    std::fs::write(cfg_path, updated).map_err(|e| e.to_string())?;
    Ok(format!("Ingress {} & *.{} ditambahkan ke config.yml", domain, domain))
}

async fn api_domains_onboard(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<DomainOnboardReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let dom = clean_domain_name(&body.domain);
    if dom.is_empty() || !dom.contains('.') {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "Nama domain tidak valid (mis. is-fast.my.id)"}))).into_response();
    }

    let cfg = load_config().cloudflare;
    if cfg.api_token.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "Cloudflare API Token belum diatur di menu Cloudflare DNS"}))).into_response();
    }

    let token = cfg.api_token.trim().to_string();
    let acc_in = if !body.account_id.trim().is_empty() { body.account_id.trim().to_string() } else { cfg.account_id.trim().to_string() };
    let tun_in = if !body.tunnel_id.trim().is_empty() { body.tunnel_id.trim().to_string() } else { cfg.tunnel_id.trim().to_string() };
    let dom_c = dom.clone();
    let mode_c = body.mode.clone();
    let proxy_port = body.proxy_port;
    let listen_port = if body.listen_port == 0 { 8081 } else { body.listen_port };

    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let mut steps: Vec<String> = Vec::new();
        let mut zone_id = String::new();
        let mut name_servers: Vec<String> = Vec::new();
        let mut zone_status = String::from("pending");

        // 1. Check if zone already exists in Cloudflare
        let existing = cf_api_call(&token, "GET", &format!("/zones?name={}", dom_c), None)?;
        if let Some(arr) = existing.get("result").and_then(|r| r.as_array()) {
            if let Some(z) = arr.first() {
                zone_id = z.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                zone_status = z.get("status").and_then(|x| x.as_str()).unwrap_or("pending").to_string();
                if let Some(ns) = z.get("name_servers").and_then(|x| x.as_array()) {
                    name_servers = ns.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
                }
                steps.push(format!("Cloudflare Zone ditemukan (ID: {}, status: {})", zone_id, zone_status));
            }
        }

        // 2. If zone doesn't exist, create it via Cloudflare API
        if zone_id.is_empty() {
            let mut acc_id = acc_in;
            if acc_id.is_empty() {
                if let Ok(av) = cf_api_call(&token, "GET", "/accounts?per_page=1", None) {
                    acc_id = av.get("result").and_then(|r| r.as_array()).and_then(|a| a.first()).and_then(|x| x.get("id")).and_then(|x| x.as_str()).unwrap_or("").to_string();
                }
            }
            let payload = if acc_id.is_empty() {
                serde_json::json!({"name": dom_c, "type": "full"}).to_string()
            } else {
                serde_json::json!({"name": dom_c, "account": {"id": acc_id}, "type": "full"}).to_string()
            };
            let created = cf_api_call(&token, "POST", "/zones", Some(&payload))?;
            if created.get("success").and_then(|x| x.as_bool()) != Some(true) {
                let err_msg = created.get("errors").and_then(|e| e.as_array()).and_then(|a| a.first()).and_then(|o| o.get("message")).and_then(|m| m.as_str()).unwrap_or("Gagal membuat Zone di Cloudflare");
                return Err(format!("Cloudflare Zone Create gagal: {}. Pastikan API Token punya izin Zone:Edit (All zones).", err_msg));
            }
            if let Some(z) = created.get("result") {
                zone_id = z.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                zone_status = z.get("status").and_then(|x| x.as_str()).unwrap_or("pending").to_string();
                if let Some(ns) = z.get("name_servers").and_then(|x| x.as_array()) {
                    name_servers = ns.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
                }
                steps.push(format!("Cloudflare Zone BARU dibuat (ID: {})", zone_id));
            }
        }

        // 3. Add Proxied CNAME @ and * pointing to Cloudflare Tunnel
        let tunnel_id = if tun_in.is_empty() { detect_tunnel_id_from_cfg() } else { tun_in };
        if !tunnel_id.is_empty() && !zone_id.is_empty() {
            let target = format!("{}.cfargotunnel.com", tunnel_id);
            for rec_name in [dom_c.clone(), format!("*.{}", dom_c)] {
                let payload = serde_json::json!({
                    "type": "CNAME",
                    "name": rec_name,
                    "content": target,
                    "ttl": 1,
                    "proxied": true
                }).to_string();
                match cf_api_call(&token, "POST", &format!("/zones/{}/dns_records", zone_id), Some(&payload)) {
                    Ok(v) if v.get("success").and_then(|x| x.as_bool()) == Some(true) => {
                        steps.push(format!("DNS CNAME {} -> {} (Proxied) OK", rec_name, target));
                    }
                    Ok(v) => {
                        let m = v.get("errors").and_then(|e| e.as_array()).and_then(|a| a.first()).and_then(|o| o.get("message")).and_then(|s| s.as_str()).unwrap_or("sudah ada/skip");
                        steps.push(format!("DNS CNAME {}: {}", rec_name, m));
                    }
                    Err(e) => steps.push(format!("DNS CNAME {} error: {}", rec_name, e)),
                }
            }
        }

        // 4. Enable Always Use HTTPS + Automatic HTTPS Rewrites (best effort)
        if !zone_id.is_empty() {
            for setting in ["always_use_https", "automatic_https_rewrites"] {
                if let Ok(v) = cf_api_call(&token, "PATCH", &format!("/zones/{}/settings/{}", zone_id, setting), Some("{\"value\":\"on\"}")) {
                    if v.get("success").and_then(|x| x.as_bool()) == Some(true) {
                        steps.push(format!("Cloudflare {} = ON", setting));
                    }
                }
            }
        }

        // 5. Add ingress to cloudflared config.yml
        match ensure_cloudflared_ingress(&dom_c, listen_port) {
            Ok(m) => steps.push(m),
            Err(e) => steps.push(format!("Ingress warning: {}", e)),
        }

        // 6. Create Nginx VirtualHost & starter site
        match cpanel::create_domain(&dom_c, &mode_c, proxy_port, listen_port, true, false) {
            Ok(m) => steps.push(format!("Nginx & Web Root OK: {}", m)),
            Err(e) => steps.push(format!("Nginx info: {}", e)),
        }

        Ok(serde_json::json!({
            "ok": true,
            "domain": dom_c,
            "zone_id": zone_id,
            "status": zone_status,
            "name_servers": name_servers,
            "steps": steps,
        }))
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));

    match res {
        Ok(v) => {
            audit_log("domain_onboard", &sess.username, &addr.ip().to_string(), &dom);
            Json(v).into_response()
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

async fn api_cf_save(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(mut body): Json<config::CloudflareConfig>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let tok = body.api_token.trim().to_string();
    let mut detected_zones = 0usize;
    let mut msg = String::from("Konfigurasi Cloudflare disimpan");

    if !tok.is_empty() {
        let tok_c = tok.clone();
        let mut acc = body.account_id.trim().to_string();
        let mut zid = body.zone_id.trim().to_string();
        let mut tid = body.tunnel_id.trim().to_string();
        if let Ok((a, z, t, zc, m)) = tokio::task::spawn_blocking(move || {
            let mut zc = 0usize;
            if tid.is_empty() {
                tid = detect_tunnel_id_from_cfg();
            }
            if acc.is_empty() {
                if let Ok(av) = cf_api_call(&tok_c, "GET", "/accounts?per_page=1", None) {
                    acc = av.get("result").and_then(|r| r.as_array()).and_then(|a| a.first()).and_then(|x| x.get("id")).and_then(|x| x.as_str()).unwrap_or("").to_string();
                }
            }
            if let Ok(zv) = cf_api_call(&tok_c, "GET", "/zones?per_page=50", None) {
                if let Some(arr) = zv.get("result").and_then(|r| r.as_array()) {
                    zc = arr.len();
                    if zid.is_empty() {
                        if let Some(first) = arr.first() {
                            zid = first.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                        }
                    }
                }
            }
            let summary = format!("Token valid! Terdeteksi {} zone (Account/Zone/Tunnel otomatis terisi)", zc);
            (acc, zid, tid, zc, summary)
        }).await {
            body.account_id = a;
            body.zone_id = z;
            body.tunnel_id = t;
            detected_zones = zc;
            msg = m;
        }
    }

    let mut cfg = load_config();
    cfg.cloudflare = body.clone();
    let _ = save_config(&cfg);
    Json(serde_json::json!({"ok": true, "config": body, "zones_count": detected_zones, "message": msg})).into_response()
}

async fn api_cf_records(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Query(q): Query<HashMap<String, String>>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let mut cfg = load_config().cloudflare;
    if let Some(z) = q.get("zone_id").filter(|s| !s.trim().is_empty()) {
        cfg.zone_id = z.trim().to_string();
    }
    match tokio::task::spawn_blocking(move || cpanel::cf_request(&cfg, "GET", "/dns_records?per_page=100", None)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_cf_zones(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let tok = load_config().cloudflare.api_token;
    if tok.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "Cloudflare API Token belum diisi"}))).into_response();
    }
    match tokio::task::spawn_blocking(move || cf_api_call(tok.trim(), "GET", "/zones?per_page=50", None)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct CfPurgeReq {
    #[serde(default)]
    zone_id: String,
    #[serde(default)]
    urls: Vec<String>,
}

async fn api_cf_purge(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<CfPurgeReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let cfg = load_config().cloudflare;
    let tok = cfg.api_token.trim().to_string();
    let zid = if !body.zone_id.trim().is_empty() { body.zone_id.trim().to_string() } else { cfg.zone_id.trim().to_string() };
    if tok.is_empty() || zid.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "API Token / Zone ID Cloudflare kosong"}))).into_response();
    }
    let clean_urls: Vec<String> = body.urls.into_iter().map(|u| u.trim().to_string()).filter(|u| u.starts_with("http://") || u.starts_with("https://")).take(30).collect();
    let is_url_purge = !clean_urls.is_empty();
    let payload = if is_url_purge {
        serde_json::json!({"files": clean_urls}).to_string()
    } else {
        "{\"purge_everything\":true}".to_string()
    };
    let zid_log = zid.clone();
    match tokio::task::spawn_blocking(move || cf_api_call(&tok, "POST", &format!("/zones/{}/purge_cache", zid), Some(&payload))).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(v) if v.get("success").and_then(|x| x.as_bool()) == Some(true) => {
            audit_log("cf_purge_cache", &sess.username, &addr.ip().to_string(), &zid_log);
            let msg = if is_url_purge { "Cache URL tertentu berhasil dibersihkan!" } else { "Cache Cloudflare berhasil dibersihkan (Purge Everything)!" };
            Json(serde_json::json!({"ok": true, "message": msg})).into_response()
        }
        Ok(v) => {
            let msg = v.get("errors").and_then(|e| e.as_array()).and_then(|a| a.first()).and_then(|o| o.get("message")).and_then(|s| s.as_str()).unwrap_or("Gagal purge cache (pastikan token punya izin Cache Purge)");
            (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": msg}))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

const CF_SUPPORTED_SETTINGS: [&str; 17] = [
    "ssl",
    "always_use_https",
    "automatic_https_rewrites",
    "min_tls_version",
    "tls_1_3",
    "http3",
    "0rtt",
    "brotli",
    "early_hints",
    "always_online",
    "websockets",
    "development_mode",
    "cache_level",
    "browser_cache_ttl",
    "security_level",
    "browser_check",
    "email_obfuscation",
];

async fn api_cf_settings_get(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let cfg = load_config().cloudflare;
    let tok = cfg.api_token.trim().to_string();
    let zid = q.get("zone_id").filter(|s| !s.trim().is_empty()).cloned().unwrap_or(cfg.zone_id);
    if tok.is_empty() || zid.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "API Token / Zone ID kosong"}))).into_response();
    }
    let res = tokio::task::spawn_blocking(move || {
        // Single fast API call fetches ALL zone settings at once!
        let mut map = serde_json::Map::new();
        if let Ok(v) = cf_api_call(&tok, "GET", &format!("/zones/{}/settings", zid.trim()), None) {
            if let Some(arr) = v.get("result").and_then(|r| r.as_array()) {
                for item in arr {
                    if let (Some(id), Some(val)) = (item.get("id").and_then(|x| x.as_str()), item.get("value")) {
                        if CF_SUPPORTED_SETTINGS.contains(&id) || id == "hotlink_protection" || id == "opportunistic_encryption" {
                            map.insert(id.to_string(), val.clone());
                        }
                    }
                }
            }
        }
        serde_json::Value::Object(map)
    }).await.unwrap_or_else(|_| serde_json::json!({}));
    Json(res).into_response()
}

#[derive(Deserialize)]
struct CfSettingSetReq {
    #[serde(default)]
    zone_id: String,
    setting: String,
    value: serde_json::Value,
}

async fn api_cf_settings_set(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<CfSettingSetReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let extra = ["hotlink_protection", "opportunistic_encryption"];
    if !CF_SUPPORTED_SETTINGS.contains(&body.setting.as_str()) && !extra.contains(&body.setting.as_str()) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "Setting Cloudflare tidak didukung"}))).into_response();
    }
    let cfg = load_config().cloudflare;
    let tok = cfg.api_token.trim().to_string();
    let zid = if !body.zone_id.trim().is_empty() { body.zone_id.trim().to_string() } else { cfg.zone_id.trim().to_string() };
    let set_name = body.setting.clone();
    let payload = serde_json::json!({"value": body.value}).to_string();
    match tokio::task::spawn_blocking(move || cf_api_call(&tok, "PATCH", &format!("/zones/{}/settings/{}", zid, set_name), Some(&payload))).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(v) if v.get("success").and_then(|x| x.as_bool()) == Some(true) => {
            audit_log("cf_setting_set", &sess.username, &addr.ip().to_string(), &format!("{}={}", body.setting, body.value));
            Json(serde_json::json!({"ok": true, "setting": body.setting, "value": body.value})).into_response()
        }
        Ok(v) => {
            let msg = v.get("errors").and_then(|e| e.as_array()).and_then(|a| a.first()).and_then(|o| o.get("message")).and_then(|s| s.as_str()).unwrap_or("Gagal update setting (pastikan token punya izin Zone Settings:Edit)");
            (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": msg}))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_cf_preset_optimal(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<CfPurgeReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let cfg = load_config().cloudflare;
    let tok = cfg.api_token.trim().to_string();
    let zid = if !body.zone_id.trim().is_empty() { body.zone_id.trim().to_string() } else { cfg.zone_id.trim().to_string() };
    if tok.is_empty() || zid.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "API Token / Zone ID kosong"}))).into_response();
    }
    let payload = serde_json::json!({
        "items": [
            {"id": "ssl", "value": "full"},
            {"id": "always_use_https", "value": "on"},
            {"id": "automatic_https_rewrites", "value": "on"},
            {"id": "min_tls_version", "value": "1.2"},
            {"id": "tls_1_3", "value": "on"},
            {"id": "http3", "value": "on"},
            {"id": "0rtt", "value": "on"},
            {"id": "brotli", "value": "on"},
            {"id": "early_hints", "value": "on"},
            {"id": "always_online", "value": "on"},
            {"id": "websockets", "value": "on"},
            {"id": "browser_check", "value": "on"},
            {"id": "email_obfuscation", "value": "on"}
        ]
    }).to_string();
    let zid_log = zid.clone();
    match tokio::task::spawn_blocking(move || cf_api_call(&tok, "PATCH", &format!("/zones/{}/settings", zid), Some(&payload))).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(v) if v.get("success").and_then(|x| x.as_bool()) == Some(true) => {
            audit_log("cf_preset_optimal", &sess.username, &addr.ip().to_string(), &zid_log);
            Json(serde_json::json!({"ok": true, "message": "13 optimasi gratis Cloudflare (HTTPS, TLS 1.3, HTTP/3, Brotli, 0-RTT, Early Hints, Always Online, Scrape Shield) aktif!"})).into_response()
        }
        Ok(v) => {
            let msg = v.get("errors").and_then(|e| e.as_array()).and_then(|a| a.first()).and_then(|o| o.get("message")).and_then(|s| s.as_str()).unwrap_or("Gagal menerapkan preset");
            (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": msg}))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_cf_activation_check(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<CfPurgeReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) { Ok(s) => s, Err(e) => return e.into_response() };
    let cfg = load_config().cloudflare;
    let tok = cfg.api_token.trim().to_string();
    let zid = if !body.zone_id.trim().is_empty() { body.zone_id.trim().to_string() } else { cfg.zone_id.trim().to_string() };
    if tok.is_empty() || zid.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": "API Token / Zone ID kosong"}))).into_response();
    }
    let zid_log = zid.clone();
    match tokio::task::spawn_blocking(move || cf_api_call(&tok, "PUT", &format!("/zones/{}/activation_check", zid), Some("{}"))).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(v) if v.get("success").and_then(|x| x.as_bool()) == Some(true) => {
            audit_log("cf_activation_check", &sess.username, &addr.ip().to_string(), &zid_log);
            Json(serde_json::json!({"ok": true, "message": "Cloudflare sedang mengecek Nameserver domain sekarang!"})).into_response()
        }
        Ok(v) => {
            let msg = v.get("errors").and_then(|e| e.as_array()).and_then(|a| a.first()).and_then(|o| o.get("message")).and_then(|s| s.as_str()).unwrap_or("Zone sudah aktif atau sedang dicek");
            (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": msg}))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct CfPatchRecReq {
    #[serde(default)]
    zone_id: String,
    proxied: bool,
}

async fn api_cf_patch_record(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<CfPatchRecReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let mut cfg = load_config().cloudflare;
    if !body.zone_id.trim().is_empty() {
        cfg.zone_id = body.zone_id.trim().to_string();
    }
    let payload = serde_json::json!({"proxied": body.proxied}).to_string();
    match tokio::task::spawn_blocking(move || cpanel::cf_request(&cfg, "PATCH", &format!("/dns_records/{}", id), Some(&payload))).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct CfAddReq {
    #[serde(default)]
    zone_id: String,
    rtype: String,
    name: String,
    content: String,
    proxied: bool,
}

async fn api_cf_add_record(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method, Json(body): Json<CfAddReq>) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let mut cfg = load_config().cloudflare;
    if !body.zone_id.trim().is_empty() {
        cfg.zone_id = body.zone_id.trim().to_string();
    }
    let payload = serde_json::json!({"type": body.rtype, "name": body.name, "content": body.content, "ttl": 1, "proxied": body.proxied}).to_string();
    match tokio::task::spawn_blocking(move || cpanel::cf_request(&cfg, "POST", "/dns_records", Some(&payload))).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

async fn api_cf_del_record(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    let mut cfg = load_config().cloudflare;
    if let Some(z) = q.get("zone_id").filter(|s| !s.trim().is_empty()) {
        cfg.zone_id = z.trim().to_string();
    }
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
