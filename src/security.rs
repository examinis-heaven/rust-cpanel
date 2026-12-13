use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::Sha256;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{audit_path, data_dir, users_path};

const PBKDF2_ITERS: u32 = 200_000;
const MAX_FAILS: u32 = 5;
const LOCKOUT_SECS: u64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub password_hash: String,
    #[serde(default)]
    pub totp_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub username: String,
    pub csrf_token: String,
    pub last_active: u64,
}

#[derive(Debug, Clone, Default)]
struct FailRecord {
    count: u32,
    locked_until: u64,
}

pub struct SecurityState {
    sessions: Mutex<HashMap<String, SessionInfo>>,
    fails: Mutex<HashMap<String, FailRecord>>,
}

impl SecurityState {
    pub fn new() -> Self {
        let loaded = fs::read_to_string(data_dir().join("sessions.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<HashMap<String, SessionInfo>>(&s).ok())
            .unwrap_or_default();
        Self {
            sessions: Mutex::new(loaded),
            fails: Mutex::new(HashMap::new()),
        }
    }

    fn persist_sessions(&self, map: &HashMap<String, SessionInfo>) {
        let p = data_dir().join("sessions.json");
        if let Ok(json) = serde_json::to_string(map) {
            let _ = fs::write(&p, json);
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
        }
    }

    pub fn check_rate_limit(&self, ip: &str) -> Result<(), u64> {
        let now = now_secs();
        let mut map = self.fails.lock().unwrap();
        if let Some(rec) = map.get(ip) {
            if rec.locked_until > now {
                return Err(rec.locked_until - now);
            }
        }
        map.retain(|_, v| v.locked_until == 0 || v.locked_until > now);
        Ok(())
    }

    pub fn record_fail(&self, ip: &str) -> u64 {
        let now = now_secs();
        let mut map = self.fails.lock().unwrap();
        let rec = map.entry(ip.to_string()).or_default();
        rec.count += 1;
        if rec.count >= MAX_FAILS {
            rec.locked_until = now + LOCKOUT_SECS;
            return LOCKOUT_SECS;
        }
        0
    }

    pub fn clear_fail(&self, ip: &str) {
        self.fails.lock().unwrap().remove(ip);
    }

    pub fn create_session(&self, username: &str) -> (String, String) {
        let token = rand_token(32);
        let csrf = rand_token(24);
        let sess = SessionInfo {
            username: username.to_string(),
            csrf_token: csrf.clone(),
            last_active: now_secs(),
        };
        let mut map = self.sessions.lock().unwrap();
        map.insert(token.clone(), sess);
        self.persist_sessions(&map);
        (token, csrf)
    }

    pub fn get_session(&self, token: &str, timeout_minutes: u64) -> Option<SessionInfo> {
        if token.is_empty() {
            return None;
        }
        let now = now_secs();
        let max_idle = timeout_minutes.max(1) * 60;
        let mut map = self.sessions.lock().unwrap();
        if let Some(sess) = map.get_mut(token) {
            if now.saturating_sub(sess.last_active) > max_idle {
                map.remove(token);
                self.persist_sessions(&map);
                return None;
            }
            sess.last_active = now;
            return Some(sess.clone());
        }
        None
    }

    pub fn destroy_session(&self, token: &str) {
        if !token.is_empty() {
            let mut map = self.sessions.lock().unwrap();
            map.remove(token);
            self.persist_sessions(&map);
        }
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn rand_token(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let mut dk = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, PBKDF2_ITERS, &mut dk);
    format!(
        "pbkdf2_sha256${}${}${}",
        PBKDF2_ITERS,
        B64.encode(salt),
        B64.encode(dk)
    )
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2_sha256" {
        return false;
    }
    let iters: u32 = match parts[1].parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let salt = match B64.decode(parts[2]) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let expected = match B64.decode(parts[3]) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let mut actual = vec![0u8; expected.len()];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, iters, &mut actual);
    constant_time_eq(&actual, &expected)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn generate_totp_secret() -> String {
    let mut bytes = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for &b in data {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for ch in s.trim().bytes() {
        if ch == b'=' || ch == b' ' {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            b'A'..=b'Z' => ch.to_ascii_uppercase() - b'A',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | val as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

pub fn verify_totp(secret: &str, code: &str) -> bool {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let key = match base32_decode(secret) {
        Some(k) if !k.is_empty() => k,
        _ => return false,
    };
    let counter = (now_secs() / 30) as i64;
    for offset in -1..=1 {
        let msg = ((counter + offset) as u64).to_be_bytes();
        let mut mac = <Hmac<Sha1>>::new_from_slice(&key).unwrap();
        mac.update(&msg);
        let digest = mac.finalize().into_bytes();
        let pos = (digest[19] & 0x0f) as usize;
        let val = (((digest[pos] & 0x7f) as u32) << 24)
            | ((digest[pos + 1] as u32) << 16)
            | ((digest[pos + 2] as u32) << 8)
            | (digest[pos + 3] as u32);
        let otp = format!("{:06}", val % 1_000_000);
        if constant_time_eq(otp.as_bytes(), code.as_bytes()) {
            return true;
        }
    }
    false
}

pub fn load_users() -> HashMap<String, UserRecord> {
    let p = users_path();
    if !p.exists() {
        return HashMap::new();
    }
    fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_users(users: &HashMap<String, UserRecord>) -> Result<(), String> {
    let p = users_path();
    let tmp = p.with_extension("tmp");
    let json = serde_json::to_string_pretty(users).map_err(|e| e.to_string())?;
    fs::write(&tmp, json).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, &p).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn has_admin() -> bool {
    !load_users().is_empty()
}

pub fn validate_ws_origin(origin: Option<&str>, host: Option<&str>, allowed: &[String]) -> bool {
    let org = match origin {
        Some(o) if !o.is_empty() => o,
        _ => return false,
    };
    if allowed.iter().any(|a| a == org) {
        return true;
    }
    if let Some(h) = host {
        let stripped = org
            .strip_prefix("https://")
            .or_else(|| org.strip_prefix("http://"))
            .unwrap_or("");
        let org_host = stripped.split('/').next().unwrap_or("");
        if org_host.eq_ignore_ascii_case(h) {
            return true;
        }
    }
    false
}

pub fn audit_log(action: &str, user: &str, ip: &str, detail: &str) {
    let entry = serde_json::json!({
        "ts": now_secs(),
        "user": user,
        "ip": ip,
        "action": action,
        "detail": detail,
    });
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(audit_path()) {
        let _ = writeln!(f, "{}", entry);
    }
}

pub fn read_audit_logs(limit: usize) -> Vec<serde_json::Value> {
    let Ok(txt) = fs::read_to_string(audit_path()) else {
        return vec![];
    };
    txt.lines()
        .rev()
        .take(limit)
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}
