use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{audit_path, data_dir, users_path};

const PBKDF2_ITERS: u32 = 200_000;
const ABSOLUTE_SESSION_TTL_SECS: u64 = 7 * 24 * 3600; // 7 days hard cap
const DUMMY_HASH: &str = "pbkdf2_sha256$200000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub password_hash: String,
    #[serde(default)]
    pub totp_secret: String,
    #[serde(default)]
    pub recovery_codes: Vec<String>, // SHA-256 hex hashes of one-time recovery codes
    #[serde(default)]
    pub last_totp_step: i64, // Replay protection: last accepted 30s TOTP step
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    #[serde(default)]
    pub id: String,
    pub username: String,
    pub csrf_token: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub user_agent: String,
    #[serde(default)]
    pub created_at: u64,
    pub last_active: u64,
    #[serde(default)]
    pub expires_at: u64,
}

#[derive(Debug, Clone, Default)]
struct FailRecord {
    count: u32,
    locked_until: u64,
}

#[derive(Debug, Clone)]
pub struct MfaChallenge {
    pub username: String,
    #[allow(dead_code)]
    pub ip: String,
    pub user_agent: String,
    pub expires_at: u64,
}

pub struct SecurityState {
    /// Keyed by SHA-256(raw_cookie_token) so plaintext session tokens are NEVER persisted on disk.
    sessions: Mutex<HashMap<String, SessionInfo>>,
    fails: Mutex<HashMap<String, FailRecord>>,
    /// Short-lived (5 min) single-use MFA challenges keyed by SHA-256(raw_challenge_token).
    mfa_challenges: Mutex<HashMap<String, MfaChallenge>>,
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
            mfa_challenges: Mutex::new(HashMap::new()),
        }
    }

    fn persist_sessions(&self, map: &HashMap<String, SessionInfo>) {
        let p = data_dir().join("sessions.json");
        let tmp = p.with_extension("tmp");
        if let Ok(json) = serde_json::to_string(map) {
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
                let _ = fs::rename(&tmp, &p);
            }
        }
    }

    pub fn check_rate_limit(&self, key: &str) -> Result<(), u64> {
        let now = now_secs();
        let mut map = self.fails.lock().unwrap();
        if let Some(rec) = map.get(key) {
            if rec.locked_until > now {
                return Err(rec.locked_until - now);
            }
        }
        map.retain(|_, v| v.locked_until == 0 || v.locked_until > now);
        Ok(())
    }

    /// Exponential backoff rate limiting: 3-4 fails -> 30s, 5-6 -> 120s, 7-9 -> 300s, 10+ -> 900s.
    pub fn record_fail(&self, key: &str) -> u64 {
        let now = now_secs();
        let mut map = self.fails.lock().unwrap();
        let rec = map.entry(key.to_string()).or_default();
        rec.count += 1;
        let lock_secs = match rec.count {
            0..=2 => 0,
            3..=4 => 30,
            5..=6 => 120,
            7..=9 => 300,
            _ => 900,
        };
        if lock_secs > 0 {
            rec.locked_until = now + lock_secs;
        }
        lock_secs
    }

    pub fn clear_fail(&self, key: &str) {
        self.fails.lock().unwrap().remove(key);
    }

    pub fn create_session(&self, username: &str, ip: &str, user_agent: &str) -> (String, String) {
        let raw_token = rand_token(32);
        let token_hash = sha256_hex(&raw_token);
        let csrf = rand_token(24);
        let now = now_secs();
        let sess = SessionInfo {
            id: rand_token(6),
            username: username.to_string(),
            csrf_token: csrf.clone(),
            ip: ip.to_string(),
            user_agent: summarize_ua(user_agent),
            created_at: now,
            last_active: now,
            expires_at: now + ABSOLUTE_SESSION_TTL_SECS,
        };
        let mut map = self.sessions.lock().unwrap();
        // Prune expired sessions on login
        map.retain(|_, v| v.expires_at == 0 || v.expires_at > now);
        map.insert(token_hash, sess);
        self.persist_sessions(&map);
        (raw_token, csrf)
    }

    pub fn get_session(&self, raw_token: &str, timeout_minutes: u64) -> Option<SessionInfo> {
        if raw_token.is_empty() {
            return None;
        }
        let now = now_secs();
        let max_idle = timeout_minutes.max(1) * 60;
        let token_hash = sha256_hex(raw_token);
        let mut map = self.sessions.lock().unwrap();
        if let Some(sess) = map.get_mut(&token_hash) {
            let expired_idle = now.saturating_sub(sess.last_active) > max_idle;
            let expired_abs = sess.expires_at > 0 && now > sess.expires_at;
            if expired_idle || expired_abs {
                map.remove(&token_hash);
                self.persist_sessions(&map);
                return None;
            }
            sess.last_active = now;
            return Some(sess.clone());
        }
        None
    }

    pub fn list_user_sessions(&self, username: &str, current_raw_token: &str) -> Vec<serde_json::Value> {
        let cur_hash = sha256_hex(current_raw_token);
        let now = now_secs();
        let map = self.sessions.lock().unwrap();
        let mut out: Vec<serde_json::Value> = map
            .iter()
            .filter(|(_, s)| s.username == username && (s.expires_at == 0 || s.expires_at > now))
            .map(|(h, s)| {
                serde_json::json!({
                    "id": s.id,
                    "ip": s.ip,
                    "user_agent": s.user_agent,
                    "created_at": s.created_at,
                    "last_active": s.last_active,
                    "expires_at": s.expires_at,
                    "current": constant_time_eq(h.as_bytes(), cur_hash.as_bytes()),
                })
            })
            .collect();
        out.sort_by(|a, b| b["last_active"].as_u64().cmp(&a["last_active"].as_u64()));
        out
    }

    pub fn revoke_session_by_id(&self, username: &str, id: &str) -> bool {
        let mut map = self.sessions.lock().unwrap();
        let before = map.len();
        map.retain(|_, s| !(s.username == username && s.id == id));
        let removed = map.len() < before;
        if removed {
            self.persist_sessions(&map);
        }
        removed
    }

    pub fn revoke_other_sessions(&self, username: &str, keep_raw_token: &str) -> usize {
        let keep_hash = sha256_hex(keep_raw_token);
        let mut map = self.sessions.lock().unwrap();
        let before = map.len();
        map.retain(|h, s| s.username != username || constant_time_eq(h.as_bytes(), keep_hash.as_bytes()));
        let removed = before.saturating_sub(map.len());
        if removed > 0 {
            self.persist_sessions(&map);
        }
        removed
    }

    pub fn destroy_session(&self, raw_token: &str) {
        if !raw_token.is_empty() {
            let token_hash = sha256_hex(raw_token);
            let mut map = self.sessions.lock().unwrap();
            map.remove(&token_hash);
            self.persist_sessions(&map);
        }
    }

    /// Creates a short-lived (5 minute) MFA challenge after valid username+password verification.
    pub fn create_mfa_challenge(&self, username: &str, ip: &str, user_agent: &str) -> String {
        let raw = rand_token(32);
        let hash = sha256_hex(&raw);
        let now = now_secs();
        let mut map = self.mfa_challenges.lock().unwrap();
        map.retain(|_, c| c.expires_at > now);
        map.insert(
            hash,
            MfaChallenge {
                username: username.to_string(),
                ip: ip.to_string(),
                user_agent: user_agent.to_string(),
                expires_at: now + 300,
            },
        );
        raw
    }

    pub fn peek_mfa_challenge(&self, raw_challenge: &str) -> Option<MfaChallenge> {
        if raw_challenge.is_empty() {
            return None;
        }
        let now = now_secs();
        let hash = sha256_hex(raw_challenge);
        let mut map = self.mfa_challenges.lock().unwrap();
        map.retain(|_, c| c.expires_at > now);
        map.get(&hash).cloned()
    }

    pub fn consume_mfa_challenge(&self, raw_challenge: &str) -> Option<MfaChallenge> {
        if raw_challenge.is_empty() {
            return None;
        }
        let now = now_secs();
        let hash = sha256_hex(raw_challenge);
        let mut map = self.mfa_challenges.lock().unwrap();
        map.retain(|_, c| c.expires_at > now);
        map.remove(&hash)
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn sha256_hex(input: &str) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

fn rand_token(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

fn summarize_ua(ua: &str) -> String {
    let u = ua.trim();
    if u.is_empty() {
        return "Unknown Device".into();
    }
    let browser = if u.contains("Edg/") {
        "Edge"
    } else if u.contains("Chrome/") {
        "Chrome"
    } else if u.contains("Firefox/") {
        "Firefox"
    } else if u.contains("Safari/") {
        "Safari"
    } else if u.contains("curl") {
        "cURL"
    } else {
        "Browser"
    };
    let os = if u.contains("Windows") {
        "Windows"
    } else if u.contains("Android") {
        "Android"
    } else if u.contains("iPhone") || u.contains("iPad") {
        "iOS"
    } else if u.contains("Mac OS") {
        "macOS"
    } else if u.contains("Linux") {
        "Linux"
    } else {
        "OS"
    };
    format!("{} ({})", browser, os)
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

/// Timing-safe dummy verification when username does not exist (prevents username enumeration).
pub fn verify_dummy_password(password: &str) {
    let _ = verify_password(password, DUMMY_HASH);
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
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

pub fn generate_recovery_codes(count: usize) -> (Vec<String>, Vec<String>) {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut plain = Vec::with_capacity(count);
    let mut hashed = Vec::with_capacity(count);
    let mut rng = rand::thread_rng();
    for _ in 0..count {
        let mut buf = [0u8; 8];
        rng.fill_bytes(&mut buf);
        let s: String = buf.iter().map(|&b| CHARS[(b as usize) % CHARS.len()] as char).collect();
        let code = format!("{}-{}", &s[0..4], &s[4..8]);
        hashed.push(sha256_hex(&code));
        plain.push(code);
    }
    (plain, hashed)
}

pub fn consume_recovery_code(stored_hashes: &mut Vec<String>, input: &str) -> bool {
    let norm = input.trim().to_uppercase();
    if norm.len() < 8 {
        return false;
    }
    let candidate = sha256_hex(&norm);
    if let Some(pos) = stored_hashes
        .iter()
        .position(|h| constant_time_eq(h.as_bytes(), candidate.as_bytes()))
    {
        stored_hashes.remove(pos);
        return true;
    }
    false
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

/// Verifies a 6-digit TOTP code and enforces replay protection (`step > last_step`).
pub fn verify_totp_step(secret: &str, code: &str, last_step: i64) -> Option<i64> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let key = match base32_decode(secret) {
        Some(k) if !k.is_empty() => k,
        _ => return None,
    };
    let counter = (now_secs() / 30) as i64;
    for offset in -1..=1 {
        let step = counter + offset;
        if step <= last_step {
            continue; // Replay protection: block reusing an already-consumed TOTP step
        }
        let msg = (step as u64).to_be_bytes();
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
            return Some(step);
        }
    }
    None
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
