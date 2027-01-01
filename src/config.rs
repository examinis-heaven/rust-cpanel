use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Thresholds {
    pub cpu_warn: f32,
    pub cpu_crit: f32,
    pub ram_warn: f32,
    pub ram_crit: f32,
    pub disk_warn: f32,
    pub disk_crit: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickCommand {
    pub name: String,
    pub cmd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceConfig {
    pub id: String,
    pub name: String,
    pub process: String,
    pub start_cmd: String,
    pub stop_cmd: String,
    pub restart_cmd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CloudflareConfig {
    pub api_token: String,
    pub zone_id: String,
    #[serde(default)]
    pub account_id: String,
    #[serde(default)]
    pub tunnel_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GscConfig {
    #[serde(default)]
    pub service_account_json: String,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub oauth_client_id: String,
    #[serde(default)]
    pub oauth_client_secret: String,
    #[serde(default)]
    pub oauth_refresh_token: String,
    #[serde(default)]
    pub default_site: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CiCdSite {
    pub id: String,
    pub domain: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default = "default_branch")]
    pub branch: String,
    pub target_dir: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default = "default_true")]
    pub purge_cf: bool,
    #[serde(default)]
    pub last_deploy_at: u64,
    #[serde(default)]
    pub last_status: String,
    #[serde(default)]
    pub last_commit: String,
    #[serde(default)]
    pub last_message: String,
}

fn default_branch() -> String {
    "main".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelConfig {
    pub host: String,
    pub port: u16,
    pub theme: String,
    pub refresh_interval: u64,
    pub session_timeout_minutes: u64,
    pub allowed_origins: Vec<String>,
    pub thresholds: Thresholds,
    pub quick_commands: Vec<QuickCommand>,
    pub services: Vec<ServiceConfig>,
    pub log_files: Vec<String>,
    #[serde(default)]
    pub smtp: SmtpConfig,
    #[serde(default)]
    pub cloudflare: CloudflareConfig,
    #[serde(default)]
    pub gsc: GscConfig,
    #[serde(default)]
    pub cicd_sites: Vec<CiCdSite>,
}

impl Default for PanelConfig {
    fn default() -> Self {
        Self {
            host: std::env::var("PANEL_HOST").unwrap_or_else(|_| "127.0.0.1".to_string()),
            port: std::env::var("PANEL_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(8080),
            theme: "dark".to_string(),
            refresh_interval: 2,
            session_timeout_minutes: 60,
            allowed_origins: vec![],
            thresholds: Thresholds {
                cpu_warn: 75.0,
                cpu_crit: 90.0,
                ram_warn: 75.0,
                ram_crit: 90.0,
                disk_warn: 80.0,
                disk_crit: 92.0,
            },
            quick_commands: vec![
                QuickCommand { name: "Cek Disk (df -h)".into(), cmd: "df -h".into() },
                QuickCommand { name: "Cek RAM (free -m)".into(), cmd: "free -m".into() },
                QuickCommand { name: "Rust & Cargo".into(), cmd: "rustc --version && cargo --version".into() },
                QuickCommand { name: "SQLite".into(), cmd: "sqlite3 --version".into() },
                QuickCommand { name: "Cek Nginx".into(), cmd: "nginx -t".into() },
            ],
            services: vec![
                ServiceConfig {
                    id: "nginx".into(),
                    name: "Nginx".into(),
                    process: "nginx".into(),
                    start_cmd: "nginx".into(),
                    stop_cmd: "nginx -s quit || pkill -TERM nginx".into(),
                    restart_cmd: "nginx -s reload || (pkill -TERM nginx; sleep 1; nginx)".into(),
                },
                ServiceConfig {
                    id: "apache2".into(),
                    name: "Apache2".into(),
                    process: "apache2".into(),
                    start_cmd: "apache2ctl start".into(),
                    stop_cmd: "apache2ctl stop".into(),
                    restart_cmd: "apache2ctl restart".into(),
                },
            ],
            log_files: vec![
                "/root/rust-panel/data/server.log".into(),
                "/root/rust-panel/data/audit.log".into(),
                "/var/log/nginx/access.log".into(),
                "/var/log/nginx/error.log".into(),
            ],
            smtp: SmtpConfig {
                host: "smtp.gmail.com".into(),
                port: 465,
                ..Default::default()
            },
            cloudflare: CloudflareConfig::default(),
            gsc: GscConfig::default(),
            cicd_sites: Vec::new(),
        }
    }
}

pub fn base_dir() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/root/rust-panel"))
}

pub fn data_dir() -> PathBuf {
    let d = base_dir().join("data");
    let _ = fs::create_dir_all(&d);
    d
}

pub fn config_path() -> PathBuf {
    data_dir().join("config.json")
}

pub fn users_path() -> PathBuf {
    data_dir().join("users.json")
}

pub fn audit_path() -> PathBuf {
    data_dir().join("audit.log")
}

pub fn apps_path() -> PathBuf {
    data_dir().join("apps.json")
}

pub fn backups_dir() -> PathBuf {
    let d = data_dir().join("backups");
    let _ = fs::create_dir_all(&d);
    d
}

pub fn load_config() -> PanelConfig {
    let p = config_path();
    if !p.exists() {
        let def = PanelConfig::default();
        let _ = save_config(&def);
        return def;
    }
    match fs::read_to_string(&p) {
        Ok(txt) => serde_json::from_str(&txt).unwrap_or_default(),
        Err(_) => PanelConfig::default(),
    }
}

pub fn save_config(cfg: &PanelConfig) -> Result<(), String> {
    let p = config_path();
    let tmp = p.with_extension("tmp");
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    fs::write(&tmp, json).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &p).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn static_dir() -> PathBuf {
    let p = base_dir().join("static");
    if Path::new(&p).exists() { p } else { PathBuf::from("/root/rust-panel/static") }
}

pub fn templates_dir() -> PathBuf {
    let p = base_dir().join("templates");
    if Path::new(&p).exists() { p } else { PathBuf::from("/root/rust-panel/templates") }
}
