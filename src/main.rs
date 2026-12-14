mod config;
mod cpanel;
mod ftp;
mod routes;
mod security;
mod state;
mod system_info;
mod terminal;

use std::net::SocketAddr;
use std::sync::Arc;

use config::load_config;
use security::{
    audit_log, generate_totp_secret, has_admin, hash_password, load_users, save_users, UserRecord,
};
use state::AppState;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--setup") {
        run_setup_cli(&args);
        return;
    }

    let cfg = load_config();
    let addr: SocketAddr = format!("{}:{}", cfg.host, cfg.port)
        .parse()
        .expect("Host/Port tidak valid");

    if cfg.host == "0.0.0.0" {
        eprintln!(
            "[PERINGATAN KEAMANAN] Server bind ke 0.0.0.0:{}! Gunakan hanya di jaringan tepercaya / Tailscale / Cloudflare Tunnel / SSH Tunnel.",
            cfg.port
        );
    }
    if !has_admin() {
        eprintln!("[PERINGATAN] Belum ada user admin! Jalankan: ./rust-panel --setup");
    }

    let state = Arc::new(AppState::new());

    // Start built-in Pure Rust FTP Server (port 2121)
    ftp::spawn_ftp_server();

    let app = routes::build_router(state);

    println!("[OK] Rust Server Panel berjalan di http://{}", addr);
    let socket = tokio::net::TcpSocket::new_v4().expect("Gagal membuat TCP socket");
    let _ = socket.set_reuseaddr(true);
    let _ = socket.set_nodelay(true);
    socket.bind(addr).expect("Gagal bind alamat server");
    // Larger listen backlog (1024) prevents TCP accept-queue saturation under high concurrency
    let listener = socket.listen(1024).expect("Gagal listen pada socket");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap();
}

fn run_setup_cli(args: &[String]) {
    use std::io::{self, Write};
    let mut username = String::from("admin");
    let mut password = String::new();
    let mut enable_totp = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--username" if i + 1 < args.len() => {
                username = args[i + 1].clone();
                i += 1;
            }
            "--password" if i + 1 < args.len() => {
                password = args[i + 1].clone();
                i += 1;
            }
            "--enable-totp" => enable_totp = true,
            _ => {}
        }
        i += 1;
    }

    if password.is_empty() {
        print!("Username admin [admin]: ");
        let _ = io::stdout().flush();
        let mut u = String::new();
        let _ = io::stdin().read_line(&mut u);
        if !u.trim().is_empty() {
            username = u.trim().to_string();
        }
        loop {
            print!("Password admin (min 8 karakter): ");
            let _ = io::stdout().flush();
            let mut p = String::new();
            let _ = io::stdin().read_line(&mut p);
            let p = p.trim().to_string();
            if p.len() < 8 {
                println!("Minimal 8 karakter!");
                continue;
            }
            password = p;
            break;
        }
    }

    let mut totp_secret = String::new();
    if enable_totp {
        totp_secret = generate_totp_secret();
        println!("[2FA TOTP] Secret Base32: {}", totp_secret);
    }

    let mut users = load_users();
    users.insert(
        username.clone(),
        UserRecord {
            password_hash: hash_password(&password),
            totp_secret,
            recovery_codes: Vec::new(),
            last_totp_step: 0,
        },
    );
    save_users(&users).expect("Gagal menyimpan users.json");
    audit_log("setup_admin", &username, "local", "Admin configured");
    println!("[OK] User admin '{}' tersimpan.", username);
}
