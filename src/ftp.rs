use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::config::data_dir;
use crate::security::{hash_password, now_secs, verify_password};

pub const FTP_PORT: u16 = 2121;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FtpAccount {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub home_dir: String,
    pub created_at: u64,
}

fn ftp_db_path() -> PathBuf {
    data_dir().join("ftp_accounts.json")
}

pub fn list_accounts() -> Vec<FtpAccount> {
    fs::read_to_string(ftp_db_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_accounts(list: &[FtpAccount]) -> Result<(), String> {
    fs::create_dir_all(data_dir()).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(list).map_err(|e| e.to_string())?;
    fs::write(ftp_db_path(), json).map_err(|e| e.to_string())
}

pub fn create_account(username: &str, password: &str, home_dir: &str) -> Result<FtpAccount, String> {
    let user: String = username
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
        .collect();
    if user.len() < 2 {
        return Err("Username minimal 2 karakter (huruf/angka/_/-)".into());
    }
    if password.len() < 4 {
        return Err("Password minimal 4 karakter".into());
    }
    let home = if home_dir.trim().is_empty() {
        "/var/www".to_string()
    } else {
        home_dir.trim().to_string()
    };
    fs::create_dir_all(&home).map_err(|e| format!("Gagal membuat direktori {}: {}", home, e))?;

    let mut accounts = list_accounts();
    if accounts.iter().any(|a| a.username == user) {
        return Err(format!("Username FTP '{}' sudah ada", user));
    }
    let acc = FtpAccount {
        id: format!("ftp_{}", now_secs()),
        username: user,
        password_hash: hash_password(password),
        home_dir: home,
        created_at: now_secs(),
    };
    accounts.push(acc.clone());
    save_accounts(&accounts)?;
    Ok(acc)
}

pub fn delete_account(id: &str) -> Result<(), String> {
    let mut accounts = list_accounts();
    accounts.retain(|a| a.id != id);
    save_accounts(&accounts)
}

fn authenticate(username: &str, password: &str) -> Option<FtpAccount> {
    let accounts = list_accounts();
    accounts
        .into_iter()
        .find(|a| a.username == username && verify_password(password, &a.password_hash))
}

/// Resolve a virtual FTP path safely inside `home_root` (virtual chroot without Linux chroot syscall).
fn resolve_virtual(home_root: &Path, cwd_virt: &str, arg: &str) -> (String, PathBuf) {
    let combined = if arg.starts_with('/') {
        arg.to_string()
    } else if arg.is_empty() {
        cwd_virt.to_string()
    } else if cwd_virt == "/" {
        format!("/{}", arg)
    } else {
        format!("{}/{}", cwd_virt.trim_end_matches('/'), arg)
    };

    let mut stack: Vec<String> = Vec::new();
    for comp in Path::new(&combined).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(seg) => {
                stack.push(seg.to_string_lossy().into_owned());
            }
            _ => {}
        }
    }
    let virt = if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    };
    let mut real = home_root.to_path_buf();
    for seg in &stack {
        real.push(seg);
    }
    (virt, real)
}

pub fn spawn_ftp_server() {
    tokio::spawn(async move {
        let bind_addr = format!("0.0.0.0:{}", FTP_PORT);
        let listener = match TcpListener::bind(&bind_addr).await {
            Ok(l) => {
                println!("[OK] Pure Rust FTP Server berjalan di ftp://{}", bind_addr);
                l
            }
            Err(e) => {
                eprintln!("[WARN] Gagal memulai Pure Rust FTP Server di {}: {}", bind_addr, e);
                return;
            }
        };
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    tokio::spawn(async move {
                        let _ = handle_client(stream, peer).await;
                    });
                }
                Err(_) => break,
            }
        }
    });
}

async fn send_reply(w: &mut tokio::net::tcp::OwnedWriteHalf, code: u16, msg: &str) -> std::io::Result<()> {
    w.write_all(format!("{} {}\r\n", code, msg).as_bytes()).await
}

async fn handle_client(stream: TcpStream, _peer: SocketAddr) -> std::io::Result<()> {
    let local_ip = stream.local_addr().map(|a| a.ip()).unwrap_or(IpAddr::from([127, 0, 0, 1]));
    let (r_half, mut w) = stream.into_split();
    let mut reader = BufReader::new(r_half);

    send_reply(&mut w, 220, "Rust cPanel Pure-Rust FTP Server ready").await?;

    let mut pending_user: Option<String> = None;
    let mut account: Option<FtpAccount> = None;
    let mut cwd_virt = String::from("/");
    let mut pasv_listener: Option<TcpListener> = None;
    let mut rename_from: Option<PathBuf> = None;
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            continue;
        }
        let (cmd_raw, arg) = match trimmed.split_once(' ') {
            Some((c, a)) => (c, a.trim()),
            None => (trimmed, ""),
        };
        let cmd = cmd_raw.to_ascii_uppercase();

        match cmd.as_str() {
            "USER" => {
                pending_user = Some(arg.to_string());
                account = None;
                send_reply(&mut w, 331, "Password required").await?;
            }
            "PASS" => {
                let u = pending_user.clone().unwrap_or_default();
                if let Some(acc) = authenticate(&u, arg) {
                    let _ = fs::create_dir_all(&acc.home_dir);
                    cwd_virt = "/".to_string();
                    account = Some(acc);
                    send_reply(&mut w, 230, "Login successful").await?;
                } else {
                    send_reply(&mut w, 530, "Login incorrect").await?;
                }
            }
            "SYST" => send_reply(&mut w, 215, "UNIX Type: L8").await?,
            "FEAT" => {
                w.write_all(b"211-Features:\r\n UTF8\r\n PASV\r\n EPSV\r\n SIZE\r\n211 End\r\n").await?;
            }
            "OPTS" => send_reply(&mut w, 200, "OK").await?,
            "NOOP" => send_reply(&mut w, 200, "NOOP ok").await?,
            "TYPE" => send_reply(&mut w, 200, "Type set").await?,
            "QUIT" => {
                send_reply(&mut w, 221, "Goodbye").await?;
                break;
            }
            _ => {
                let Some(ref acc) = account else {
                    send_reply(&mut w, 530, "Please login with USER and PASS").await?;
                    continue;
                };
                let home = Path::new(&acc.home_dir);

                match cmd.as_str() {
                    "PWD" | "XPWD" => {
                        send_reply(&mut w, 257, &format!("\"{}\" is current directory", cwd_virt)).await?;
                    }
                    "CWD" => {
                        let (nv, real) = resolve_virtual(home, &cwd_virt, arg);
                        if real.is_dir() {
                            cwd_virt = nv;
                            send_reply(&mut w, 250, "Directory successfully changed").await?;
                        } else {
                            send_reply(&mut w, 550, "Failed to change directory").await?;
                        }
                    }
                    "CDUP" => {
                        let (nv, _) = resolve_virtual(home, &cwd_virt, "..");
                        cwd_virt = nv;
                        send_reply(&mut w, 250, "Directory successfully changed").await?;
                    }
                    "PASV" => {
                        match TcpListener::bind("0.0.0.0:0").await {
                            Ok(dl) => {
                                let port = dl.local_addr()?.port();
                                let p1 = port / 256;
                                let p2 = port % 256;
                                let octets = match local_ip {
                                    IpAddr::V4(v4) => v4.octets(),
                                    IpAddr::V6(_) => [127, 0, 0, 1],
                                };
                                pasv_listener = Some(dl);
                                send_reply(
                                    &mut w,
                                    227,
                                    &format!("Entering Passive Mode ({},{},{},{},{},{})", octets[0], octets[1], octets[2], octets[3], p1, p2),
                                ).await?;
                            }
                            Err(_) => send_reply(&mut w, 425, "Cannot open passive connection").await?,
                        }
                    }
                    "EPSV" => {
                        match TcpListener::bind("0.0.0.0:0").await {
                            Ok(dl) => {
                                let port = dl.local_addr()?.port();
                                pasv_listener = Some(dl);
                                send_reply(&mut w, 229, &format!("Entering Extended Passive Mode (|||{}|)", port)).await?;
                            }
                            Err(_) => send_reply(&mut w, 425, "Cannot open passive connection").await?,
                        }
                    }
                    "LIST" | "NLST" => {
                        let Some(dl) = pasv_listener.take() else {
                            send_reply(&mut w, 425, "Use PASV or EPSV first").await?;
                            continue;
                        };
                        let clean_arg = arg.split_whitespace().find(|s| !s.starts_with('-')).unwrap_or("");
                        let (_, real) = resolve_virtual(home, &cwd_virt, clean_arg);
                        send_reply(&mut w, 150, "Here comes the directory listing").await?;
                        if let Ok((mut ds, _)) = dl.accept().await {
                            let mut out = String::new();
                            if let Ok(rd) = fs::read_dir(&real) {
                                for entry in rd.flatten() {
                                    let name = entry.file_name().to_string_lossy().into_owned();
                                    if cmd == "NLST" {
                                        out.push_str(&format!("{}\r\n", name));
                                    } else {
                                        let meta = entry.metadata().ok();
                                        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                                        let size = if is_dir { 4096 } else { meta.as_ref().map(|m| m.len()).unwrap_or(0) };
                                        let perm = if is_dir { "drwxr-xr-x" } else { "-rw-r--r--" };
                                        out.push_str(&format!("{} 1 ftp ftp {:>10} Jan 01 00:00 {}\r\n", perm, size, name));
                                    }
                                }
                            }
                            let _ = ds.write_all(out.as_bytes()).await;
                            let _ = ds.shutdown().await;
                        }
                        send_reply(&mut w, 226, "Directory send OK").await?;
                    }
                    "SIZE" => {
                        let (_, real) = resolve_virtual(home, &cwd_virt, arg);
                        match fs::metadata(&real) {
                            Ok(m) if m.is_file() => send_reply(&mut w, 213, &m.len().to_string()).await?,
                            _ => send_reply(&mut w, 550, "Could not get file size").await?,
                        }
                    }
                    "RETR" => {
                        let Some(dl) = pasv_listener.take() else {
                            send_reply(&mut w, 425, "Use PASV or EPSV first").await?;
                            continue;
                        };
                        let (_, real) = resolve_virtual(home, &cwd_virt, arg);
                        match tokio::fs::read(&real).await {
                            Ok(bytes) => {
                                send_reply(&mut w, 150, "Opening data connection").await?;
                                if let Ok((mut ds, _)) = dl.accept().await {
                                    let _ = ds.write_all(&bytes).await;
                                    let _ = ds.shutdown().await;
                                }
                                send_reply(&mut w, 226, "Transfer complete").await?;
                            }
                            Err(_) => send_reply(&mut w, 550, "Failed to open file").await?,
                        }
                    }
                    "STOR" => {
                        let Some(dl) = pasv_listener.take() else {
                            send_reply(&mut w, 425, "Use PASV or EPSV first").await?;
                            continue;
                        };
                        let (_, real) = resolve_virtual(home, &cwd_virt, arg);
                        if let Some(parent) = real.parent() {
                            let _ = tokio::fs::create_dir_all(parent).await;
                        }
                        send_reply(&mut w, 150, "Ok to send data").await?;
                        if let Ok((mut ds, _)) = dl.accept().await {
                            let mut buf = Vec::new();
                            if ds.read_to_end(&mut buf).await.is_ok() && tokio::fs::write(&real, &buf).await.is_ok() {
                                send_reply(&mut w, 226, "Transfer complete").await?;
                            } else {
                                send_reply(&mut w, 550, "Failed to write file").await?;
                            }
                        } else {
                            send_reply(&mut w, 425, "Data connection failed").await?;
                        }
                    }
                    "DELE" => {
                        let (_, real) = resolve_virtual(home, &cwd_virt, arg);
                        match tokio::fs::remove_file(&real).await {
                            Ok(_) => send_reply(&mut w, 250, "Delete operation successful").await?,
                            Err(_) => send_reply(&mut w, 550, "Delete failed").await?,
                        }
                    }
                    "MKD" | "XMKD" => {
                        let (nv, real) = resolve_virtual(home, &cwd_virt, arg);
                        match tokio::fs::create_dir_all(&real).await {
                            Ok(_) => send_reply(&mut w, 257, &format!("\"{}\" created", nv)).await?,
                            Err(_) => send_reply(&mut w, 550, "Create directory failed").await?,
                        }
                    }
                    "RMD" | "XRMD" => {
                        let (_, real) = resolve_virtual(home, &cwd_virt, arg);
                        match tokio::fs::remove_dir_all(&real).await {
                            Ok(_) => send_reply(&mut w, 250, "Remove directory successful").await?,
                            Err(_) => send_reply(&mut w, 550, "Remove directory failed").await?,
                        }
                    }
                    "RNFR" => {
                        let (_, real) = resolve_virtual(home, &cwd_virt, arg);
                        if real.exists() {
                            rename_from = Some(real);
                            send_reply(&mut w, 350, "Ready for RNTO").await?;
                        } else {
                            send_reply(&mut w, 550, "Source not found").await?;
                        }
                    }
                    "RNTO" => {
                        if let Some(src) = rename_from.take() {
                            let (_, dst) = resolve_virtual(home, &cwd_virt, arg);
                            match tokio::fs::rename(&src, &dst).await {
                                Ok(_) => send_reply(&mut w, 250, "Rename successful").await?,
                                Err(_) => send_reply(&mut w, 550, "Rename failed").await?,
                            }
                        } else {
                            send_reply(&mut w, 503, "RNFR required first").await?;
                        }
                    }
                    _ => send_reply(&mut w, 502, "Command not implemented").await?,
                }
            }
        }
    }
    Ok(())
}
