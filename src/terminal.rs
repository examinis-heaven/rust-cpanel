use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, RawFd};
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

use crate::security::now_secs;

pub struct PtySession {
    pub id: String,
    pub name: Mutex<String>,
    pub created_at: u64,
    pid: libc::pid_t,
    master_fd: RawFd,
    tx: broadcast::Sender<Vec<u8>>,
    history: Mutex<VecDeque<Vec<u8>>>,
    closed: Mutex<bool>,
}

impl PtySession {
    pub fn spawn(id: String, name: String) -> Result<Arc<Self>, String> {
        let mut master: RawFd = -1;
        let pid = unsafe {
            libc::forkpty(
                &mut master,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if pid < 0 {
            return Err("Gagal membuat PTY (forkpty)".into());
        }
        if pid == 0 {
            // Child process
            let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
            let _ = std::env::set_current_dir(&home);
            unsafe {
                std::env::set_var("TERM", "xterm-256color");
                std::env::set_var("COLORTERM", "truecolor");
                std::env::set_var("LANG", "C.UTF-8");
            }
            let shell = if std::path::Path::new("/bin/bash").exists() {
                "/bin/bash"
            } else {
                "/bin/sh"
            };
            let c_shell = CString::new(shell).unwrap();
            let c_arg0 = CString::new(shell).unwrap();
            let c_arg1 = CString::new("-l").unwrap();
            let argv = [c_shell.as_ptr(), c_arg1.as_ptr(), std::ptr::null()];
            unsafe {
                libc::execvp(c_arg0.as_ptr(), argv.as_ptr());
                libc::_exit(127);
            }
        }

        let (tx, _) = broadcast::channel::<Vec<u8>>(256);
        let sess = Arc::new(Self {
            id,
            name: Mutex::new(name),
            created_at: now_secs(),
            pid,
            master_fd: master,
            tx,
            history: Mutex::new(VecDeque::with_capacity(300)),
            closed: Mutex::new(false),
        });

        let reader_sess = Arc::clone(&sess);
        std::thread::spawn(move || {
            let mut file = unsafe { std::fs::File::from_raw_fd(reader_sess.master_fd) };
            let mut buf = [0u8; 4096];
            loop {
                match file.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let chunk = buf[..n].to_vec();
                        {
                            let mut hist = reader_sess.history.lock().unwrap();
                            if hist.len() >= 300 {
                                hist.pop_front();
                            }
                            hist.push_back(chunk.clone());
                        }
                        let _ = reader_sess.tx.send(chunk);
                    }
                }
            }
            *reader_sess.closed.lock().unwrap() = true;
            std::mem::forget(file);
        });

        Ok(sess)
    }

    pub fn write_bytes(&self, data: &[u8]) {
        if *self.closed.lock().unwrap() {
            return;
        }
        let mut f = unsafe { std::fs::File::from_raw_fd(self.master_fd) };
        let _ = f.write_all(data);
        std::mem::forget(f);
    }

    pub fn resize(&self, rows: u16, cols: u16) {
        if *self.closed.lock().unwrap() {
            return;
        }
        let ws = libc::winsize {
            ws_row: rows.max(5),
            ws_col: cols.max(10),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        unsafe {
            libc::ioctl(self.master_fd, libc::TIOCSWINSZ, &ws);
        }
    }

    pub fn subscribe(&self) -> (Vec<u8>, broadcast::Receiver<Vec<u8>>) {
        let hist = self.history.lock().unwrap();
        let mut flat = Vec::new();
        for c in hist.iter() {
            flat.extend_from_slice(c);
        }
        (flat, self.tx.subscribe())
    }

    pub fn is_closed(&self) -> bool {
        *self.closed.lock().unwrap()
    }

    pub fn close(&self) {
        *self.closed.lock().unwrap() = true;
        unsafe {
            libc::close(self.master_fd);
            libc::kill(self.pid, libc::SIGTERM);
        }
    }
}

pub struct TerminalManager {
    sessions: Mutex<HashMap<String, Arc<PtySession>>>,
}

impl TerminalManager {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn list(&self) -> Vec<serde_json::Value> {
        let mut map = self.sessions.lock().unwrap();
        map.retain(|_, s| !s.is_closed());
        map.values()
            .map(|s| {
                serde_json::json!({
                    "id": s.id,
                    "name": s.name.lock().unwrap().clone(),
                    "created_at": s.created_at,
                })
            })
            .collect()
    }

    pub fn create(&self, name: Option<String>) -> Result<Arc<PtySession>, String> {
        let mut map = self.sessions.lock().unwrap();
        let id = format!("{:08x}", rand::random::<u32>());
        let label = name.unwrap_or_else(|| format!("Terminal {}", map.len() + 1));
        let sess = PtySession::spawn(id.clone(), label)?;
        map.insert(id, Arc::clone(&sess));
        Ok(sess)
    }

    pub fn get(&self, id: &str) -> Option<Arc<PtySession>> {
        let mut map = self.sessions.lock().unwrap();
        if let Some(s) = map.get(id) {
            if s.is_closed() {
                map.remove(id);
                return None;
            }
            return Some(Arc::clone(s));
        }
        None
    }

    pub fn rename(&self, id: &str, name: &str) -> bool {
        let map = self.sessions.lock().unwrap();
        if let Some(s) = map.get(id) {
            *s.name.lock().unwrap() = name.chars().take(40).collect();
            return true;
        }
        false
    }

    pub fn close(&self, id: &str) -> bool {
        let sess = self.sessions.lock().unwrap().remove(id);
        if let Some(s) = sess {
            s.close();
            return true;
        }
        false
    }
}
