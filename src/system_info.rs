use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use sysinfo::{Disks, Networks, System};

use crate::config::ServiceConfig;

pub struct MetricsCollector {
    sys: Mutex<System>,
    nets: Mutex<Networks>,
    disks: Mutex<Disks>,
    last_net: Mutex<(f64, HashMap<String, (u64, u64)>)>,
    last_disk_io: Mutex<(f64, u64, u64)>,
}

impl MetricsCollector {
    pub fn new() -> Self {
        let mut sys = System::new_all();
        sys.refresh_cpu_all();
        let nets = Networks::new_with_refreshed_list();
        let disks = Disks::new_with_refreshed_list();
        Self {
            sys: Mutex::new(sys),
            nets: Mutex::new(nets),
            disks: Mutex::new(disks),
            last_net: Mutex::new((0.0, HashMap::new())),
            last_disk_io: Mutex::new((0.0, 0, 0)),
        }
    }

    pub fn overview(&self) -> serde_json::Value {
        let mut sys = self.sys.lock().unwrap();
        sys.refresh_memory();
        let mut disks = self.disks.lock().unwrap();
        disks.refresh_list();

        let (disk_total, disk_free) = disks
            .iter()
            .find(|d| d.mount_point() == Path::new("/"))
            .map(|d| (d.total_space(), d.available_space()))
            .filter(|(t, _)| *t > 0)
            .unwrap_or_else(|| statvfs_space("/"));

        let cpu_freq = sys
            .cpus()
            .first()
            .map(|c| format!("{} MHz", c.frequency()))
            .unwrap_or_else(|| "N/A".to_string());

        let cpu_model = sys
            .cpus()
            .first()
            .map(|c| c.brand().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| read_cpu_model_fallback());

        let uptime = System::uptime();
        let boot_time = System::boot_time();

        serde_json::json!({
            "os": System::long_os_version().unwrap_or_else(|| "Ubuntu Linux".into()),
            "kernel": System::kernel_version().unwrap_or_else(|| "N/A".into()),
            "arch": std::env::consts::ARCH,
            "hostname": System::host_name().unwrap_or_else(|| "localhost".into()),
            "uptime_seconds": uptime,
            "boot_time": boot_time,
            "cpu_model": cpu_model,
            "cpu_cores_logical": sys.cpus().len().max(1),
            "cpu_freq": cpu_freq,
            "ram_total": sys.total_memory(),
            "swap_total": sys.total_swap(),
            "disk_total": disk_total,
            "disk_free": disk_free,
            "proot_env": std::env::var("PROOT_TMP_DIR").is_ok() || std::env::var("PROOT_NO_SECCOMP").is_ok(),
            "runtimes": {
                "rustc": run_ver("rustc", &["--version"]),
                "cargo": run_ver("cargo", &["--version"]),
                "sqlite3": run_ver("sqlite3", &["--version"]),
                "python3": run_ver("python3", &["--version"]),
                "node": run_ver("node", &["--version"]),
                "nginx": run_ver("nginx", &["-v"]),
                "apache2": run_ver("apache2", &["-v"]),
                "php": run_ver("php", &["-v"]),
                "go": run_ver("go", &["version"]),
            }
        })
    }

    pub fn live_metrics(&self) -> serde_json::Value {
        let now = now_f64();
        let mut sys = self.sys.lock().unwrap();
        sys.refresh_cpu_all();
        sys.refresh_memory();

        let cpu_total = ((sys.global_cpu_usage() as f64) * 100.0).round() / 100.0;
        let cpu_per_core: Vec<f64> = sys
            .cpus()
            .iter()
            .map(|c| ((c.cpu_usage() as f64) * 100.0).round() / 100.0)
            .collect();
        let load = System::load_average();

        let ram_total = sys.total_memory();
        let ram_used = sys.used_memory();
        let ram_avail = sys.available_memory();
        let ram_pct = if ram_total > 0 {
            ((ram_used as f64 / ram_total as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };

        let swap_total = sys.total_swap();
        let swap_used = sys.used_swap();
        let swap_pct = if swap_total > 0 {
            ((swap_used as f64 / swap_total as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };

        let mut disks_guard = self.disks.lock().unwrap();
        disks_guard.refresh();
        let mut disks_json = Vec::new();
        for d in disks_guard.iter() {
            let tot = d.total_space();
            let avail = d.available_space();
            let used = tot.saturating_sub(avail);
            let pct = if tot > 0 {
                ((used as f64 / tot as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            disks_json.push(serde_json::json!({
                "device": d.name().to_string_lossy(),
                "mountpoint": d.mount_point().to_string_lossy(),
                "fstype": d.file_system().to_string_lossy(),
                "total": tot,
                "used": used,
                "free": avail,
                "percent": pct,
            }));
        }

        if !disks_json.iter().any(|d| d["mountpoint"] == "/") {
            let (tot, avail) = statvfs_space("/");
            if tot > 0 {
                let used = tot.saturating_sub(avail);
                let pct = ((used as f64 / tot as f64) * 1000.0).round() / 10.0;
                disks_json.insert(0, serde_json::json!({
                    "device": "rootfs",
                    "mountpoint": "/",
                    "fstype": "proot",
                    "total": tot,
                    "used": used,
                    "free": avail,
                    "percent": pct,
                }));
            }
        }

        // Disk I/O fallback from /proc/diskstats
        let disk_io = self.read_disk_io(now);

        // Network
        let mut nets = self.nets.lock().unwrap();
        nets.refresh();
        let mut last_net = self.last_net.lock().unwrap();
        let dt = now - last_net.0;
        let mut interfaces = Vec::new();
        let mut total_rx_bps: u64 = 0;
        let mut total_tx_bps: u64 = 0;

        for (name, data) in nets.iter() {
            if name == "lo" {
                continue;
            }
            let rx = data.total_received();
            let tx = data.total_transmitted();
            let (rx_bps, tx_bps) = if last_net.0 > 0.0 && dt > 0.2 {
                if let Some(&(prx, ptx)) = last_net.1.get(name) {
                    (
                        (rx.saturating_sub(prx) as f64 / dt) as u64,
                        (tx.saturating_sub(ptx) as f64 / dt) as u64,
                    )
                } else {
                    (0, 0)
                }
            } else {
                (0, 0)
            };
            total_rx_bps += rx_bps;
            total_tx_bps += tx_bps;
            last_net.1.insert(name.clone(), (rx, tx));
            interfaces.push(serde_json::json!({
                "name": name,
                "rx_bytes": rx,
                "tx_bytes": tx,
                "rx_bps": rx_bps,
                "tx_bps": tx_bps,
            }));
        }
        last_net.0 = now;

        serde_json::json!({
            "ts": now as u64,
            "cpu_total": cpu_total,
            "cpu_per_core": cpu_per_core,
            "load_avg": [
                (load.one * 100.0).round() / 100.0,
                (load.five * 100.0).round() / 100.0,
                (load.fifteen * 100.0).round() / 100.0,
            ],
            "ram": {
                "total": ram_total,
                "used": ram_used,
                "available": ram_avail,
                "percent": ram_pct,
            },
            "swap": {
                "total": swap_total,
                "used": swap_used,
                "free": swap_total.saturating_sub(swap_used),
                "percent": swap_pct,
            },
            "disks": disks_json,
            "disk_io": disk_io,
            "network": {
                "interfaces": interfaces,
                "rx_bps": total_rx_bps,
                "tx_bps": total_tx_bps,
            },
            "temperature": read_temperature(),
            "battery": read_battery(),
        })
    }

    fn read_disk_io(&self, now: f64) -> serde_json::Value {
        let Ok(txt) = fs::read_to_string("/proc/diskstats") else {
            return serde_json::json!({"available": false, "read_bps": 0, "write_bps": 0});
        };
        let mut r_sec = 0u64;
        let mut w_sec = 0u64;
        for line in txt.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 10 {
                let dev = parts[2];
                if dev.starts_with("mmcblk") || dev.starts_with("sd") || dev.starts_with("nvme") {
                    if !dev.chars().last().map(|c| c.is_ascii_digit()).unwrap_or(false) || dev.ends_with('0') {
                        r_sec += parts[5].parse::<u64>().unwrap_or(0);
                        w_sec += parts[9].parse::<u64>().unwrap_or(0);
                    }
                }
            }
        }
        let r_bytes = r_sec * 512;
        let w_bytes = w_sec * 512;
        let mut prev = self.last_disk_io.lock().unwrap();
        let dt = now - prev.0;
        let (rbps, wbps) = if prev.0 > 0.0 && dt > 0.2 {
            (
                (r_bytes.saturating_sub(prev.1) as f64 / dt) as u64,
                (w_bytes.saturating_sub(prev.2) as f64 / dt) as u64,
            )
        } else {
            (0, 0)
        };
        *prev = (now, r_bytes, w_bytes);
        serde_json::json!({"available": true, "read_bps": rbps, "write_bps": wbps})
    }

    pub fn list_processes(&self) -> Vec<serde_json::Value> {
        let mut sys = self.sys.lock().unwrap();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let total_mem = sys.total_memory().max(1) as f64;
        let num_cores = sys.cpus().len().max(1) as f64;
        let mut procs: Vec<serde_json::Value> = sys
            .processes()
            .iter()
            .map(|(pid, p)| {
                let mem_pct = ((p.memory() as f64 / total_mem) * 1000.0).round() / 10.0;
                let cpu_pct = (((p.cpu_usage() as f64) / num_cores).clamp(0.0, 100.0) * 10.0).round() / 10.0;
                let cmd: String = p
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join(" ");
                serde_json::json!({
                    "pid": pid.as_u32(),
                    "ppid": p.parent().map(|x| x.as_u32()).unwrap_or(0),
                    "name": p.name().to_string_lossy(),
                    "user": p.user_id().map(|u| u.to_string()).unwrap_or_else(|| "N/A".into()),
                    "cpu": cpu_pct,
                    "ram": mem_pct,
                    "status": format!("{:?}", p.status()),
                    "cmd": if cmd.is_empty() { p.name().to_string_lossy().into_owned() } else { cmd.chars().take(180).collect() },
                })
            })
            .collect();
        procs.sort_by(|a, b| {
            b["cpu"]
                .as_f64()
                .unwrap_or(0.0)
                .partial_cmp(&a["cpu"].as_f64().unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        procs
    }

    pub fn network_and_services(&self, services_cfg: &[ServiceConfig]) -> serde_json::Value {
        let mut sys = self.sys.lock().unwrap();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);

        let mut services = Vec::new();
        for svc in services_cfg {
            let needle = svc.process.to_lowercase();
            let pids: Vec<u32> = sys
                .processes()
                .iter()
                .filter(|(_, p)| !needle.is_empty() && p.name().to_string_lossy().to_lowercase().contains(&needle))
                .map(|(pid, _)| pid.as_u32())
                .collect();
            services.push(serde_json::json!({
                "id": svc.id,
                "name": svc.name,
                "process": svc.process,
                "running": !pids.is_empty(),
                "pids": pids,
            }));
        }

        let (listening, connections) = parse_ss_or_proc_net();
        serde_json::json!({
            "services": services,
            "listening": listening,
            "connections": connections,
        })
    }
}

fn parse_ss_or_proc_net() -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
    let mut listening = Vec::new();
    let mut connections = Vec::new();
    if let Ok(out) = Command::new("ss").args(["-tulnap"]).output() {
        let txt = String::from_utf8_lossy(&out.stdout);
        for line in txt.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 6 {
                let proto = cols[0].to_uppercase();
                let state = cols[1];
                let laddr = cols[4];
                let raddr = cols[5];
                let proc = if cols.len() > 6 { cols[6] } else { "N/A" };
                let row = serde_json::json!({
                    "proto": proto,
                    "status": state,
                    "laddr": laddr,
                    "raddr": raddr,
                    "process": proc,
                });
                if state == "LISTEN" {
                    listening.push(row);
                } else {
                    connections.push(row);
                }
            }
        }
    }
    (listening.into_iter().take(100).collect(), connections.into_iter().take(100).collect())
}

#[derive(Serialize)]
pub struct PkgItem {
    pub name: String,
    pub version: String,
}

pub fn list_packages(pkg_type: &str) -> Vec<PkgItem> {
    let mut items = Vec::new();
    match pkg_type {
        "apt" => {
            if let Ok(out) = Command::new("dpkg-query")
                .args(["-W", "-f=${Package}\t${Version}\n"])
                .output()
            {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    if let Some((n, v)) = line.split_once('\t') {
                        items.push(PkgItem { name: n.into(), version: v.into() });
                    }
                }
            }
        }
        "pip" => {
            if let Ok(out) = Command::new("python3")
                .args(["-m", "pip", "list", "--format=json"])
                .output()
            {
                if let Ok(arr) = serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout) {
                    for x in arr {
                        items.push(PkgItem {
                            name: x["name"].as_str().unwrap_or("").into(),
                            version: x["version"].as_str().unwrap_or("").into(),
                        });
                    }
                }
            }
        }
        "npm" => {
            if let Ok(out) = Command::new("npm")
                .args(["list", "-g", "--depth=0", "--json"])
                .output()
            {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                    if let Some(deps) = v["dependencies"].as_object() {
                        for (k, meta) in deps {
                            items.push(PkgItem {
                                name: k.clone(),
                                version: meta["version"].as_str().unwrap_or("").into(),
                            });
                        }
                    }
                }
            }
        }
        _ => {}
    }
    items.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    items
}

fn statvfs_space(path: &str) -> (u64, u64) {
    let Ok(c_path) = std::ffi::CString::new(path) else {
        return (0, 0);
    };
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc == 0 {
        let frsize = stat.f_frsize as u64;
        let total = (stat.f_blocks as u64).saturating_mul(frsize);
        let avail = (stat.f_bavail as u64).saturating_mul(frsize);
        (total, avail)
    } else {
        (0, 0)
    }
}

fn now_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn run_ver(bin: &str, args: &[&str]) -> String {
    match Command::new(bin).args(args).output() {
        Ok(out) => {
            let s = if !out.stdout.is_empty() {
                String::from_utf8_lossy(&out.stdout).into_owned()
            } else {
                String::from_utf8_lossy(&out.stderr).into_owned()
            };
            s.lines().next().unwrap_or("N/A").trim().chars().take(100).collect()
        }
        Err(_) => "N/A".into(),
    }
}

fn read_cpu_model_fallback() -> String {
    if let Ok(txt) = fs::read_to_string("/proc/cpuinfo") {
        for key in ["model name", "Hardware", "Processor"] {
            for line in txt.lines() {
                if line.to_lowercase().starts_with(&key.to_lowercase()) {
                    if let Some((_, val)) = line.split_once(':') {
                        let v = val.trim();
                        if !v.is_empty() {
                            return v.to_string();
                        }
                    }
                }
            }
        }
    }
    "ARM Processor".into()
}

fn read_temperature() -> String {
    if let Ok(entries) = fs::read_dir("/sys/class/thermal") {
        for entry in entries.flatten() {
            let p = entry.path().join("temp");
            if let Ok(raw) = fs::read_to_string(p) {
                if let Ok(val) = raw.trim().parse::<f64>() {
                    let c = if val > 200.0 { val / 1000.0 } else { val };
                    if c > 0.0 && c < 130.0 {
                        return format!("{:.1} °C", c);
                    }
                }
            }
        }
    }
    "N/A".into()
}

fn read_battery() -> serde_json::Value {
    if let Ok(entries) = fs::read_dir("/sys/class/power_supply") {
        for entry in entries.flatten() {
            let cap_p = entry.path().join("capacity");
            if let Ok(raw) = fs::read_to_string(cap_p) {
                if let Ok(cap) = raw.trim().parse::<i32>() {
                    let st = fs::read_to_string(entry.path().join("status"))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|_| "Unknown".into());
                    return serde_json::json!({
                        "percent": cap,
                        "status": st,
                    });
                }
            }
        }
    }
    serde_json::json!({"percent": null, "status": "N/A"})
}
