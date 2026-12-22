(() => {
  const state = {
    csrfToken: null, config: null, overview: null, metricsWs: null, logWs: null,
    cpuChart: null, ramChart: null, histLabels: [], histCpu: [], histRam: [], histSwap: [],
    procList: [], procTreeMode: false,
    currentPath: localStorage.getItem("cp_file_path") || "/root",
    pkgType: localStorage.getItem("cp_pkg_type") || "apt",
    pkgItems: [],
    termTabs: [], activeTermId: null, modCtrl: false, modAlt: false,
  };
  const $ = (id) => document.getElementById(id);
  const wsProto = () => (location.protocol === "https:" ? "wss:" : "ws:");

  function toast(msg) {
    const el = document.createElement("div");
    el.className = "toast"; el.textContent = msg;
    $("toast-container").appendChild(el);
    setTimeout(() => el.remove(), 3200);
  }
  function fmtBytes(b) {
    if (!b || b <= 0) return "0 B";
    const u = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.min(u.length - 1, Math.floor(Math.log(b) / Math.log(1024)));
    return (b / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1) + " " + u[i];
  }
  function fmtUptime(s) {
    return `${Math.floor(s/86400)}h ${Math.floor((s%86400)/3600)}j ${Math.floor((s%3600)/60)}m`;
  }
  async function api(url, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (state.csrfToken && ["POST", "PUT", "DELETE", "PATCH"].includes((opts.method || "GET").toUpperCase())) {
      headers["X-CSRF-Token"] = state.csrfToken;
    }
    const res = await fetch(url, Object.assign({ credentials: "same-origin" }, opts, { headers }));
    if (res.status === 401) { showLogin(); throw new Error("Sesi berakhir"); }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `Error ${res.status}`);
    return data;
  }
  function showModal(title, htmlBody, buttons) {
    $("modal-title").textContent = title;
    $("modal-body").innerHTML = htmlBody;
    const f = $("modal-footer"); f.innerHTML = "";
    buttons.forEach((b) => {
      const btn = document.createElement("button");
      btn.className = "btn " + (b.cls || ""); btn.textContent = b.label;
      btn.onclick = () => b.onClick && b.onClick();
      f.appendChild(btn);
    });
    $("modal-backdrop").classList.remove("hidden");
  }
  function closeModal() { $("modal-backdrop").classList.add("hidden"); }
  $("modal-close").onclick = closeModal;

  let pendingMfaChallenge = null;
  function resetLoginSteps() {
    pendingMfaChallenge = null;
    $("login-form")?.classList.remove("hidden");
    $("mfa-form")?.classList.add("hidden");
    $("login-error")?.classList.add("hidden");
    $("mfa-error")?.classList.add("hidden");
    if ($("mfa-code")) $("mfa-code").value = "";
  }
  function showLogin() {
    state.authenticated = false;
    resetLoginSteps();
    $("app-shell").classList.add("hidden");
    $("login-view").classList.remove("hidden");
    if (state.metricsWs) state.metricsWs.close();
  }
  async function checkAuth() {
    const st = await fetch("/api/auth/status", { credentials: "same-origin" }).then((r) => r.json());
    if (!st.configured) $("login-unconfigured").classList.remove("hidden");
    if (st.authenticated) {
      state.authenticated = true;
      state.csrfToken = st.csrf_token;
      $("sidebar-user").textContent = st.username;
      $("login-view").classList.add("hidden");
      $("app-shell").classList.remove("hidden");
      if (location.hash === "#login") history.replaceState(null, "", "#tools");
      await initApp();
    } else showLogin();
  }
  // Step 1: Username + Password ONLY
  $("login-form").onsubmit = async (e) => {
    e.preventDefault(); $("login-error").classList.add("hidden");
    if (state.authenticated) {
      $("login-view").classList.add("hidden"); $("app-shell").classList.remove("hidden");
      return;
    }
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: $("login-user").value.trim(), password: $("login-pass").value }),
      });
      const data = await res.json();
      if (res.status === 409 && data.already_authenticated) {
        return checkAuth();
      }
      if (!res.ok) throw new Error(data.detail || "Gagal masuk");

      // If account has 2FA enabled -> show Step 2 MFA prompt!
      if (data.mfa_required && data.challenge_token) {
        pendingMfaChallenge = data.challenge_token;
        $("mfa-user-label").textContent = data.username || $("login-user").value.trim();
        $("login-form").classList.add("hidden");
        $("mfa-form").classList.remove("hidden");
        $("mfa-code").value = "";
        $("mfa-code").focus();
        return;
      }

      // No 2FA -> straight to Dashboard!
      state.authenticated = true;
      state.csrfToken = data.csrf_token; $("sidebar-user").textContent = data.username;
      $("login-pass").value = "";
      $("login-view").classList.add("hidden"); $("app-shell").classList.remove("hidden");
      await initApp();
    } catch (err) { $("login-error").textContent = err.message; $("login-error").classList.remove("hidden"); }
  };
  // Step 2: 2FA TOTP / Recovery Code verification
  if ($("mfa-form")) {
    $("mfa-form").onsubmit = async (e) => {
      e.preventDefault(); $("mfa-error").classList.add("hidden");
      try {
        const res = await fetch("/api/auth/verify-2fa", {
          method: "POST", credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ challenge_token: pendingMfaChallenge, code: $("mfa-code").value.trim() }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || "Kode 2FA tidak valid");
        state.authenticated = true;
        state.csrfToken = data.csrf_token; $("sidebar-user").textContent = data.username;
        $("login-pass").value = ""; resetLoginSteps();
        $("login-view").classList.add("hidden"); $("app-shell").classList.remove("hidden");
        if (data.used_recovery) toast("Login berhasil menggunakan Recovery Code (1x pakai)");
        await initApp();
      } catch (err) { $("mfa-error").textContent = err.message; $("mfa-error").classList.remove("hidden"); }
    };
  }
  if ($("btn-mfa-back")) $("btn-mfa-back").onclick = () => { resetLoginSteps(); $("login-pass").focus(); };
  if ($("btn-toggle-pass")) {
    $("btn-toggle-pass").onclick = () => {
      const inp = $("login-pass");
      inp.type = inp.type === "password" ? "text" : "password";
    };
  }
  async function doLogout() { try { await api("/api/auth/logout", { method: "POST" }); } catch (_) {} location.reload(); }
  function confirmAction(title, msg, confirmLabel, onConfirm) {
    showModal(
      title,
      `<div class="tut-note" style="margin:0;color:#fecaca;background:rgba(239,68,68,0.1);border-color:rgba(239,68,68,0.35)">${msg}</div>`,
      [
        { label: "Batal", cls: "btn", onClick: closeModal },
        { label: confirmLabel || "Ya, Lanjutkan", cls: "btn danger", onClick: async () => { closeModal(); await onConfirm(); } },
      ]
    );
  }
  const safeLogout = () => confirmAction("Konfirmasi Keluar", "Anda akan keluar dari sesi <b>Rust cPanel</b> dan harus login kembali.", "Ya, Keluar", doLogout);
  $("btn-logout").onclick = safeLogout;
  if ($("btn-logout-mobile")) $("btn-logout-mobile").onclick = safeLogout;

  function switchTab(tab, updateHash = true) {
    if (tab === "files") { window.open("/filemanager", "_blank", "noopener"); return; }
    if (tab === "cpanel") tab = "domains";
    const validTabs = ["tools", "overview", "monitor", "processes", "terminal", "domains", "subdomains", "redirects", "dns", "gsc", "ftp", "php", "nodejs", "rustlang", "databases", "backups", "email", "security", "software", "diskusage", "errorpages", "packages", "network", "settings"];
    if (!validTabs.includes(tab)) tab = "tools";
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    document.querySelectorAll(".nav-btn[data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    const panel = $(`tab-${tab}`); if (panel) panel.classList.add("active");
    const titles = {
      tools: "Tools", overview: "Server Specs", monitor: "Monitoring Real-Time", processes: "Process Manager",
      terminal: "Terminal Full Access", files: "Online File Manager",
      domains: "Addon Domains", subdomains: "Sub Domains", redirects: "Redirects", dns: "Cloudflare DNS & Nginx", gsc: "Google Search Console",
      ftp: "FTP Accounts", php: "Alter PHP Config & php.ini", nodejs: "Node.js Manager", rustlang: "Rust Toolchain Manager",
      databases: "SQLite Databases", backups: "Backups & Restore",
      email: "Email & SMTP Relay", security: "Security & SSL", software: "Apps, Stack Installer & Cron",
      diskusage: "Disk Space Usage", errorpages: "Custom Error Pages",
      packages: "Package Manager", network: "Network & Logs", settings: "Account Settings",
    };
    $("topbar-title").textContent = titles[tab] || tab;
    $("btn-back-tools").classList.toggle("hidden", tab === "tools");
    $("main-content")?.classList.toggle("fm-full-mode", tab === "files");
    $("more-drawer").classList.add("hidden");
    localStorage.setItem("cp_tab", tab);
    if (updateHash && location.hash !== `#${tab}`) {
      history.replaceState(null, "", `#${tab}`);
    }
    if (tab === "processes") loadProcesses();
    if (["domains", "subdomains", "redirects", "dns", "databases", "backups", "email", "security", "software"].includes(tab)) loadCpanel();
    if (tab === "ftp") loadFtpAccounts();
    if (tab === "gsc") loadGscConfig();
    if (tab === "php") loadPhpInfo();
    if (tab === "nodejs") loadNodeInfo();
    if (tab === "rustlang") loadRustInfo();
    if (tab === "diskusage") loadDiskUsage();
    if (tab === "errorpages") loadErrorPage(state.errCode || "404");
    if (tab === "packages") loadPackages(state.pkgType);
    if (tab === "network") loadNetwork();
    if (tab === "settings") { loadSettings(); loadAudit(); loadAccountInfo(); }
    if (tab === "terminal") initTerminalTabIfEmpty();
  }
  window.switchTab = switchTab;
  window.addEventListener("hashchange", () => {
    const h = location.hash.replace(/^#/, "");
    if (h) switchTab(h, false);
  });
  document.querySelectorAll(".nav-btn[data-tab]").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  document.querySelectorAll(".tool-card[data-go]").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.go)));
  $("btn-back-tools").onclick = () => switchTab("tools");
  if ($("btn-notif")) $("btn-notif").onclick = () => switchTab("settings");
  if ($("btn-user-pill")) $("btn-user-pill").onclick = () => switchTab("settings");

  // Collapsible Left Sidebar (Ezyro << button)
  const mainSidebar = $("main-sidebar");
  const collapseBtn = $("btn-sidebar-collapse");
  if (mainSidebar && collapseBtn) {
    if (localStorage.getItem("cp_side_collapsed") === "1") {
      mainSidebar.classList.add("collapsed");
      collapseBtn.textContent = "»";
    }
    collapseBtn.onclick = () => {
      const col = mainSidebar.classList.toggle("collapsed");
      collapseBtn.textContent = col ? "»" : "«";
      localStorage.setItem("cp_side_collapsed", col ? "1" : "0");
    };
  }

  // Collapsible Tool Category Cards (Ezyro ^ chevron)
  document.querySelectorAll(".tool-group-hdr").forEach((hdr) => {
    hdr.onclick = () => hdr.closest(".tool-group")?.classList.toggle("collapsed");
  });

  // Global "/" shortcut to focus Search Tools when on Tools tab
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && $("tab-tools")?.classList.contains("active") && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) {
      e.preventDefault();
      $("tools-search")?.focus();
    }
  });
  $("tools-search").oninput = () => {
    const q = $("tools-search").value.toLowerCase().trim();
    document.querySelectorAll(".tool-group").forEach((grp) => {
      let visible = 0;
      grp.querySelectorAll(".tool-card").forEach((c) => {
        const show = !q || c.textContent.toLowerCase().includes(q) || (grp.dataset.group || "").toLowerCase().includes(q);
        c.classList.toggle("hidden", !show);
        if (show) visible++;
      });
      grp.classList.toggle("hidden", visible === 0);
    });
  };
  $("btn-more-menu").onclick = () => $("more-drawer").classList.remove("hidden");
  $("btn-close-more").onclick = () => $("more-drawer").classList.add("hidden");

  async function loadOverview() {
    const o = await api("/api/overview"); state.overview = o;
    $("overview-kpis").innerHTML = `
      <div class="card"><div class="kpi-sub">CPU</div><div class="kpi-val">${o.cpu_cores_logical} Core</div><div class="kpi-sub">${o.arch}</div></div>
      <div class="card"><div class="kpi-sub">Total RAM</div><div class="kpi-val">${fmtBytes(o.ram_total)}</div><div class="kpi-sub">Swap: ${fmtBytes(o.swap_total)}</div></div>
      <div class="card"><div class="kpi-sub">Disk (/)</div><div class="kpi-val">${fmtBytes(o.disk_free)}</div><div class="kpi-sub">Bebas dari ${fmtBytes(o.disk_total)}</div></div>
      <div class="card"><div class="kpi-sub">Uptime</div><div class="kpi-val">${fmtUptime(o.uptime_seconds)}</div><div class="kpi-sub">Backend: Rust Axum</div></div>
    `;
    const specs = [["OS / Distro", o.os], ["Kernel", o.kernel], ["Arsitektur", o.arch], ["Hostname", o.hostname], ["Model CPU", o.cpu_model], ["Frekuensi CPU", o.cpu_freq], ["Mode Proot", o.proot_env ? "Ya (PROOT)" : "Normal"]];
    $("overview-specs").innerHTML = specs.map(([k, v]) => `<div class="spec-row"><span>${k}</span><span>${v}</span></div>`).join("");
    $("overview-runtimes").innerHTML = Object.entries(o.runtimes || {}).map(([k, v]) => `<div class="spec-row"><span>${k}</span><span>${v}</span></div>`).join("");
    $("aside-general").innerHTML = [
      ["Current User", $("sidebar-user").textContent || "admin"],
      ["Server IP", location.hostname],
      ["Hostname", o.hostname],
      ["OS", o.os],
      ["Kernel", o.kernel],
      ["Arsitektur", o.arch],
      ["Uptime", fmtUptime(o.uptime_seconds)],
    ].map(([k, v]) => `<div class="spec-row"><span>${k}</span><span>${v}</span></div>`).join("");
  }
  $("btn-refresh-overview").onclick = loadOverview;
  $("btn-copy-spec").onclick = async () => {
    if (!state.overview) return; const o = state.overview;
    try { await navigator.clipboard.writeText(`OS: ${o.os} | Kernel: ${o.kernel} (${o.arch})\nCPU: ${o.cpu_model} (${o.cpu_cores_logical} core)\nRAM: ${fmtBytes(o.ram_total)}\nRuntimes: ${JSON.stringify(o.runtimes)}`); toast("Spesifikasi disalin"); } catch { toast("Gagal menyalin"); }
  };

  function initCharts() {
    if (typeof Chart === "undefined") return;
    const opts = { animation: false, responsive: true, maintainAspectRatio: false, scales: { y: { min: 0, max: 100 } }, plugins: { legend: { labels: { color: "#94a3b8" } } } };
    state.cpuChart = new Chart($("chart-cpu").getContext("2d"), { type: "line", data: { labels: state.histLabels, datasets: [{ label: "CPU %", data: state.histCpu, borderColor: "#38bdf8", tension: 0.2, pointRadius: 0 }] }, options: opts });
    state.ramChart = new Chart($("chart-ram").getContext("2d"), { type: "line", data: { labels: state.histLabels, datasets: [{ label: "RAM %", data: state.histRam, borderColor: "#22c55e", tension: 0.2, pointRadius: 0 }, { label: "Swap %", data: state.histSwap, borderColor: "#f59e0b", tension: 0.2, pointRadius: 0 }] }, options: opts });
  }
  function statusClass(v, w, c) { return v >= c ? "status-crit" : v >= w ? "status-warn" : "status-ok"; }
  function renderMetrics(m) {
    const th = (state.config && state.config.thresholds) || { cpu_warn: 75, cpu_crit: 90, ram_warn: 75, ram_crit: 90, disk_warn: 80, disk_crit: 92 };
    const batStr = m.battery && m.battery.percent !== null ? `${m.battery.percent}% (${m.battery.status})` : "N/A";
    $("monitor-cards").innerHTML = `
      <div class="card ${statusClass(m.cpu_total, th.cpu_warn, th.cpu_crit)}"><div class="kpi-sub">CPU Total</div><div class="kpi-val">${Number(m.cpu_total).toFixed(2)}%</div><div class="kpi-sub">Load: ${m.load_avg.join(", ")}</div></div>
      <div class="card ${statusClass(m.ram.percent, th.ram_warn, th.ram_crit)}"><div class="kpi-sub">RAM</div><div class="kpi-val">${m.ram.percent}%</div><div class="kpi-sub">${fmtBytes(m.ram.used)} / ${fmtBytes(m.ram.total)}</div></div>
      <div class="card"><div class="kpi-sub">Suhu</div><div class="kpi-val">${m.temperature}</div><div class="kpi-sub">Baterai: ${batStr}</div></div>
      <div class="card"><div class="kpi-sub">Net Speed</div><div class="kpi-val">↓ ${fmtBytes(m.network.rx_bps)}/s</div><div class="kpi-sub">↑ ${fmtBytes(m.network.tx_bps)}/s</div></div>
    `;
    const alerts = [];
    if (m.cpu_total >= th.cpu_warn) alerts.push(`CPU tinggi (${m.cpu_total}%)`);
    if (m.ram.percent >= th.ram_warn) alerts.push(`RAM tinggi (${m.ram.percent}%)`);
    const maxDisk = Math.max(0, ...(m.disks || []).map((d) => d.percent));
    if (maxDisk >= th.disk_warn) alerts.push(`Disk hampir penuh (${maxDisk}%)`);
    $("alert-badge").classList.toggle("hidden", alerts.length === 0);
    $("monitor-alerts").innerHTML = alerts.map((a) => `<div class="alert warn">⚠️ ${a}</div>`).join("");
    $("cpu-cores").innerHTML = (m.cpu_per_core || []).map((v, i) => `<div class="core-pill">C${i}: <b>${Number(v).toFixed(2)}%</b></div>`).join("");
    $("ram-detail").textContent = `Bebas: ${fmtBytes(m.ram.available)} | Swap: ${fmtBytes(m.swap.used)} / ${fmtBytes(m.swap.total)} (${m.swap.percent}%)`;
    const ioTxt = m.disk_io.available ? `I/O Read: ${fmtBytes(m.disk_io.read_bps)}/s | Write: ${fmtBytes(m.disk_io.write_bps)}/s` : "Disk I/O: N/A";
    $("disk-list").innerHTML = `<div class="muted small-text">${ioTxt}</div>` + (m.disks || []).map((d) => `<div class="spec-row"><span>${d.mountpoint} (${d.fstype})</span><span>${fmtBytes(d.used)} / ${fmtBytes(d.total)} (${d.percent}%)</span></div>`).join("");
    $("net-list").innerHTML = (m.network.interfaces || []).map((n) => `<div class="spec-row"><span><b>${n.name}</b></span><span>↓${fmtBytes(n.rx_bps)}/s ↑${fmtBytes(n.tx_bps)}/s</span></div>`).join("") || "<span class='muted'>Tidak ada interface</span>";
    const lbl = new Date(m.ts * 1000).toLocaleTimeString("id-ID", { hour12: false });
    state.histLabels.push(lbl); state.histCpu.push(m.cpu_total); state.histRam.push(m.ram.percent); state.histSwap.push(m.swap.percent);
    if (state.histLabels.length > 150) { state.histLabels.shift(); state.histCpu.shift(); state.histRam.shift(); state.histSwap.shift(); }
    if (state.cpuChart) state.cpuChart.update("none"); if (state.ramChart) state.ramChart.update("none");

    const rootDisk = (m.disks && m.disks[0]) || { used: 0, total: 0, percent: 0 };
    const mkBar = (label, txt, pct) => {
      const cls = pct >= 90 ? "crit" : pct >= 75 ? "warn" : "";
      return `<div class="stat-row"><div class="stat-row-top"><span>${label}</span><span>${txt}</span></div><div class="prog-track"><div class="prog-fill ${cls}" style="width:${Math.min(100, pct)}%"></div></div></div>`;
    };
    $("aside-stats").innerHTML =
      mkBar("Disk Usage", `${fmtBytes(rootDisk.used)} / ${fmtBytes(rootDisk.total)} (${rootDisk.percent}%)`, rootDisk.percent) +
      mkBar("CPU Usage", `${Number(m.cpu_total).toFixed(2)}%`, m.cpu_total) +
      mkBar("Memory Usage", `${fmtBytes(m.ram.used)} / ${fmtBytes(m.ram.total)} (${m.ram.percent}%)`, m.ram.percent) +
      mkBar("Swap Usage", `${fmtBytes(m.swap.used)} / ${fmtBytes(m.swap.total)} (${m.swap.percent}%)`, m.swap.percent) +
      `<div class="spec-row"><span>Load Average</span><span>${m.load_avg.join(", ")}</span></div>` +
      `<div class="spec-row"><span>Suhu / Baterai</span><span>${m.temperature} / ${batStr}</span></div>`;
  }
  function connectMetricsWs() {
    if (state.metricsWs) state.metricsWs.close();
    const ws = new WebSocket(`${wsProto()}//${location.host}/ws/metrics`); state.metricsWs = ws;
    ws.onopen = () => { $("ws-status").className = "dot online"; };
    ws.onclose = () => { $("ws-status").className = "dot offline"; setTimeout(() => { if (!$("app-shell").classList.contains("hidden")) connectMetricsWs(); }, 4000); };
    ws.onmessage = (ev) => { try { renderMetrics(JSON.parse(ev.data)); } catch (_) {} };
  }

  async function loadProcesses() { const d = await api("/api/processes"); state.procList = d.processes || []; renderProcesses(); }
  function renderProcesses() {
    const q = $("proc-search").value.toLowerCase(), sortBy = $("proc-sort").value;
    let list = state.procList.filter((p) => !q || p.name.toLowerCase().includes(q) || String(p.pid).includes(q) || p.cmd.toLowerCase().includes(q));
    if (state.procTreeMode) {
      const byPpid = {}; list.forEach((p) => { (byPpid[p.ppid] = byPpid[p.ppid] || []).push(p); });
      const ordered = [], seen = new Set();
      function walk(pid, d) { (byPpid[pid] || []).forEach((p) => { if (!seen.has(p.pid)) { seen.add(p.pid); ordered.push(Object.assign({}, p, { indent: d })); walk(p.pid, d + 1); } }); }
      walk(0, 0); list.forEach((p) => { if (!seen.has(p.pid)) ordered.push(Object.assign({}, p, { indent: 0 })); }); list = ordered;
    } else {
      list.sort((a, b) => sortBy === "name" ? a.name.localeCompare(b.name) : sortBy === "pid" ? a.pid - b.pid : b[sortBy] - a[sortBy]);
    }
    $("proc-tbody").innerHTML = list.slice(0, 200).map((p) => `<tr><td>${p.pid}</td><td title="${p.cmd.replace(/"/g,"&quot;")}">${p.indent ? "└─ ".padStart(p.indent*2+3," ") : ""}${p.name}</td><td>${p.user}</td><td>${Number(p.cpu || 0).toFixed(1)}%</td><td>${Number(p.ram || 0).toFixed(1)}%</td><td>${p.status}</td><td><button class="btn small" onclick="window.__killProc(${p.pid},'${p.name}',false)">Kill</button> <button class="btn danger small" onclick="window.__killProc(${p.pid},'${p.name}',true)">Force</button></td></tr>`).join("");
  }
  window.__killProc = (pid, name, force) => {
    showModal(force ? "Force Kill" : "Kill Proses", `<p>Yakin matikan <b>${name}</b> (PID ${pid})?</p>`, [
      { label: "Batal", onClick: closeModal },
      { label: "Ya, Matikan", cls: "danger", onClick: async () => { closeModal(); await api(`/api/processes/${pid}/kill`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ force }) }); toast(`PID ${pid} dihentikan`); loadProcesses(); } },
    ]);
  };
  $("proc-search").oninput = renderProcesses; $("proc-sort").onchange = renderProcesses; $("btn-proc-refresh").onclick = loadProcesses;
  $("btn-proc-tree").onclick = () => { state.procTreeMode = !state.procTreeMode; $("btn-proc-tree").classList.toggle("primary", state.procTreeMode); renderProcesses(); };

  // TERMINAL
  function renderQuickCmds() {
    const cmds = (state.config && state.config.quick_commands) || [];
    $("quick-cmds-bar").innerHTML = cmds.map((c, i) => `<button class="btn small" data-qidx="${i}">${c.name}</button>`).join("");
    $("quick-cmds-bar").querySelectorAll("button").forEach((b) => {
      b.onclick = () => {
        const t = state.termTabs.find((x) => x.id === state.activeTermId);
        if (t && t.ws.readyState === 1) { t.ws.send(cmds[Number(b.dataset.qidx)].cmd + "\r"); t.term.focus(); }
      };
    });
  }
  async function initTerminalTabIfEmpty() {
    if (state.termTabs.length === 0) {
      const ex = await api("/api/terminal/sessions");
      if (ex.sessions && ex.sessions.length > 0) { ex.sessions.forEach((s) => attachTerminalTab(s.id, s.name)); activateTermTab(ex.sessions[0].id); }
      else await createNewTermTab();
    } else {
      const t = state.termTabs.find((x) => x.id === state.activeTermId); if (t) { t.fit.fit(); sendResize(t); }
    }
  }
  async function createNewTermTab() { const r = await api("/api/terminal/sessions", { method: "POST" }); attachTerminalTab(r.id, r.name); activateTermTab(r.id); }
  function attachTerminalTab(id, name) {
    const term = new Terminal({ cursorBlink: true, scrollback: 2000, fontSize: Number($("term-font-size").value) || 13, theme: $("term-theme").value === "light" ? { background: "#fff", foreground: "#0f172a", cursor: "#0284c7" } : { background: "#000", foreground: "#f1f5f9", cursor: "#38bdf8" } });
    const fit = new FitAddon.FitAddon(); term.loadAddon(fit);
    const el = document.createElement("div"); el.style.width = "100%"; el.style.height = "100%"; el.classList.add("hidden");
    $("xterm-container").appendChild(el); term.open(el);
    const ws = new WebSocket(`${wsProto()}//${location.host}/ws/terminal/${id}`); ws.binaryType = "arraybuffer";
    const tabObj = { id, name, term, fit, el, ws };
    ws.onopen = () => { fit.fit(); sendResize(tabObj); };
    ws.onmessage = (ev) => term.write(ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data) : ev.data);
    term.onData((data) => {
      if (ws.readyState !== 1) return;
      let out = data;
      if (state.modCtrl && data.length === 1) { const c = data.toUpperCase().charCodeAt(0); if (c >= 64 && c <= 95) out = String.fromCharCode(c - 64); setMod("ctrl", false); }
      else if (state.modAlt) { out = "\x1b" + data; setMod("alt", false); }
      ws.send(out);
    });
    state.termTabs.push(tabObj); renderTermTabs();
  }
  function sendResize(t) { if (t.ws && t.ws.readyState === 1) t.ws.send(JSON.stringify({ type: "resize", rows: t.term.rows, cols: t.term.cols })); }
  function activateTermTab(id) {
    state.activeTermId = id;
    state.termTabs.forEach((t) => { const a = t.id === id; t.el.classList.toggle("hidden", !a); if (a) setTimeout(() => { t.fit.fit(); sendResize(t); t.term.focus(); }, 50); });
    renderTermTabs();
  }
  function renderTermTabs() {
    $("term-tabs").innerHTML = state.termTabs.map((t) => `<div class="term-tab ${t.id===state.activeTermId?"active":""}" onclick="window.__actTerm('${t.id}')"><span>${t.name}</span><span onclick="event.stopPropagation();window.__renTerm('${t.id}')">✏️</span><span onclick="event.stopPropagation();window.__clsTerm('${t.id}')">✕</span></div>`).join("");
  }
  window.__actTerm = activateTermTab;
  window.__renTerm = (id) => { const t = state.termTabs.find((x)=>x.id===id); const n = prompt("Nama tab:", t?.name); if (n) api(`/api/terminal/sessions/${id}`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: n }) }).then(()=>{ t.name=n; renderTermTabs(); }); };
  window.__clsTerm = async (id) => { const i = state.termTabs.findIndex((x)=>x.id===id); if (i===-1) return; const t = state.termTabs[i]; try { await api(`/api/terminal/sessions/${id}`, { method: "DELETE" }); } catch(_){} t.ws.close(); t.term.dispose(); t.el.remove(); state.termTabs.splice(i,1); if(state.termTabs.length) activateTermTab(state.termTabs[0].id); else renderTermTabs(); };
  $("btn-term-new").onclick = createNewTermTab;
  $("term-font-size").onchange = () => { const s = Number($("term-font-size").value); localStorage.setItem("cp_term_font", s); state.termTabs.forEach((t) => { t.term.options.fontSize = s; t.fit.fit(); sendResize(t); }); };
  $("term-theme").onchange = () => { const v = $("term-theme").value; localStorage.setItem("cp_term_theme", v); const th = v === "light" ? { background: "#fff", foreground: "#0f172a", cursor: "#0284c7" } : { background: "#000", foreground: "#f1f5f9", cursor: "#38bdf8" }; state.termTabs.forEach((t) => { t.term.options.theme = th; }); };
  function setMod(m, v) { if (m === "ctrl") state.modCtrl = v; if (m === "alt") state.modAlt = v; document.querySelectorAll(`.key-btn[data-mod="${m}"]`).forEach((b) => b.classList.toggle("sticky-active", v)); }
  document.querySelectorAll("#mobile-keys-bar .key-btn").forEach((b) => {
    b.onclick = () => {
      if (b.dataset.mod) { setMod(b.dataset.mod, b.dataset.mod === "ctrl" ? !state.modCtrl : !state.modAlt); return; }
      const t = state.termTabs.find((x) => x.id === state.activeTermId);
      if (t && t.ws.readyState === 1) { t.ws.send(b.dataset.key.replace(/\\t/g, "\t").replace(/\\x1b/g, "\x1b")); t.term.focus(); }
    };
  });
  window.addEventListener("resize", () => { const t = state.termTabs.find((x) => x.id === state.activeTermId); if (t && !$("tab-terminal").classList.contains("hidden")) { t.fit.fit(); sendResize(t); } });

  // FILES (delegated to static/js/filemanager.js)
  if (window.FM) {
    window.FM.init({ api, toast, fmtBytes, showModal, closeModal });
  }
  window.__instStack = async (stack) => { toast(`Menginstall ${stack}...`); try { const r = await api("/api/cpanel/stack/install", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ stack }) }); toast(r.output); loadCpanel(); } catch (e) { toast(e.message); } };
  $("btn-ipblock-save").onclick = async () => { const ips = $("ipblock-text").value.split("\n").map((s) => s.trim()).filter(Boolean); await api("/api/cpanel/security/ipblock", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ips }) }); toast("IP Blocklist disimpan"); };

  // cPanel ADMIN (Domains, SSL, SQLite, Apps, Backups, SMTP, Cloudflare, Nginx, SSH Keys, Cron)
  async function loadCpanel() {
    try {
      const dm = await api("/api/cpanel/domains");
      state.domainsCache = dm.domains || [];
      $("nginx-status").textContent = dm.nginx_installed ? "Nginx terdeteksi di /etc/nginx" : "Nginx belum terpasang (install 'nginx' di menu Paket)";
      if ($("sub-tunnel-hint")) {
        $("sub-tunnel-hint").textContent = dm.tunnel_target ? `Tunnel target: ${dm.tunnel_target}` : "";
      }
      const allDoms = (dm.domains || []).filter((s) => s.name !== "default");
      const subs = allDoms.filter((s) => s.is_subdomain);
      const mains = allDoms.filter((s) => !s.is_subdomain);

      // Populate base domain dropdown for Sub Domains
      if ($("sub-base")) {
        const bases = Array.from(new Set(["danuseptiadi.my.id", ...mains.map((m) => m.name)]));
        const cur = $("sub-base").value;
        $("sub-base").innerHTML = bases.map((b) => `<option value="${b}">.${b}</option>`).join("");
        if (bases.includes(cur)) $("sub-base").value = cur;
      }

      const renderDomRows = (arr, emptyMsg) => arr.length ? arr.map((s) => `<tr>
        <td><a href="https://${s.name}" target="_blank" rel="noopener" class="fm-file-link"><b>${s.name}</b> ↗</a></td>
        <td><a href="/filemanager?path=${encodeURIComponent(s.docroot)}" target="_blank" rel="noopener" class="fm-file-link"><code>${s.docroot}</code></a></td>
        <td><span class="badge">${s.mode === "proxy" ? `Proxy → ${s.proxy_target || "local"}` : "Static HTML"}</span></td>
        <td><span class="badge" style="color:${s.enabled ? "var(--ok)" : "var(--muted)"}">${s.enabled ? "Active" : "Disabled"}</span></td>
        <td>
          <div class="panel-actions" style="margin:0">
            <a class="btn small" href="https://${s.name}" target="_blank" rel="noopener">Open ↗</a>
            <button class="btn small" onclick="window.__refreshDns('${s.name}')">🔄 Refresh DNS</button>
            <a class="btn blue small" href="/filemanager?path=${encodeURIComponent(s.docroot)}" target="_blank" rel="noopener">File Manager</a>
            <button class="btn small" onclick="window.__editNginx('${s.name}')">Nginx</button>
            <button class="btn danger small" onclick="window.__delDom('${s.name}')">Delete</button>
          </div>
        </td>
      </tr>`).join("") : `<tr><td colspan="5" class="muted" style="text-align:center;padding:18px">${emptyMsg}</td></tr>`;

      if ($("sub-tbody")) $("sub-tbody").innerHTML = renderDomRows(subs, "Belum ada subdomain. Buat subdomain baru di atas!");
      if ($("dom-tbody")) $("dom-tbody").innerHTML = renderDomRows(mains, "Belum ada addon domain.");
      $("nginx-sites-list").innerHTML = (dm.domains || []).map((s) => `<button class="btn small" data-site="${s.name}">${s.enabled ? "✅" : "⏸️"} ${s.name}</button>`).join("");
      $("nginx-sites-list").querySelectorAll("button").forEach((b) => {
        b.onclick = () => { const site = dm.domains.find((x) => x.name === b.dataset.site); if (site) { $("nginx-site-name").value = site.name; $("nginx-site-content").value = site.content; $("nginx-site-enable").checked = site.enabled; } };
      });
      const ap = await api("/api/cpanel/apps");
      $("apps-list").innerHTML = (ap.apps || []).map((a) => `<div class="service-item"><div><b>${a.name}</b> <span class="badge">${a.running ? "Aktif PID " + a.pid : "Stop"} :${a.port}</span></div><div class="panel-actions" style="margin:0"><button class="btn small" onclick="window.__appAct('${a.id}','start')">Start</button><button class="btn small" onclick="window.__appAct('${a.id}','build')">Build</button><button class="btn danger small" onclick="window.__appAct('${a.id}','stop')">Stop</button><button class="btn danger small" onclick="window.__delApp('${a.id}')">✕</button></div></div>`).join("") || "<span class='muted small-text'>Belum ada Rust/Web app</span>";
      const bk = await api("/api/cpanel/backups");
      $("backups-list").innerHTML = (bk.backups || []).map((b) => `<div class="service-item"><span>${b.name} (${fmtBytes(b.size)})</span><div class="panel-actions" style="margin:0"><a class="btn small" href="/api/cpanel/backups/download?name=${encodeURIComponent(b.name)}">⬇</a><button class="btn danger small" onclick="window.__delBak('${b.name}')">✕</button></div></div>`).join("") || "<span class='muted small-text'>Belum ada backup</span>";
      const sm = await api("/api/cpanel/smtp");
      $("smtp-host").value = sm.host || ""; $("smtp-port").value = sm.port || 465; $("smtp-user").value = sm.username || ""; $("smtp-pass").value = sm.password || ""; $("smtp-from").value = sm.from || ""; $("smtp-to").value = sm.to || "";
      const cf = await api("/api/cpanel/cloudflare/config");
      $("cf-token").value = cf.api_token || ""; $("cf-zone").value = cf.zone_id || "";
      if ($("cf-account")) $("cf-account").value = cf.account_id || "";
      if ($("cf-tunnel")) $("cf-tunnel").value = cf.tunnel_id || "";
      const sk = await api("/api/cpanel/sshkeys"); $("ssh-keys-list").textContent = (sk.keys || []).join("\n") || "(belum ada key)";
      const cr = await api("/api/cpanel/cron"); $("cron-jobs-text").value = (cr.jobs || []).join("\n");
      const ipb = await api("/api/cpanel/security/ipblock"); $("ipblock-text").value = (ipb.ips || []).join("\n");
      const rds = await api("/api/cpanel/redirects");
      $("redirects-list").innerHTML = (rds.rules || []).map((r) => `<div class="service-item"><div><b>${r.code}</b> <code>${r.source_path}</code> → <span>${r.target_url}</span></div><button class="btn danger small" onclick="window.__delRed('${r.id}')">✕</button></div>`).join("") || "<span class='muted small-text'>Belum ada redirect</span>";
      const prv = await api("/api/cpanel/dir-privacy");
      $("priv-list").innerHTML = (prv.rules || []).map((r) => `<div class="service-item"><div><b>${r.path}</b> <span class="badge">${r.username}</span> <span class="muted small-text">${r.label}</span></div><button class="btn danger small" onclick="window.__delPriv('${r.id}')">✕</button></div>`).join("") || "<span class='muted small-text'>Belum ada direktori diproteksi</span>";
    } catch (e) { toast(e.message); }
  }
  window.__delRed = async (id) => { await api(`/api/cpanel/redirects/${id}`, { method: "DELETE" }); toast("Redirect dihapus"); loadCpanel(); };
  window.__refreshDns = async (dom) => {
    toast(`Purge & pre-warm DNS cache untuk ${dom}...`);
    try {
      const r = await api("/api/cpanel/domains/dns-refresh", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ domain: dom }) });
      toast(r.summary || `DNS ${dom} berhasil di-refresh`);
    } catch (e) { toast(e.message); }
  };
  window.__delPriv = async (id) => { await api(`/api/cpanel/dir-privacy/${id}`, { method: "DELETE" }); toast("Proteksi direktori dihapus"); loadCpanel(); };
  if ($("btn-red-add")) $("btn-red-add").onclick = async () => {
    try {
      await api("/api/cpanel/redirects", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ domain: "all", source_path: $("red-src").value.trim(), target_url: $("red-target").value.trim(), code: Number($("red-code").value) }) });
      $("red-src").value = ""; $("red-target").value = ""; toast("Redirect ditambahkan"); loadCpanel();
    } catch (e) { toast(e.message); }
  };
  if ($("btn-priv-add")) $("btn-priv-add").onclick = async () => {
    try {
      await api("/api/cpanel/dir-privacy", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ path: $("priv-path").value.trim(), label: $("priv-label").value.trim(), username: $("priv-user").value.trim(), password: $("priv-pass").value }) });
      $("priv-pass").value = ""; toast("Directory Privacy disimpan"); loadCpanel();
    } catch (e) { toast(e.message); }
  };

  // DISK SPACE USAGE (Pure Rust)
  async function loadDiskUsage(p) {
    const path = p || $("du-path")?.value.trim() || "/var/www";
    if ($("du-path")) $("du-path").value = path;
    try {
      const d = await api(`/api/cpanel/disk-usage?path=${encodeURIComponent(path)}`);
      $("du-summary").innerHTML = `Direktori: <code>${d.path}</code> — Total: <b>${fmtBytes(d.total)}</b> (${(d.items || []).length} item)`;
      const max = Math.max(1, d.total || 1);
      $("du-list").innerHTML = (d.items || []).map((it) => {
        const pct = Math.min(100, Math.round((it.size / max) * 100));
        const ep = it.path.replace(/'/g, "\\'");
        return `<div class="stat-row">
          <div class="stat-row-top">
            <span>${it.is_dir ? `<a href="/filemanager?path=${encodeURIComponent(it.path)}" target="_blank" rel="noopener" class="fm-file-link">${it.name}/</a>` : it.name}</span>
            <span><b>${fmtBytes(it.size)}</b> (${pct}%)</span>
          </div>
          <div class="prog-track"><div class="prog-fill ${pct > 80 ? "warn" : ""}" style="width:${Math.max(2, pct)}%"></div></div>
        </div>`;
      }).join("") || "<span class='muted small-text'>Direktori kosong</span>";
    } catch (e) { toast(e.message); }
  }
  if ($("btn-du-scan")) $("btn-du-scan").onclick = () => loadDiskUsage();
  document.querySelectorAll(".du-quick").forEach((b) => { b.onclick = () => loadDiskUsage(b.dataset.du); });

  // CUSTOM ERROR PAGES (Pure Rust)
  async function loadErrorPage(code) {
    state.errCode = code;
    document.querySelectorAll(".err-code-btn").forEach((b) => b.classList.toggle("primary", b.dataset.code === code));
    try {
      const r = await api(`/api/cpanel/error-pages?code=${encodeURIComponent(code)}`);
      $("err-page-meta").innerHTML = `File: <code>${r.path}</code> — Status: <b>${r.exists ? "Kustom aktif" : "Template bawaan (belum disimpan)"}</b>`;
      $("err-page-html").value = r.html || "";
    } catch (e) { toast(e.message); }
  }
  document.querySelectorAll(".err-code-btn").forEach((b) => { b.onclick = () => loadErrorPage(b.dataset.code); });
  if ($("btn-err-save")) $("btn-err-save").onclick = async () => {
    try {
      const r = await api("/api/cpanel/error-pages", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code: state.errCode || "404", html: $("err-page-html").value }) });
      toast(`Error page ${state.errCode || "404"} disimpan (${r.path})`);
      loadErrorPage(state.errCode || "404");
    } catch (e) { toast(e.message); }
  };

  // ACCOUNT SECURITY (Change Password & 2FA TOTP)
  // ---- RUNTIME MANAGERS: PHP / NODE.JS / RUST ----
  const isOn = (v) => ["on", "1", "true", "yes"].includes(String(v || "").toLowerCase());
  async function loadPhpInfo(ver) {
    try {
      const r = await api(`/api/cpanel/runtimes/php${ver ? "?version=" + encodeURIComponent(ver) : ""}`);
      $("php-cli-ver").textContent = r.cli_version || "Belum terpasang";
      $("php-ini-path").textContent = r.ini_path || "(Install PHP-FPM terlebih dahulu)";
      const vers = r.versions || [];
      $("php-ver-select").innerHTML = vers.length
        ? vers.map((v) => `<option value="${v}" ${v === r.selected_version ? "selected" : ""}>PHP ${v}</option>`).join("")
        : `<option value="">Belum ada PHP terpasang</option>`;
      const ini = r.ini || {};
      $("ini-opcache_enable").checked = ini["opcache.enable"] !== undefined ? isOn(ini["opcache.enable"]) : true;
      $("ini-log_errors").checked = ini.log_errors !== undefined ? isOn(ini.log_errors) : true;
      $("ini-expose_php").checked = isOn(ini.expose_php);
      $("ini-session_httponly").checked = ini["session.cookie_httponly"] !== undefined ? isOn(ini["session.cookie_httponly"]) : true;
      $("ini-display_errors").checked = isOn(ini.display_errors);
      $("ini-display_startup_errors").checked = isOn(ini.display_startup_errors);
      $("ini-file_uploads").checked = ini.file_uploads !== undefined ? isOn(ini.file_uploads) : true;
      $("ini-allow_url_fopen").checked = ini.allow_url_fopen !== undefined ? isOn(ini.allow_url_fopen) : true;
      $("ini-allow_url_include").checked = isOn(ini.allow_url_include);
      $("ini-short_open_tag").checked = isOn(ini.short_open_tag);
      $("ini-memory_limit").value = ini.memory_limit || "256M";
      $("ini-upload_max_filesize").value = ini.upload_max_filesize || "64M";
      $("ini-post_max_size").value = ini.post_max_size || "64M";
      $("ini-max_execution_time").value = ini.max_execution_time || "120";
      $("ini-max_input_vars").value = ini.max_input_vars || "5000";
      $("ini-date_timezone").value = ini["date.timezone"] || "Asia/Jakarta";
      $("php-mods-list").innerHTML = (r.modules || []).map((m) => `<span class="badge">${m}</span>`).join("") || "<span class='muted small-text'>Belum ada ekstensi PHP</span>";
      loadProjectRuntimes();
    } catch (e) { toast(e.message); }
  }
  if ($("php-ver-select")) $("php-ver-select").onchange = () => { if ($("php-ver-select").value) loadPhpInfo($("php-ver-select").value); };
  if ($("btn-php-modern-preset")) $("btn-php-modern-preset").onclick = () => runPhpAct("apply_modern_preset", $("php-ver-select").value);
  if ($("btn-php-ini-save")) $("btn-php-ini-save").onclick = async () => {
    try {
      const settings = {
        "opcache.enable": $("ini-opcache_enable").checked ? "1" : "0",
        log_errors: $("ini-log_errors").checked ? "On" : "Off",
        expose_php: $("ini-expose_php").checked ? "On" : "Off",
        "session.cookie_httponly": $("ini-session_httponly").checked ? "1" : "0",
        display_errors: $("ini-display_errors").checked ? "On" : "Off",
        display_startup_errors: $("ini-display_startup_errors").checked ? "On" : "Off",
        file_uploads: $("ini-file_uploads").checked ? "On" : "Off",
        allow_url_fopen: $("ini-allow_url_fopen").checked ? "On" : "Off",
        allow_url_include: $("ini-allow_url_include").checked ? "On" : "Off",
        short_open_tag: $("ini-short_open_tag").checked ? "On" : "Off",
        memory_limit: $("ini-memory_limit").value.trim(),
        upload_max_filesize: $("ini-upload_max_filesize").value.trim(),
        post_max_size: $("ini-post_max_size").value.trim(),
        max_execution_time: $("ini-max_execution_time").value.trim(),
        max_input_vars: $("ini-max_input_vars").value.trim(),
        "date.timezone": $("ini-date_timezone").value.trim(),
      };
      const r = await api("/api/cpanel/runtimes/php/ini", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ version: $("php-ver-select").value, settings }) });
      toast(`php.ini disimpan (${(r.updated || []).length} file)`);
    } catch (e) { toast(e.message); }
  };
  async function runPhpAct(action, target, enable = true) {
    toast(`Menjalankan PHP ${action}...`);
    try {
      const r = await api("/api/cpanel/runtimes/php/action", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action, target, enable }) });
      $("php-action-out").textContent = r.output || "OK"; $("php-action-out").classList.remove("hidden");
      toast("Selesai"); loadPhpInfo($("php-ver-select").value);
    } catch (e) { toast(e.message); }
  }
  if ($("btn-php-switch")) $("btn-php-switch").onclick = () => runPhpAct("switch_version", $("php-ver-select").value);
  if ($("btn-php-install")) $("btn-php-install").onclick = () => runPhpAct("install_php", "");
  if ($("btn-php-ext-inst")) $("btn-php-ext-inst").onclick = () => runPhpAct("install_ext", $("php-ext-name").value.trim());
  if ($("btn-php-ext-on")) $("btn-php-ext-on").onclick = () => runPhpAct("toggle_ext", $("php-ext-name").value.trim(), true);
  if ($("btn-php-ext-off")) $("btn-php-ext-off").onclick = () => runPhpAct("toggle_ext", $("php-ext-name").value.trim(), false);

  async function loadNodeInfo() {
    try {
      const r = await api("/api/cpanel/runtimes/node");
      $("node-ver").textContent = r.node_version || "Belum terpasang";
      $("npm-ver").textContent = r.npm_version || "N/A";
      $("pm2-ver").textContent = r.pm2_version || "Belum terpasang";
      $("pnpm-ver").textContent = r.pnpm_version || "Belum terpasang";
      const c = r.config || {};
      $("node-env").value = c.node_env || "production";
      $("node-loglevel").value = c.npm_loglevel || "warn";
      $("node-heap").value = c.max_old_space_mb || 512;
      $("node-threads").value = c.uv_threadpool_size || 4;
      $("node-tls").checked = c.tls_reject_unauthorized !== false;
      loadProjectRuntimes();
    } catch (e) { toast(e.message); }
  }
  if ($("btn-node-save")) $("btn-node-save").onclick = async () => {
    try {
      await api("/api/cpanel/runtimes/node", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ node_env: $("node-env").value, max_old_space_mb: Number($("node-heap").value), uv_threadpool_size: Number($("node-threads").value), tls_reject_unauthorized: $("node-tls").checked, npm_loglevel: $("node-loglevel").value }) });
      toast("Konfigurasi Node.js disimpan (/etc/profile.d/rustpanel_node.sh)");
    } catch (e) { toast(e.message); }
  };
  async function runNodeAct(action, target) {
    toast(`Menjalankan Node.js ${action}...`);
    try {
      const r = await api("/api/cpanel/runtimes/node/action", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action, target }) });
      $("node-action-out").textContent = r.output || "OK"; $("node-action-out").classList.remove("hidden");
      toast("Selesai"); loadNodeInfo();
    } catch (e) { toast(e.message); }
  }
  if ($("btn-node-install")) $("btn-node-install").onclick = () => runNodeAct("install_node", "");
  if ($("btn-node-nvm")) $("btn-node-nvm").onclick = () => runNodeAct("nvm_use", $("node-nvm-ver").value.trim());
  document.querySelectorAll(".node-glob-btn").forEach((b) => { b.onclick = () => runNodeAct("install_global", b.dataset.pkg); });

  async function loadRustInfo() {
    try {
      const r = await api("/api/cpanel/runtimes/rust");
      $("rust-rustc-ver").textContent = r.rustc_version || "Belum terpasang";
      $("rust-cargo-ver").textContent = r.cargo_version || "N/A";
      $("rust-toolchains").textContent = (r.toolchains || []).join(", ") || "-";
      $("rust-comps-list").textContent = "Terpasang: " + ((r.components || []).join(", ") || "-");
      const c = r.config || {};
      $("rust-log").value = c.rust_log || "info";
      $("rust-bt").value = c.rust_backtrace || "1";
      $("rust-jobs").value = c.cargo_build_jobs || 2;
      $("rust-inc").checked = c.cargo_incremental !== false;
      $("rust-off").checked = !!c.cargo_offline;
      loadProjectRuntimes();
    } catch (e) { toast(e.message); }
  }
  if ($("btn-rust-save")) $("btn-rust-save").onclick = async () => {
    try {
      await api("/api/cpanel/runtimes/rust", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ rust_log: $("rust-log").value, rust_backtrace: $("rust-bt").value, cargo_build_jobs: Number($("rust-jobs").value), cargo_incremental: $("rust-inc").checked, cargo_offline: $("rust-off").checked }) });
      toast("Konfigurasi Rust & Cargo disimpan (~/.cargo/config.toml)");
    } catch (e) { toast(e.message); }
  };
  async function runRustAct(action, target) {
    toast(`Menjalankan Rust ${action}...`);
    try {
      const r = await api("/api/cpanel/runtimes/rust/action", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action, target }) });
      $("rust-action-out").textContent = r.output || "OK"; $("rust-action-out").classList.remove("hidden");
      toast("Selesai"); loadRustInfo();
    } catch (e) { toast(e.message); }
  }
  if ($("btn-rust-update")) $("btn-rust-update").onclick = () => runRustAct("update", "");
  document.querySelectorAll(".rust-tc-btn").forEach((b) => { b.onclick = () => runRustAct("switch_toolchain", b.dataset.tc); });
  document.querySelectorAll(".rust-comp-btn").forEach((b) => { b.onclick = () => runRustAct("add_component", b.dataset.comp); });

  // PER-PROJECT RUNTIME SELECTOR (PHP / Node.js / Rust)
  async function loadProjectRuntimes() {
    try {
      const r = await api("/api/cpanel/runtimes/projects");
      const projs = r.projects || [];
      const phpVers = r.php_versions || [];
      const nodeVers = r.node_versions || [];
      const rustTcs = r.rust_toolchains || [];

      if ($("proj-paths-datalist")) {
        $("proj-paths-datalist").innerHTML = projs.map((p) => `<option value="${p.path}">${p.name}</option>`).join("");
      }
      if ($("proj-php-ver")) {
        $("proj-php-ver").innerHTML = `<option value="default">Default Server</option>` + phpVers.map((v) => `<option value="${v}">PHP ${v}</option>`).join("");
      }
      if ($("node-vers-datalist")) {
        $("node-vers-datalist").innerHTML = `<option value="default"></option>` + nodeVers.map((v) => `<option value="${v}"></option>`).join("");
      }
      if ($("rust-tcs-datalist")) {
        $("rust-tcs-datalist").innerHTML = `<option value="default"></option>` + rustTcs.map((v) => `<option value="${v}"></option>`).join("");
      }

      const renderRows = (tbodyId, field, pickFn) => {
        const tb = $(tbodyId);
        if (!tb) return;
        tb.innerHTML = projs.length ? projs.map((p) => {
          const val = p[field] || "Default Server";
          const escPath = p.path.replace(/'/g, "\\'");
          return `<tr>
            <td><b>${p.name}</b></td>
            <td><code>${p.path}</code></td>
            <td><span class="badge">${val}</span></td>
            <td>
              <button class="btn blue small" onclick="window.${pickFn}('${escPath}','${(p[field] || "").replace(/'/g, "\\'")}')">Ubah</button>
              <button class="btn danger small" onclick="window.__delProjRt('${escPath}')">✕</button>
            </td>
          </tr>`;
        }).join("") : `<tr><td colspan="4" class="muted" style="text-align:center;padding:12px">Belum ada project terdaftar. Masukkan path folder project di atas.</td></tr>`;
      };
      renderRows("proj-php-tbody", "php_version", "__pickProjPhp");
      renderRows("proj-node-tbody", "node_version", "__pickProjNode");
      renderRows("proj-rust-tbody", "rust_version", "__pickProjRust");
    } catch (_) {}
  }
  window.__pickProjPhp = (path, v) => { $("proj-php-path").value = path; $("proj-php-ver").value = v || "default"; };
  window.__pickProjNode = (path, v) => { $("proj-node-path").value = path; $("proj-node-ver").value = v || "default"; };
  window.__pickProjRust = (path, v) => { $("proj-rust-path").value = path; $("proj-rust-ver").value = v || "default"; };
  window.__delProjRt = async (path) => {
    await api("/api/cpanel/runtimes/projects/delete", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ path }) });
    toast("Project dihapus dari daftar"); loadProjectRuntimes();
  };
  async function saveProjRuntime(payload) {
    try {
      const r = await api("/api/cpanel/runtimes/projects", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
      toast(r.summary || "Versi project disimpan");
      loadProjectRuntimes();
    } catch (e) { toast(e.message); }
  }
  if ($("btn-proj-php-save")) $("btn-proj-php-save").onclick = () => saveProjRuntime({ path: $("proj-php-path").value.trim(), php_version: $("proj-php-ver").value });
  if ($("btn-proj-node-save")) $("btn-proj-node-save").onclick = () => saveProjRuntime({ path: $("proj-node-path").value.trim(), node_version: $("proj-node-ver").value.trim() || "default" });
  if ($("btn-proj-rust-save")) $("btn-proj-rust-save").onclick = () => saveProjRuntime({ path: $("proj-rust-path").value.trim(), rust_version: $("proj-rust-ver").value.trim() || "default" });

  async function loadFtpAccounts() {
    try {
      const r = await api("/api/cpanel/ftp");
      if ($("ftp-port-val")) $("ftp-port-val").textContent = r.port || 2121;
      const host = location.hostname || "192.168.1.22";
      if ($("ftp-host-lan") && /^\d+\./.test(host)) $("ftp-host-lan").textContent = host;
      const list = r.accounts || [];
      $("ftp-tbody").innerHTML = list.length ? list.map((a) => `<tr>
        <td><b>${a.username}</b></td>
        <td><a href="/filemanager?path=${encodeURIComponent(a.home_dir)}" target="_blank" rel="noopener" class="fm-file-link"><code>${a.home_dir}</code></a></td>
        <td><code>${$("ftp-host-lan")?.textContent || "192.168.1.22"}:${r.port || 2121}</code></td>
        <td>
          <div class="panel-actions" style="margin:0">
            <a class="btn blue small" href="/filemanager?path=${encodeURIComponent(a.home_dir)}" target="_blank" rel="noopener">File Manager</a>
            <button class="btn danger small" onclick="window.__delFtp('${a.id}','${a.username}')">Delete</button>
          </div>
        </td>
      </tr>`).join("") : `<tr><td colspan="4" class="muted" style="text-align:center;padding:18px">Belum ada akun FTP. Buat akun FTP di atas untuk deploy lewat FileZilla / WinSCP!</td></tr>`;
    } catch (e) { toast(e.message); }
  }
  window.__delFtp = async (id, u) => { if (!confirm(`Hapus akun FTP ${u}?`)) return; await api(`/api/cpanel/ftp/${id}`, { method: "DELETE" }); toast("Akun FTP dihapus"); loadFtpAccounts(); };
  if ($("btn-ftp-create")) $("btn-ftp-create").onclick = async () => {
    try {
      const r = await api("/api/cpanel/ftp", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: $("ftp-user").value.trim(), password: $("ftp-pass").value, home_dir: $("ftp-dir").value.trim() }) });
      $("ftp-user").value = ""; $("ftp-pass").value = "";
      toast(`Akun FTP '${r.username}' dibuat (${r.home_dir})`);
      loadFtpAccounts();
    } catch (e) { toast(e.message); }
  };

  async function loadAccountInfo() {
    try {
      const r = await api("/api/account/info");
      if ($("acc-2fa-status")) $("acc-2fa-status").textContent = r.totp_enabled ? "Aktif" : "Nonaktif";
      if ($("acc-rec-count")) $("acc-rec-count").textContent = r.totp_enabled ? `(${r.recovery_remaining ?? 0} recovery code tersisa)` : "";
    } catch (_) {}
    loadActiveSessions();
  }
  async function loadActiveSessions() {
    const el = $("active-sessions-list");
    if (!el) return;
    try {
      const r = await api("/api/account/sessions");
      const list = r.sessions || [];
      el.innerHTML = list.length ? list.map((s) => `<div class="service-item">
        <div>
          <b>${s.user_agent || "Device"}</b> ${s.current ? '<span class="badge" style="color:var(--ok)">Current Session</span>' : ""}
          <div class="muted small-text" style="margin:2px 0 0">IP: <code>${s.ip || "-"}</code> • Aktif: ${new Date((s.last_active || 0) * 1000).toLocaleString("id-ID")}</div>
        </div>
        ${s.current ? "" : `<button class="btn danger small" onclick="window.__revokeSess('${s.id}')">Revoke</button>`}
      </div>`).join("") : "<span class='muted small-text'>Tidak ada sesi aktif</span>";
    } catch (e) { el.textContent = e.message; }
  }
  window.__revokeSess = async (id) => {
    await api(`/api/account/sessions/${id}`, { method: "DELETE" });
    toast("Sesi perangkat dicabut");
    loadActiveSessions();
  };
  if ($("btn-revoke-others")) $("btn-revoke-others").onclick = async () => {
    const r = await api("/api/account/sessions/revoke-others", { method: "POST" });
    toast(`${r.revoked || 0} sesi perangkat lain berhasil di-logout`);
    loadActiveSessions();
  };
  if ($("btn-acc-pass")) $("btn-acc-pass").onclick = async () => {
    try {
      const r = await api("/api/account/password", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ current_password: $("acc-cur-pass").value, new_password: $("acc-new-pass").value }) });
      $("acc-cur-pass").value = ""; $("acc-new-pass").value = "";
      toast(`Password diubah (${r.revoked_others || 0} sesi lain di-logout)`);
      loadActiveSessions();
    } catch (e) { toast(e.message); }
  };
  if ($("btn-acc-2fa-on")) $("btn-acc-2fa-on").onclick = async () => {
    try {
      const r = await api("/api/account/2fa", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ enable: true }) });
      $("acc-2fa-status").textContent = "Aktif";
      if ($("acc-rec-count")) $("acc-rec-count").textContent = `(${(r.recovery_codes || []).length} recovery code tersisa)`;
      $("acc-2fa-secret").textContent = `Secret TOTP: ${r.secret}\nURI Authenticator:\n${r.otpauth_uri}\n\n8 ONE-TIME RECOVERY CODES (SIMPAN SEKARANG, HANYA MUNCUL SEKALI):\n${(r.recovery_codes || []).join("  ")}`;
      $("acc-2fa-secret").classList.remove("hidden");
      toast("2FA TOTP + 8 Recovery Codes diaktifkan!");
    } catch (e) { toast(e.message); }
  };
  if ($("btn-acc-2fa-off")) $("btn-acc-2fa-off").onclick = async () => {
    try {
      await api("/api/account/2fa", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ enable: false }) });
      $("acc-2fa-status").textContent = "Nonaktif";
      if ($("acc-rec-count")) $("acc-rec-count").textContent = "";
      $("acc-2fa-secret").classList.add("hidden");
      toast("2FA TOTP dinonaktifkan");
    } catch (e) { toast(e.message); }
  };
  window.__editNginx = (name) => {
    const site = (state.domainsCache || []).find((x) => x.name === name);
    switchTab("dns");
    if (site) {
      $("nginx-site-name").value = site.name;
      $("nginx-site-content").value = site.content;
      $("nginx-site-enable").checked = site.enabled;
    }
  };
  window.__delDom = async (d) => { if (!confirm(`Hapus domain/subdomain ${d}?`)) return; await api(`/api/cpanel/domains?domain=${encodeURIComponent(d)}`, { method: "DELETE" }); toast("Domain dihapus"); loadCpanel(); };
  window.__appAct = async (id, act) => { toast(`Menjalankan ${act}...`); try { const r = await api(`/api/cpanel/apps/${id}/${act}`, { method: "POST" }); toast(r.output || "OK"); loadCpanel(); } catch (e) { toast(e.message); } };
  window.__delApp = async (id) => { await api(`/api/cpanel/apps/${id}`, { method: "DELETE" }); loadCpanel(); };
  window.__delBak = async (n) => { await api(`/api/cpanel/backups?name=${encodeURIComponent(n)}`, { method: "DELETE" }); loadCpanel(); };
  if ($("btn-sub-create")) $("btn-sub-create").onclick = async () => {
    const pref = $("sub-prefix").value.trim().toLowerCase().replace(/[^a-z0-9-]/g, "");
    const base = $("sub-base").value.trim();
    if (!pref) return toast("Masukkan nama subdomain (mis. blog atau api)");
    const full = `${pref}.${base}`;
    try {
      toast(`Membuat subdomain ${full}...`);
      const r = await api("/api/cpanel/domains", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ domain: full, mode: $("sub-mode").value, proxy_port: Number($("sub-proxy-port").value), listen_port: Number($("sub-listen-port").value), add_hosts: $("sub-hosts").checked, auto_cf_dns: $("sub-auto-cf").checked }) });
      $("sub-prefix").value = "";
      toast(r.output); loadCpanel();
    } catch (e) { toast(e.message); }
  };
  $("btn-dom-create").onclick = async () => {
    try {
      const r = await api("/api/cpanel/domains", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ domain: $("dom-name").value.trim(), mode: $("dom-mode").value, proxy_port: Number($("dom-proxy-port").value), listen_port: Number($("dom-listen-port").value), add_hosts: $("dom-hosts").checked, auto_cf_dns: $("dom-auto-cf")?.checked ?? false }) });
      $("dom-name").value = "";
      toast(r.output); loadCpanel();
    } catch (e) { toast(e.message); }
  };
  $("btn-ssl-self").onclick = async () => { try { const r = await api("/api/cpanel/ssl/selfsigned", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ domain: $("ssl-domain").value.trim(), ssl_port: Number($("ssl-port").value) }) }); toast(r.output); loadCpanel(); } catch (e) { toast(e.message); } };
  $("btn-ssl-certbot").onclick = async () => { try { const r = await api("/api/cpanel/ssl/certbot", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ domain: $("ssl-domain").value.trim(), email: $("ssl-email").value.trim() }) }); toast(r.output); } catch (e) { toast(e.message); } };
  $("btn-sql-scan").onclick = async () => {
    const d = await api("/api/cpanel/sqlite/scan");
    $("sql-scanned-list").innerHTML = (d.databases || []).map((x) => `<button class="btn small" onclick="document.getElementById('sql-db-path').value='${x.path}';document.getElementById('btn-sql-tables').click()">🗄️ ${x.name} (${fmtBytes(x.size)})</button>`).join("") || "<span class='muted small-text'>Tidak ada file .db ditemukan</span>";
  };
  $("btn-sql-create").onclick = async () => { const p = prompt("Path DB baru:", "/root/app.db"); if (p) { await api("/api/cpanel/sqlite/create", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ db: p }) }); $("sql-db-path").value = p; toast("DB dibuat"); } };
  $("btn-sql-export").onclick = () => { location.href = `/api/cpanel/sqlite/export?db=${encodeURIComponent($("sql-db-path").value.trim())}`; };
  $("btn-app-save").onclick = async () => {
    try {
      await api("/api/cpanel/apps", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id: $("app-id").value.trim(), name: $("app-name").value.trim(), workdir: $("app-dir").value.trim(), command: $("app-cmd").value.trim(), port: Number($("app-port").value) }) });
      toast("App disimpan"); loadCpanel();
    } catch (e) { toast(e.message); }
  };
  $("btn-backup-create").onclick = async () => { try { const r = await api("/api/cpanel/backups/create", { method: "POST" }); toast(`Backup dibuat: ${r.name}`); loadCpanel(); } catch (e) { toast(e.message); } };
  $("btn-smtp-save").onclick = async () => { await api("/api/cpanel/smtp", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ host: $("smtp-host").value, port: Number($("smtp-port").value), username: $("smtp-user").value, password: $("smtp-pass").value, from: $("smtp-from").value, to: $("smtp-to").value }) }); toast("SMTP disimpan"); };
  $("btn-smtp-test").onclick = async () => { try { const r = await api("/api/cpanel/smtp/test", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ subject: "Test Rust cPanel", body: "Email uji dari server Ubuntu Proot." }) }); toast(r.output); } catch (e) { toast(e.message); } };

  // GOOGLE WORKSPACE & EMAIL DNS (MX / SPF / DKIM / DMARC)
  async function loadEmailDns() {
    try {
      const r = await api("/api/cpanel/cloudflare/records");
      const list = (r.result || []).filter((x) => x.type === "MX" || x.type === "TXT");
      $("em-dns-wrap").innerHTML = list.length
        ? `<table class="data-table"><thead><tr><th>Type</th><th>Name</th><th>Priority</th><th>Value</th><th>Aksi</th></tr></thead><tbody>${list.map((x) => `<tr><td><span class="badge">${x.type}</span></td><td>${x.name}</td><td>${x.priority ?? "-"}</td><td style="max-width:360px;overflow:hidden;text-overflow:ellipsis"><code>${x.content}</code></td><td><button class="btn danger small" onclick="window.__delEmDns('${x.id}')">✕</button></td></tr>`).join("")}</tbody></table>`
        : "<span class='muted small-text'>Belum ada MX / TXT record untuk email di Cloudflare.</span>";
    } catch (e) { toast(e.message); }
  }
  window.__delEmDns = async (id) => { await api(`/api/cpanel/cloudflare/records/${id}`, { method: "DELETE" }); toast("Email DNS record dihapus"); loadEmailDns(); };
  if ($("btn-em-dns-load")) $("btn-em-dns-load").onclick = loadEmailDns;
  if ($("btn-em-dns-add")) $("btn-em-dns-add").onclick = async () => {
    try {
      await api("/api/cpanel/email/dns", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ rtype: $("em-dns-type").value, name: $("em-dns-name").value.trim(), priority: Number($("em-dns-pri").value) || 1, content: $("em-dns-content").value.trim() }) });
      $("em-dns-content").value = ""; toast("Email DNS record ditambahkan"); loadEmailDns();
    } catch (e) { toast(e.message); }
  };
  if ($("btn-gw-apply")) $("btn-gw-apply").onclick = async () => {
    try {
      toast("Menerapkan DNS Google Workspace ke Cloudflare...");
      const r = await api("/api/cpanel/email/google-workspace", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          domain: $("gw-domain").value.trim(),
          verify_token: $("gw-verify").value.trim(),
          dkim_key: $("gw-dkim").value.trim(),
          apply_mx: $("gw-mx").checked,
          apply_spf: $("gw-spf").checked,
          apply_dmarc: $("gw-dmarc").checked,
        }),
      });
      $("gw-result").textContent = (r.results || []).join("\n");
      $("gw-result").classList.remove("hidden");
      toast("Google Workspace DNS selesai diterapkan!");
      loadEmailDns();
    } catch (e) { toast(e.message); }
  };
  $("btn-cf-save").onclick = async () => {
    try {
      const r = await api("/api/cpanel/cloudflare/config", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ api_token: $("cf-token").value.trim(), zone_id: $("cf-zone").value.trim(), account_id: $("cf-account")?.value.trim() || "", tunnel_id: $("cf-tunnel")?.value.trim() || "" }) });
      if (r.config) {
        if (r.config.zone_id) $("cf-zone").value = r.config.zone_id;
        if (r.config.account_id && $("cf-account")) $("cf-account").value = r.config.account_id;
        if (r.config.tunnel_id && $("cf-tunnel")) $("cf-tunnel").value = r.config.tunnel_id;
      }
      toast(r.message || "Cloudflare disimpan");
      if ($("btn-cf-zones")) $("btn-cf-zones").click();
    } catch (e) { toast(e.message); }
  };
  if ($("btn-dom-onboard")) $("btn-dom-onboard").onclick = async () => {
    const dom = $("dom-name").value.trim();
    if (!dom) return toast("Masukkan nama domain baru (mis. is-fast.my.id)");
    const box = $("dom-onboard-result");
    box.classList.remove("hidden");
    box.textContent = `Mendaftarkan ${dom} ke Cloudflare + Tunnel + Nginx...`;
    try {
      const r = await api("/api/cpanel/domains/onboard", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          domain: dom,
          mode: $("dom-mode").value,
          proxy_port: Number($("dom-proxy-port").value) || 3000,
          listen_port: Number($("dom-listen-port").value) || 8081,
        }),
      });
      const ns = (r.name_servers || []).map((n, i) => `  NS${i + 1}: ${n}`).join("\n");
      box.textContent =
        `[OK] Domain ${r.domain} selesai di-onboard! (Zone ID: ${r.zone_id}, Status: ${r.status})\n\n` +
        `LANGKAH TERAKHIR — Pasang Nameserver ini di Registrar domain Anda:\n${ns || "  (cek dashboard Cloudflare)"}\n\n` +
        `Detail Proses:\n- ` + (r.steps || []).join("\n- ");
      toast(`Domain ${r.domain} berhasil di-onboard!`);
      loadCpanel();
    } catch (e) {
      box.textContent = `[GAGAL] ${e.message}`;
      toast(e.message);
    }
  };
  async function loadCfSettings(zid) {
    try {
      const r = await api(`/api/cpanel/cloudflare/settings?zone_id=${encodeURIComponent(zid || $("cf-zone").value.trim())}`);
      document.querySelectorAll(".cf-chk").forEach((el) => {
        const v = r[el.dataset.key];
        if (v !== undefined) el.checked = String(v).toLowerCase() === "on";
      });
      document.querySelectorAll(".cf-sel").forEach((el) => {
        const v = r[el.dataset.key];
        if (v !== undefined) el.value = String(v);
      });
      if ($("cf-settings-status")) {
        $("cf-settings-status").textContent = `Tersinkron: SSL=${r.ssl || "?"} • HTTP/3=${r.http3 || "?"} • Brotli=${r.brotli || "?"} • Sec=${r.security_level || "?"}`;
      }
    } catch (_) {}
  }
  async function setCfSetting(setting, value) {
    try {
      await api("/api/cpanel/cloudflare/settings", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ zone_id: $("cf-zone").value.trim(), setting, value }) });
      toast(`Cloudflare ${setting} = ${value}`);
      loadCfSettings();
    } catch (e) { toast(e.message); loadCfSettings(); }
  }
  document.querySelectorAll(".cf-chk").forEach((el) => {
    el.onchange = () => setCfSetting(el.dataset.key, el.checked ? "on" : "off");
  });
  document.querySelectorAll(".cf-sel").forEach((el) => {
    el.onchange = () => setCfSetting(el.dataset.key, el.dataset.num ? Number(el.value) : el.value);
  });
  if ($("btn-cf-preset")) $("btn-cf-preset").onclick = async () => {
    try {
      const r = await api("/api/cpanel/cloudflare/preset-optimal", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ zone_id: $("cf-zone").value.trim() }) });
      toast(r.message || "Preset optimal diterapkan!");
      loadCfSettings();
    } catch (e) { toast(e.message); }
  };
  if ($("btn-cf-actcheck")) $("btn-cf-actcheck").onclick = async () => {
    try {
      const r = await api("/api/cpanel/cloudflare/activation-check", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ zone_id: $("cf-zone").value.trim() }) });
      toast(r.message || "Cek Nameserver dijalankan!");
    } catch (e) { toast(e.message); }
  };
  if ($("btn-cf-zones")) $("btn-cf-zones").onclick = async () => {
    try {
      const r = await api("/api/cpanel/cloudflare/zones");
      const zones = r.result || [];
      $("cf-zones-bar").innerHTML = zones.length
        ? zones.map((z) => `<button class="btn small ${z.id === $("cf-zone").value.trim() ? "primary" : ""}" onclick="window.__pickCfZone('${z.id}','${z.name}')">🌐 ${z.name} <span class="muted">(${z.status})</span></button>`).join("")
        : "<span class='muted small-text'>Tidak ada zone ditemukan</span>";
      toast(`${zones.length} zone Cloudflare dimuat`);
    } catch (e) { toast(e.message); }
  };
  window.__pickCfZone = (zid, name) => {
    $("cf-zone").value = zid;
    toast(`Zone aktif: ${name}`);
    $("btn-cf-load").click();
  };
  if ($("btn-cf-purge")) $("btn-cf-purge").onclick = () => {
    const zid = $("cf-zone").value.trim() || "(default zone)";
    confirmAction(
      "Konfirmasi Purge Everything Cache",
      `Seluruh cache Cloudflare untuk zone <code>${zid}</code> akan dihapus. Beban ke server asal akan naik sementara saat cache dibangun ulang.`,
      "Ya, Purge Semua",
      async () => {
        try {
          const r = await api("/api/cpanel/cloudflare/purge", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ zone_id: $("cf-zone").value.trim() }) });
          toast(r.message || "Cache dibersihkan!");
        } catch (e) { toast(e.message); }
      }
    );
  };
  if ($("btn-cf-purge-url")) $("btn-cf-purge-url").onclick = async () => {
    const u = $("cf-purge-url")?.value.trim();
    if (!u) return toast("Masukkan URL lengkap (https://...)");
    try {
      const r = await api("/api/cpanel/cloudflare/purge", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ zone_id: $("cf-zone").value.trim(), urls: [u] }) });
      toast(r.message || "URL cache dibersihkan!");
      $("cf-purge-url").value = "";
    } catch (e) { toast(e.message); }
  };
  window.__toggleCfProxy = async (id, nextProxied) => {
    try {
      await api(`/api/cpanel/cloudflare/records/${id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ zone_id: $("cf-zone").value.trim(), proxied: nextProxied }) });
      toast(`Proxy diubah menjadi ${nextProxied ? "Proxied ☁️" : "DNS Only"}`);
      $("btn-cf-load").click();
    } catch (e) { toast(e.message); }
  };

  $("btn-cf-load").onclick = async () => {
    try {
      const zid = $("cf-zone").value.trim();
      const r = await api(`/api/cpanel/cloudflare/records?zone_id=${encodeURIComponent(zid)}`);
      const list = r.result || [];
      $("cf-records-wrap").innerHTML = `<table class="data-table"><thead><tr><th>Type</th><th>Name</th><th>Content</th><th>Proxy</th><th>Aksi</th></tr></thead><tbody>${list.map((x) => {
        const proxyBtn = x.proxiable ? `<button class="btn small ${x.proxied ? "primary" : ""}" onclick="window.__toggleCfProxy('${x.id}',${!x.proxied})">${x.proxied ? "☁️ Proxied" : "DNS Only"}</button>` : `<span class="muted small-text">DNS Only</span>`;
        return `<tr><td><span class="badge">${x.type}</span></td><td>${x.name}</td><td style="max-width:300px;overflow:hidden;text-overflow:ellipsis"><code>${x.content}</code></td><td>${proxyBtn}</td><td><button class="btn danger small" onclick="window.__delCf('${x.id}')">✕</button></td></tr>`;
      }).join("")}</tbody></table>`;
      loadCfSettings(zid);
    } catch (e) { toast(e.message); }
  };
  $("btn-cf-add").onclick = async () => { try { await api("/api/cpanel/cloudflare/records", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ zone_id: $("cf-zone").value.trim(), rtype: $("cf-type").value, name: $("cf-name").value.trim(), content: $("cf-content").value.trim(), proxied: $("cf-proxied")?.checked ?? true }) }); toast("DNS record ditambahkan"); $("btn-cf-load").click(); } catch (e) { toast(e.message); } };
  window.__delCf = async (id) => { await api(`/api/cpanel/cloudflare/records/${id}?zone_id=${encodeURIComponent($("cf-zone").value.trim())}`, { method: "DELETE" }); $("btn-cf-load").click(); };
  $("btn-sql-tables").onclick = async () => {
    try {
      const r = await api(`/api/cpanel/sqlite/tables?db=${encodeURIComponent($("sql-db-path").value.trim())}`);
      $("sql-tables-list").innerHTML = (r.tables || []).map((t) => `<button class="btn small" onclick="document.getElementById('sql-query-input').value='SELECT * FROM ${t} LIMIT 50;'">📋 ${t}</button>`).join("") || "<span class='muted small-text'>Database kosong / belum ada tabel</span>";
    } catch (e) { toast(e.message); }
  };
  $("btn-sql-run").onclick = async () => {
    try {
      const r = await api("/api/cpanel/sqlite/query", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ db: $("sql-db-path").value.trim(), sql: $("sql-query-input").value }) });
      const cols = r.columns || [];
      const rows = r.rows || [];
      $("sql-result-wrap").innerHTML = `<table class="data-table"><thead><tr>${cols.map((c) => `<th>${c}</th>`).join("")}</tr></thead><tbody>${rows.map((row) => `<tr>${row.map((v) => `<td>${v === null ? "<i>NULL</i>" : v}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
    } catch (e) { toast(e.message); }
  };
  $("btn-nginx-save").onclick = async () => {
    try {
      const r = await api("/api/cpanel/nginx", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: $("nginx-site-name").value.trim(), content: $("nginx-site-content").value, enable: $("nginx-site-enable").checked }) });
      toast(r.output || "Tersimpan"); loadCpanel();
    } catch (e) { toast(e.message); }
  };
  $("btn-ssh-add").onclick = async () => {
    try {
      await api("/api/cpanel/sshkeys", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ key: $("ssh-new-key").value }) });
      $("ssh-new-key").value = ""; toast("SSH Key ditambahkan"); loadCpanel();
    } catch (e) { toast(e.message); }
  };
  $("btn-cron-save").onclick = async () => {
    try {
      const jobs = $("cron-jobs-text").value.split("\n").map((s) => s.trim()).filter(Boolean);
      await api("/api/cpanel/cron", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jobs }) });
      toast("Crontab disimpan");
    } catch (e) { toast(e.message); }
  };

  // PACKAGES
  async function loadPackages(t) {
    state.pkgType = t; localStorage.setItem("cp_pkg_type", t); document.querySelectorAll(".pkg-tab-btn").forEach((b) => b.classList.toggle("primary", b.dataset.pkg === t));
    const d = await api(`/api/packages/${t}`); state.pkgItems = d.items || []; $("pkg-count").textContent = `${d.count} paket`; renderPackages();
  }
  function renderPackages() {
    const q = $("pkg-search").value.toLowerCase();
    $("pkg-tbody").innerHTML = state.pkgItems.filter((p) => !q || p.name.toLowerCase().includes(q)).slice(0, 250).map((p) => `<tr><td>${p.name}</td><td>${p.version}</td><td><button class="btn small" onclick="window.__pkgAct('${state.pkgType}','upgrade','${p.name}')">Upgrade</button> <button class="btn danger small" onclick="window.__pkgAct('${state.pkgType}','uninstall','${p.name}')">Hapus</button></td></tr>`).join("");
  }
  window.__pkgAct = (type, action, name) => {
    const log = $("pkg-stream-log"); log.classList.remove("hidden"); log.textContent = "";
    const ws = new WebSocket(`${wsProto()}//${location.host}/ws/packages/action`);
    ws.onopen = () => ws.send(JSON.stringify({ type, action, name, csrf_token: state.csrfToken }));
    ws.onmessage = (ev) => { log.textContent += ev.data; log.scrollTop = log.scrollHeight; };
    ws.onclose = () => loadPackages(state.pkgType);
  };
  document.querySelectorAll(".pkg-tab-btn").forEach((b) => { b.onclick = () => loadPackages(b.dataset.pkg); });
  $("pkg-search").oninput = renderPackages;
  $("btn-pkg-install").onclick = () => { const n = $("pkg-install-name").value.trim(); if (n) window.__pkgAct(state.pkgType, "install", n); };

  // NETWORK & LOGS
  async function loadNetwork() {
    const d = await api("/api/network");
    $("listening-tbody").innerHTML = (d.listening || []).map((r) => `<tr><td>${r.proto}</td><td>${r.laddr}</td><td>${r.process}</td></tr>`).join("");
    $("conn-tbody").innerHTML = (d.connections || []).map((r) => `<tr><td>${r.laddr}</td><td>${r.raddr}</td><td>${r.status}</td></tr>`).join("");
    $("services-list").innerHTML = (d.services || []).map((s) => `<div class="service-item"><div><b>${s.name}</b> <span class="badge">${s.running ? "Aktif ("+s.pids.join(",")+")" : "Berhenti"}</span></div><div class="panel-actions" style="margin:0"><button class="btn small" onclick="window.__svcAct('${s.id}','start')">Start</button><button class="btn small" onclick="window.__svcAct('${s.id}','restart')">Restart</button><button class="btn danger small" onclick="window.__svcAct('${s.id}','stop')">Stop</button></div></div>`).join("");
    $("log-file-select").innerHTML = (d.log_files || []).map((p) => `<option value="${p}">${p}</option>`).join("");
  }
  window.__svcAct = async (id, act) => { const r = await api(`/api/services/${id}/${act}`, { method: "POST" }); toast(`${id} ${act}: ${r.ok ? "OK" : "Gagal"}`); loadNetwork(); };
  $("btn-net-refresh").onclick = loadNetwork;
  $("btn-log-start").onclick = () => {
    if (state.logWs) state.logWs.close();
    const v = $("log-viewer"); v.textContent = "";
    const ws = new WebSocket(`${wsProto()}//${location.host}/ws/logs?path=${encodeURIComponent($("log-file-select").value)}`); state.logWs = ws;
    ws.onmessage = (ev) => { const flt = $("log-filter").value.toLowerCase(); if (flt && !ev.data.toLowerCase().includes(flt)) return; v.textContent += ev.data; if ($("log-autoscroll").checked) v.scrollTop = v.scrollHeight; };
  };
  $("btn-log-stop").onclick = () => { if (state.logWs) state.logWs.close(); };

  // SETTINGS & AUDIT
  async function loadSettings() {
    const c = await api("/api/settings"); state.config = c;
    document.documentElement.setAttribute("data-theme", c.theme || "dark");
    $("set-theme").value = c.theme || "dark"; $("set-interval").value = c.refresh_interval || 2;
    $("set-timeout").value = c.session_timeout_minutes || 60; $("set-host").value = c.host || "127.0.0.1"; $("set-port").value = c.port || 8080;
    $("set-cpu-warn").value = c.thresholds?.cpu_warn ?? 75; $("set-ram-warn").value = c.thresholds?.ram_warn ?? 75; $("set-disk-warn").value = c.thresholds?.disk_warn ?? 80;
    $("set-quick-cmds").value = JSON.stringify(c.quick_commands || [], null, 2);
    $("set-services").value = JSON.stringify(c.services || [], null, 2);
  }
  $("settings-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const payload = Object.assign({}, state.config, {
        theme: $("set-theme").value, refresh_interval: Number($("set-interval").value), session_timeout_minutes: Number($("set-timeout").value),
        host: $("set-host").value.trim(), port: Number($("set-port").value),
        thresholds: Object.assign({}, state.config.thresholds, { cpu_warn: Number($("set-cpu-warn").value), ram_warn: Number($("set-ram-warn").value), disk_warn: Number($("set-disk-warn").value) }),
        quick_commands: JSON.parse($("set-quick-cmds").value), services: JSON.parse($("set-services").value),
      });
      const r = await api("/api/settings", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
      state.config = r.config; document.documentElement.setAttribute("data-theme", r.config.theme); renderQuickCmds();
      toast("Pengaturan disimpan");
    } catch (err) { toast(err.message); }
  };
  $("btn-clean-apt").onclick = async () => { const r = await api("/api/utils/clean-apt", { method: "POST" }); toast(r.output); };
  async function loadAudit() {
    const d = await api("/api/audit?limit=50");
    $("audit-list").innerHTML = (d.logs || []).map((l) => `<div class="audit-row"><b>${l.action}</b> (${l.user} @ ${l.ip})<br><span class="muted">${new Date(l.ts * 1000).toLocaleString("id-ID")} ${l.detail ? "— " + l.detail : ""}</span></div>`).join("");
  }
  $("btn-refresh-audit").onclick = loadAudit;

  // GOOGLE SEARCH CONSOLE CONTROL CENTER
  let gscTrendChart = null;
  let gscActiveSite = "";

  function gscEsc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  async function loadGscConfig() {
    if (!$("gsc-conn-badge")) return;
    try {
      const c = await api("/api/cpanel/gsc/config");
      const badge = $("gsc-conn-badge");
      if (c.configured) {
        if (c.auth_mode === "oauth2_refresh") {
          badge.textContent = "OAuth2 Permanen Aktif";
        } else if (c.auth_mode === "service_account") {
          badge.textContent = "Service Account Aktif";
        } else {
          badge.textContent = "OAuth2 Token Aktif";
        }
        badge.style.background = "rgba(16,185,129,0.2)";
        badge.style.color = "#34d399";
      } else {
        badge.textContent = "Belum Terhubung";
        badge.style.background = "";
        badge.style.color = "";
      }
      if ($("gsc-oauth-cid") && c.oauth_client_id) {
        $("gsc-oauth-cid").value = c.oauth_client_id;
      }
      if ($("gsc-redirect-uri")) {
        $("gsc-redirect-uri").textContent = `${location.origin}/api/cpanel/gsc/oauth-callback`;
      }
      if (c.client_email) {
        $("gsc-sa-email-info").classList.remove("hidden");
        $("gsc-sa-email-info").innerHTML = `Service Account Email (tambahkan ke GSC sebagai Owner/Full): <code>${gscEsc(c.client_email)}</code>`;
      } else {
        $("gsc-sa-email-info").classList.add("hidden");
      }
      if (c.default_site) {
        $("gsc-default-site").value = c.default_site;
        if (!gscActiveSite) gscActiveSite = c.default_site;
      }
      if (c.configured) {
        loadGscSites();
      }
    } catch (e) {
      toast(e.message);
    }
  }

  async function loadGscSites() {
    const bar = $("gsc-sites-bar");
    bar.innerHTML = `<span class="muted small-text">Memuat properties...</span>`;
    try {
      const d = await api("/api/cpanel/gsc/sites");
      const sites = d.sites || [];
      if (!sites.length) {
        bar.innerHTML = `<span class="muted small-text">Belum ada property yang bisa diakses Service Account ini.</span>`;
        return;
      }
      if (!gscActiveSite || !sites.some((s) => s.siteUrl === gscActiveSite)) {
        gscActiveSite = sites[0].siteUrl;
      }
      bar.innerHTML = sites.map((s) => {
        const active = s.siteUrl === gscActiveSite ? "primary" : "";
        const perm = s.permissionLevel || "";
        return `<button class="btn small ${active}" onclick="window.__gscPickSite('${gscEsc(s.siteUrl)}')">${gscEsc(s.siteUrl)} <span class="muted">(${gscEsc(perm)})</span></button>`;
      }).join("");
      loadGscAnalytics();
      loadGscSitemaps();
      if ($("gsc-inspect-url") && !$("gsc-inspect-url").value.trim() && gscActiveSite.startsWith("http")) {
        $("gsc-inspect-url").value = gscActiveSite;
      } else if ($("gsc-inspect-url") && !$("gsc-inspect-url").value.trim() && gscActiveSite.startsWith("sc-domain:")) {
        $("gsc-inspect-url").value = "https://" + gscActiveSite.replace("sc-domain:", "") + "/";
      }
      if ($("gsc-sitemap-url") && !$("gsc-sitemap-url").value.trim()) {
        const base = gscActiveSite.startsWith("sc-domain:") ? "https://" + gscActiveSite.replace("sc-domain:", "") : gscActiveSite.replace(/\/$/, "");
        $("gsc-sitemap-url").value = base + "/sitemap.xml";
      }
    } catch (e) {
      bar.innerHTML = `<span class="muted small-text" style="color:#f87171">${gscEsc(e.message)}</span>`;
    }
  }

  window.__gscPickSite = (site) => {
    gscActiveSite = site;
    $("gsc-default-site").value = site;
    loadGscSites();
  };

  async function loadGscAnalytics() {
    if (!gscActiveSite) return;
    const dim = $("gsc-dim").value;
    const tbody = $("gsc-analytics-tbody");
    $("gsc-col-key").textContent = dim.toUpperCase();
    tbody.innerHTML = `<tr><td colspan="5" class="muted">Memuat data analitik...</td></tr>`;
    try {
      const r = await api("/api/cpanel/gsc/analytics", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          site_url: gscActiveSite,
          days: Number($("gsc-days").value),
          dimension: dim,
          search_type: $("gsc-type").value,
          query_filter: $("gsc-filter").value.trim(),
          row_limit: dim === "date" ? 90 : 30,
        }),
      });
      $("gsc-kpi-clicks").textContent = r.summary.clicks;
      $("gsc-kpi-imp").textContent = r.summary.impressions;
      $("gsc-kpi-ctr").textContent = r.summary.ctr + "%";
      $("gsc-kpi-pos").textContent = r.summary.position;
      $("gsc-kpi-range").textContent = `${r.start_date} s/d ${r.end_date}`;
      const rows = r.rows || [];
      if (!rows.length) {
        tbody.innerHTML = `<tr><td colspan="5" class="muted">Belum ada data pencarian pada rentang waktu ini.</td></tr>`;
        $("gsc-chart-wrap").classList.add("hidden");
        return;
      }
      tbody.innerHTML = rows.map((row) => {
        const key = (row.keys || [])[0] || "-";
        const ctr = ((row.ctr || 0) * 100).toFixed(2) + "%";
        const pos = Number(row.position || 0).toFixed(1);
        return `<tr><td>${gscEsc(key)}</td><td><b>${row.clicks ?? 0}</b></td><td>${row.impressions ?? 0}</td><td>${ctr}</td><td>${pos}</td></tr>`;
      }).join("");

      if (dim === "date" && typeof Chart !== "undefined") {
        $("gsc-chart-wrap").classList.remove("hidden");
        const ctx = $("gsc-trend-chart").getContext("2d");
        if (gscTrendChart) gscTrendChart.destroy();
        gscTrendChart = new Chart(ctx, {
          type: "line",
          data: {
            labels: rows.map((x) => (x.keys || [])[0]),
            datasets: [
              { label: "Klik", data: rows.map((x) => x.clicks || 0), borderColor: "#ff6c2c", tension: 0.3, yAxisID: "y" },
              { label: "Impresi", data: rows.map((x) => x.impressions || 0), borderColor: "#38bdf8", tension: 0.3, yAxisID: "y1" },
            ],
          },
          options: {
            responsive: true, maintainAspectRatio: false,
            scales: {
              y: { beginAtZero: true, position: "left" },
              y1: { beginAtZero: true, position: "right", grid: { drawOnChartArea: false } },
            },
          },
        });
      } else {
        $("gsc-chart-wrap").classList.add("hidden");
      }
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="5" style="color:#f87171">${gscEsc(e.message)}</td></tr>`;
    }
  }

  async function loadGscSitemaps() {
    if (!gscActiveSite) return;
    const tbody = $("gsc-sitemaps-tbody");
    tbody.innerHTML = `<tr><td colspan="4" class="muted">Memuat sitemaps...</td></tr>`;
    try {
      const r = await api(`/api/cpanel/gsc/sitemaps?site=${encodeURIComponent(gscActiveSite)}`);
      const list = r.sitemaps || [];
      if (!list.length) {
        tbody.innerHTML = `<tr><td colspan="4" class="muted">Belum ada sitemap terdaftar.</td></tr>`;
        return;
      }
      tbody.innerHTML = list.map((s) => {
        const p = s.path || "";
        const last = s.lastDownloaded ? s.lastDownloaded.replace("T", " ").slice(0, 16) : (s.lastSubmitted ? s.lastSubmitted.slice(0, 10) : "-");
        const err = Number(s.errors || 0);
        const warn = Number(s.warnings || 0);
        return `<tr>
          <td class="small-text">${gscEsc(p)}</td>
          <td class="small-text">${gscEsc(last)}</td>
          <td class="small-text"><span style="color:${err ? "#f87171" : "#34d399"}">${err}</span> / <span style="color:${warn ? "#fbbf24" : "#94a3b8"}">${warn}</span></td>
          <td><button class="btn small" onclick="window.__gscResubmitSitemap('${gscEsc(p)}')">↻</button> <button class="btn danger small" onclick="window.__gscDelSitemap('${gscEsc(p)}')">Hapus</button></td>
        </tr>`;
      }).join("");
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="4" style="color:#f87171">${gscEsc(e.message)}</td></tr>`;
    }
  }

  window.__gscResubmitSitemap = async (feed) => {
    try {
      await api("/api/cpanel/gsc/sitemaps", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ site_url: gscActiveSite, feedpath: feed }) });
      toast("Sitemap dikirim ulang ke Google!");
      loadGscSitemaps();
    } catch (e) { toast(e.message); }
  };

  window.__gscDelSitemap = (feed) => {
    confirmAction(
      "Hapus Sitemap dari GSC?",
      `Sitemap <code>${gscEsc(feed)}</code> akan dihapus dari properti <b>${gscEsc(gscActiveSite)}</b> di Google Search Console.`,
      "Ya, Hapus Sitemap",
      async () => {
        try {
          await api(`/api/cpanel/gsc/sitemaps?site=${encodeURIComponent(gscActiveSite)}&feedpath=${encodeURIComponent(feed)}`, { method: "DELETE" });
          toast("Sitemap dihapus");
          loadGscSitemaps();
        } catch (e) { toast(e.message); }
      }
    );
  };

  if ($("btn-gsc-oauth-save")) {
    $("btn-gsc-oauth-save").onclick = async () => {
      const cid = $("gsc-oauth-cid").value.trim();
      const csec = $("gsc-oauth-csec").value.trim();
      if (!cid && !csec) return toast("Isi OAuth2 Client ID & Client Secret dulu");
      try {
        await api("/api/cpanel/gsc/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ oauth_client_id: cid, oauth_client_secret: csec }),
        });
        $("gsc-oauth-csec").value = "";
        toast("OAuth2 Client disimpan! Klik 'Hubungkan Akun Google'.");
        loadGscConfig();
      } catch (e) { toast(e.message); }
    };
  }
  if ($("btn-gsc-oauth-connect")) {
    $("btn-gsc-oauth-connect").onclick = async () => {
      try {
        // Save inline client_id/secret if user typed them directly before clicking Connect
        const cid = $("gsc-oauth-cid").value.trim();
        const csec = $("gsc-oauth-csec").value.trim();
        if (cid || csec) {
          await api("/api/cpanel/gsc/config", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ oauth_client_id: cid, oauth_client_secret: csec }),
          });
          $("gsc-oauth-csec").value = "";
        }
        const r = await api("/api/cpanel/gsc/oauth-url", { method: "POST" });
        if (r.auth_url) location.href = r.auth_url;
      } catch (e) { toast(e.message); }
    };
  }
  if ($("btn-gsc-save")) {
    $("btn-gsc-save").onclick = async () => {
      try {
        const r = await api("/api/cpanel/gsc/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            service_account_json: $("gsc-sa-json").value.trim(),
            access_token: $("gsc-access-token").value.trim(),
            default_site: $("gsc-default-site").value.trim(),
          }),
        });
        $("gsc-sa-json").value = "";
        $("gsc-access-token").value = "";
        if (r.default_site) gscActiveSite = r.default_site;
        toast("Konfigurasi Google Search Console disimpan!");
        loadGscConfig();
      } catch (e) { toast(e.message); }
    };
  }
  if ($("btn-gsc-clear")) {
    $("btn-gsc-clear").onclick = () => {
      confirmAction(
        "Reset Kredensial Google Search Console?",
        "Semua <b>OAuth2 Client ID, Client Secret, Refresh Token, Service Account JSON,</b> dan <b>Access Token</b> tersimpan akan dihapus. Anda harus menghubungkan ulang akun Google setelah reset.",
        "Ya, Reset Semua",
        async () => {
          await api("/api/cpanel/gsc/config", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ clear_credentials: true }) });
          gscActiveSite = "";
          $("gsc-sites-bar").innerHTML = "";
          if ($("gsc-oauth-cid")) $("gsc-oauth-cid").value = "";
          if ($("gsc-oauth-csec")) $("gsc-oauth-csec").value = "";
          toast("Kredensial GSC dibersihkan");
          loadGscConfig();
        }
      );
    };
  }
  if ($("btn-gsc-sites")) $("btn-gsc-sites").onclick = loadGscSites;
  if ($("btn-gsc-site-add")) {
    $("btn-gsc-site-add").onclick = async () => {
      const s = $("gsc-new-site").value.trim();
      if (!s) return toast("Isi URL/domain property dulu");
      try {
        await api("/api/cpanel/gsc/sites", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ site_url: s }) });
        $("gsc-new-site").value = "";
        gscActiveSite = s;
        toast("Property ditambahkan ke GSC!");
        loadGscSites();
      } catch (e) { toast(e.message); }
    };
  }
  if ($("btn-gsc-analytics")) $("btn-gsc-analytics").onclick = loadGscAnalytics;
  if ($("btn-gsc-sitemaps-load")) $("btn-gsc-sitemaps-load").onclick = loadGscSitemaps;
  if ($("btn-gsc-sitemap-submit")) {
    $("btn-gsc-sitemap-submit").onclick = async () => {
      const feed = $("gsc-sitemap-url").value.trim();
      if (!gscActiveSite || !feed) return toast("Pilih property & isi URL sitemap");
      window.__gscResubmitSitemap(feed);
    };
  }
  if ($("btn-gsc-inspect")) {
    $("btn-gsc-inspect").onclick = async () => {
      const u = $("gsc-inspect-url").value.trim();
      if (!gscActiveSite || !u) return toast("Pilih property & isi URL inspeksi");
      const box = $("gsc-inspect-result");
      box.innerHTML = `<span class="muted">Menginspeksi ${gscEsc(u)}...</span>`;
      try {
        const res = await api("/api/cpanel/gsc/inspect", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ site_url: gscActiveSite, inspection_url: u }),
        });
        const d = res.result;
        const okColor = d.verdict === "PASS" ? "#34d399" : (d.verdict === "NEUTRAL" ? "#fbbf24" : "#f87171");
        box.innerHTML = `
          <div style="padding:10px;border-radius:10px;background:rgba(255,255,255,0.03);border:1px solid var(--border)">
            <div style="margin-bottom:6px"><b style="color:${okColor}">${gscEsc(d.verdict)}</b> — ${gscEsc(d.coverage_state)}</div>
            <div class="spec-row"><span>Robots.txt</span><span>${gscEsc(d.robots_txt_state)}</span></div>
            <div class="spec-row"><span>Indexing</span><span>${gscEsc(d.indexing_state)}</span></div>
            <div class="spec-row"><span>Page Fetch</span><span>${gscEsc(d.page_fetch_state)}</span></div>
            <div class="spec-row"><span>Last Crawl</span><span>${gscEsc(d.last_crawl_time)}</span></div>
            <div class="spec-row"><span>Crawled As</span><span>${gscEsc(d.crawled_as)}</span></div>
            <div class="spec-row"><span>Google Canonical</span><span>${gscEsc(d.google_canonical)}</span></div>
            <div class="spec-row"><span>Mobile / Rich</span><span>${gscEsc(d.mobile_verdict)} / ${gscEsc(d.rich_verdict)}</span></div>
          </div>`;
      } catch (e) {
        box.innerHTML = `<span style="color:#f87171">${gscEsc(e.message)}</span>`;
      }
    };
  }
  if ($("btn-gsc-batch")) {
    $("btn-gsc-batch").onclick = async () => {
      const urls = $("gsc-batch-urls").value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
      if (!gscActiveSite || !urls.length) return toast("Pilih property & masukkan minimal 1 URL");
      const tbody = $("gsc-batch-tbody");
      tbody.innerHTML = `<tr><td colspan="3" class="muted">Menginspeksi ${Math.min(urls.length, 10)} URL...</td></tr>`;
      try {
        const res = await api("/api/cpanel/gsc/batch-inspect", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ site_url: gscActiveSite, urls }),
        });
        tbody.innerHTML = (res.results || []).map((d) => {
          const c = d.verdict === "PASS" ? "#34d399" : (d.verdict === "ERROR" ? "#f87171" : "#fbbf24");
          return `<tr><td class="small-text">${gscEsc(d.url)}</td><td><b style="color:${c}">${gscEsc(d.verdict)}</b></td><td class="small-text">${gscEsc(d.coverage_state)}</td></tr>`;
        }).join("");
      } catch (e) {
        tbody.innerHTML = `<tr><td colspan="3" style="color:#f87171">${gscEsc(e.message)}</td></tr>`;
      }
    };
  }

  // =====================================================================
  // STEP-BY-STEP REAL WORKING TUTORIAL MODALS (Cloudflare & GSC)
  // =====================================================================
  window.__copyText = async (txt, label) => {
    try {
      await navigator.clipboard.writeText(txt);
      toast(`${label || "Teks"} berhasil disalin!`);
    } catch {
      toast("Gagal menyalin otomatis, silakan salin manual.");
    }
  };

  window.__showCloudflareTutorial = () => {
    const body = `
      <div class="tut-wrap">
        <div class="tut-note tut-ok">
          <b>Cukup 1 API Token Cloudflare</b> untuk mengatur semua domain, subdomain, DNS, SSL, cache, dan 19 fitur gratis langsung dari Rust cPanel — tanpa perlu membuka dashboard Cloudflare lagi.
        </div>
        <div class="tut-step">
          <span class="tut-num">1</span>
          <div>Buka <a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener">dash.cloudflare.com/profile/api-tokens</a> → klik <b>Create Token</b> → pilih <b>Create Custom Token</b> (<i>Get started</i>).</div>
        </div>
        <div class="tut-step">
          <span class="tut-num">2</span>
          <div>Beri nama bebas, misal: <code>Rust cPanel Full Control</code>. Lalu tambahkan <b>6 Permissions</b> berikut persis:
            <ul style="margin:6px 0 0;padding-left:18px">
              <li><code>Account</code> → <code>Account Settings</code> → <code>Read</code></li>
              <li><code>Account</code> → <code>Cloudflare Tunnel</code> → <code>Edit</code></li>
              <li><code>Zone</code> → <code>Zone</code> → <code>Edit</code></li>
              <li><code>Zone</code> → <code>DNS</code> → <code>Edit</code></li>
              <li><code>Zone</code> → <code>Zone Settings</code> → <code>Edit</code></li>
              <li><code>Zone</code> → <code>Cache Purge</code> → <code>Purge</code></li>
            </ul>
          </div>
        </div>
        <div class="tut-step">
          <span class="tut-num">3</span>
          <div>Pada bagian Resources, pastikan pilih:
            <br>• <b>Account Resources:</b> <code>Include</code> → <code>All accounts</code>
            <br>• <b>Zone Resources:</b> <code>Include</code> → <code>All zones</code>
            <br>Klik <b>Continue to summary</b> → <b>Create Token</b> → <b>Copy Token</b> (hanya tampil 1x!).
          </div>
        </div>
        <div class="tut-step">
          <span class="tut-num">4</span>
          <div>Tempel token ke kolom <b>Cloudflare API Token</b> di menu <b>Cloudflare DNS &amp; Nginx</b> (<code>#dns</code>) → klik <b>Simpan</b>. <b>Account ID</b>, <b>Zone ID</b>, dan <b>Tunnel ID</b> akan terdeteksi otomatis!</div>
        </div>
        <div class="tut-step">
          <span class="tut-num">5</span>
          <div>Klik <b>Muat Semua Zone</b> → pilih domain → klik <b>⚡ Preset Optimal (13 Fitur Gratis)</b> untuk langsung mengaktifkan SSL Full, HTTPS, TLS 1.3, HTTP/3, Brotli, Early Hints, Always Online™, dan keamanan optimal.</div>
        </div>
        <div class="tut-step">
          <span class="tut-num">6</span>
          <div><b>Menambah Domain Baru (<code>#domains</code>):</b> Masukkan domain baru → pilih mode <i>Static / Proxy</i> → sistem membuat Zone Cloudflare, aturan Tunnel, CNAME DNS, &amp; VirtualHost Nginx. Setelah itu arahkan 2 Nameserver (NS) di registrar domain Anda ke NS yang ditampilkan Cloudflare, lalu klik <b>🔄 Cek Nameserver</b>.</div>
        </div>
        <div class="tut-note">
          <b>Tips Cepat:</b> Jika Anda mengubah file HTML/CSS/gambar dan belum berubah di browser, klik <b>Purge URL</b> (1 halaman) atau <b>🧹 Purge Everything Cache</b> — termasuk untuk menghapus cache <code>404</code> lama pada <code>favicon.ico</code>.
        </div>
      </div>
    `;
    showModal("📘 Panduan Setup Cloudflare (1 API Token)", body, [{ label: "Tutup", cls: "primary", onClick: closeModal }]);
  };

  window.__showGscTutorial = () => {
    const redirectUri = `${location.origin}/api/cpanel/gsc/oauth-callback`;
    const body = `
      <div class="tut-wrap">
        <div class="tut-note tut-ok">
          <b>⭐ Metode Terbukti 100% Work: OAuth2 Permanen (Refresh Token).</b>
          Menggunakan akun Google pemilik GSC secara langsung — <b>otomatis refresh selamanya</b>, bebas dari bug Google <i>"email tidak ditemukan"</i> pada Service Account baru.
        </div>
        <div class="tut-step">
          <span class="tut-num">1</span>
          <div>Buka <a href="https://console.cloud.google.com/apis/library/searchconsole.googleapis.com" target="_blank" rel="noopener">Google Cloud Console → Search Console API</a> → pilih project (atau buat baru) → klik <b>Enable (Aktifkan)</b>.</div>
        </div>
        <div class="tut-step">
          <span class="tut-num">2</span>
          <div>Buka <b>Google Auth Platform / OAuth Consent Screen</b>:
            <br>• User type: <b>External</b> (mode Testing)
            <br>• App name: <code>Rust cPanel GSC</code> &amp; email kontak Anda
            <br>• <b>Audience → Test users → Add users:</b> tambahkan email Google pemilik properti Search Console Anda! <i>(Wajib agar login diizinkan di mode Testing.)</i>
          </div>
        </div>
        <div class="tut-step">
          <span class="tut-num">3</span>
          <div>Buka <b>APIs &amp; Services → Credentials → + Create Credentials → OAuth client ID</b>:
            <br>• Application type: <b>Web application</b>
            <br>• Name: <code>Rust cPanel GSC</code>
            <br>• <b>Authorized redirect URIs → + Add URI:</b>
            <div class="tut-copy-row"><code>${gscEsc(redirectUri)}</code> <button type="button" class="btn small" onclick="window.__copyText('${gscEsc(redirectUri)}','Redirect URI')">Salin URI</button></div>
            <br>Klik <b>Create</b> → salin <b>Client ID</b> dan <b>Client Secret</b>.
          </div>
        </div>
        <div class="tut-step">
          <span class="tut-num">4</span>
          <div>Di menu <code>#gsc</code> panel ini, tempel <b>Client ID</b> &amp; <b>Client Secret</b> pada kotak hijau <b>OAuth2 Permanen</b> → klik <b>Simpan Client</b> → klik <b>🔗 Hubungkan Akun Google</b>.</div>
        </div>
        <div class="tut-step">
          <span class="tut-num">5</span>
          <div>Pilih akun Google Anda → jika muncul peringatan <i>"Google hasn't verified this app"</i>, klik <b>Continue / Lanjutkan</b> → klik <b>Allow / Izinkan</b>. Anda akan otomatis kembali ke <code>#gsc</code> dengan badge hijau <b>OAuth2 Permanen Aktif</b>!</div>
        </div>
        <div class="tut-step">
          <span class="tut-num">6</span>
          <div>Klik <b>🔄 Muat Properties</b> — seluruh website terverifikasi Anda langsung muncul lengkap dengan KPI (Klik, Impresi, CTR, Posisi), Grafik Tren, Sitemaps Manager, dan URL/Batch Inspection.</div>
        </div>
        <div class="tut-note">
          <b>Catatan Service Account (Opsional):</b> Google Search Console memiliki bug UI di mana Service Account baru sering ditolak dengan pesan <i>"email tidak ditemukan"</i> (butuh 24–48 jam+ atau pakai Service Account lama). Karena itu, gunakan metode <b>OAuth2 Permanen</b> di atas agar langsung terhubung detik ini juga.
        </div>
      </div>
    `;
    showModal("📘 Panduan Setup Google Search Console API (Terbukti Work)", body, [{ label: "Tutup", cls: "primary", onClick: closeModal }]);
  };

  async function initApp() {
    const savedFont = localStorage.getItem("cp_term_font"); if (savedFont) $("term-font-size").value = savedFont;
    const savedTermTheme = localStorage.getItem("cp_term_theme"); if (savedTermTheme) $("term-theme").value = savedTermTheme;
    const savedDb = localStorage.getItem("cp_sql_db"); if (savedDb && $("sql-db-path")) $("sql-db-path").value = savedDb;
    if ($("sql-db-path")) $("sql-db-path").onchange = () => localStorage.setItem("cp_sql_db", $("sql-db-path").value.trim());
    await loadSettings(); renderQuickCmds(); initCharts(); await loadOverview(); connectMetricsWs();
    const initialTab = location.hash.replace(/^#/, "") || localStorage.getItem("cp_tab") || "tools";
    switchTab(initialTab, true);
  }
  checkAuth();
})();
