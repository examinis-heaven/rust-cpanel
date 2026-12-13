(() => {
  const fm = {
    path: localStorage.getItem("cp_file_path") || "/root",
    parent: "/",
    entries: [],
    expanded: {}, // path -> { loading, entries }
    selected: new Set(),
    focusedIdx: -1,
    search: "",
    view: localStorage.getItem("fm_view") || "list", // "list" | "grid"
    sortBy: localStorage.getItem("fm_sort_by") || "name",
    sortDir: localStorage.getItem("fm_sort_dir") || "asc",
    core: null,
  };

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

  function fmtDate(ts) {
    if (!ts) return "-";
    const d = new Date(ts * 1000);
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function detectLang(name) {
    const lower = (name || "").toLowerCase();
    if (lower === ".htaccess" || lower.includes("nginx") || lower.endsWith(".conf")) return "Server Config";
    const ext = lower.includes(".") ? lower.split(".").pop() : "";
    const map = {
      rs: "Rust", js: "JavaScript", mjs: "JavaScript", ts: "TypeScript", jsx: "JSX", tsx: "TSX",
      html: "HTML", htm: "HTML", css: "CSS", scss: "SCSS", json: "JSON", toml: "TOML",
      yaml: "YAML", yml: "YAML", py: "Python", sh: "Shell", bash: "Shell", php: "PHP",
      sql: "SQL", md: "Markdown", xml: "XML", env: "Env", ini: "INI", txt: "Plain Text",
    };
    return map[ext] || (ext ? ext.toUpperCase() : "Plain Text");
  }

  function isArchive(name) {
    return /\.(zip|tar\.gz|tgz|tar)$/i.test(name || "");
  }

  function fileIconSvg(e, lg = false) {
    const cls = lg ? "ico-lg" : "ico";
    if (e.is_dir) {
      return `<svg class="${cls} fm-ico-folder" viewBox="0 0 24 24"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>`;
    }
    const lower = (e.name || "").toLowerCase();
    const ext = (e.ext || "").toLowerCase();
    if (lower.startsWith(".") || ["conf", "ini", "env", "toml", "yaml", "yml"].includes(ext)) {
      return `<svg class="${cls} fm-ico-cfg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1"/></svg>`;
    }
    if (isArchive(e.name)) {
      return `<svg class="${cls} fm-ico-arc" viewBox="0 0 24 24"><path d="M21 8v13H3V8"/><path d="M1 3h22v5H1z"/><path d="M10 12h4"/></svg>`;
    }
    if (["png", "jpg", "jpeg", "gif", "svg", "webp", "ico"].includes(ext)) {
      return `<svg class="${cls} fm-ico-img" viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>`;
    }
    if (["rs", "js", "ts", "html", "css", "php", "py", "json", "sh", "sql"].includes(ext)) {
      return `<svg class="${cls} fm-ico-code" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><polyline points="10 13 8 15 10 17"/><polyline points="14 13 16 15 14 17"/></svg>`;
    }
    return `<svg class="${cls} fm-ico-file" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>`;
  }

  function sortEntries(list) {
    const dir = fm.sortDir === "asc" ? 1 : -1;
    return [...list].sort((a, b) => {
      if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
      let cmp = 0;
      if (fm.sortBy === "name") cmp = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
      else if (fm.sortBy === "ext") cmp = (a.ext || "").localeCompare(b.ext || "");
      else if (fm.sortBy === "size") cmp = (a.size || 0) - (b.size || 0);
      else if (fm.sortBy === "modified") cmp = (a.modified || 0) - (b.modified || 0);
      return cmp * dir;
    });
  }

  function getFlatRows() {
    const q = fm.search.trim().toLowerCase();
    const rows = [];
    function walk(list, depth) {
      const sorted = sortEntries(list);
      for (const e of sorted) {
        if (q && depth === 0 && !e.name.toLowerCase().includes(q)) continue;
        rows.push({ entry: e, depth });
        if (e.is_dir && fm.expanded[e.path] && !fm.expanded[e.path].loading) {
          walk(fm.expanded[e.path].entries || [], depth + 1);
        }
      }
    }
    walk(fm.entries, 0);
    return rows;
  }

  function renderBreadcrumbs() {
    const wrap = $("fm-breadcrumbs");
    if (!wrap) return;
    const parts = fm.path.split("/").filter(Boolean);
    let html = `<button class="fm-crumb ${parts.length === 0 ? "current" : ""}" data-path="/">
      <svg class="ico" style="width:14px;height:14px" viewBox="0 0 24 24"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>
      /
    </button>`;
    let acc = "";
    parts.forEach((p, idx) => {
      acc += "/" + p;
      const isLast = idx === parts.length - 1;
      html += `<span class="fm-crumb-sep">/</span><button class="fm-crumb ${isLast ? "current" : ""}" data-path="${esc(acc)}">${esc(p)}</button>`;
    });
    wrap.innerHTML = html;
    wrap.querySelectorAll(".fm-crumb").forEach((b) => {
      b.onclick = () => loadDir(b.dataset.path);
    });
  }

  function updateToolbarAndStatus(rowCount) {
    const selCount = fm.selected.size;
    const selEntries = getSelectedEntries();
    const singleFile = selCount === 1 && selEntries[0] && !selEntries[0].is_dir;

    $("fm-btn-edit").disabled = !singleFile;
    $("fm-btn-download").disabled = selCount === 0;
    $("fm-btn-copy").disabled = selCount === 0;
    $("fm-btn-move").disabled = selCount === 0;
    $("fm-btn-delete").disabled = selCount === 0;

    $("fm-stat-items").textContent = rowCount;
    $("fm-stat-selected").textContent = selCount;
    $("fm-stat-path").textContent = fm.path;

    const allCb = $("fm-select-all");
    if (allCb) {
      allCb.checked = rowCount > 0 && selCount >= rowCount;
      allCb.indeterminate = selCount > 0 && selCount < rowCount;
    }

    // Update quick-access active state
    $("fm-qa-home")?.classList.toggle("active", fm.path === "/root");
    $("fm-qa-www")?.classList.toggle("active", fm.path.startsWith("/var/www"));

    // Update sort indicators
    ["name", "ext", "size", "modified"].forEach((k) => {
      const el = $(`sort-${k}`);
      if (el) el.textContent = fm.sortBy === k ? (fm.sortDir === "asc" ? "↑" : "↓") : "↕";
    });
  }

  function getSelectedEntries() {
    const all = getFlatRows().map((r) => r.entry);
    return all.filter((e) => fm.selected.has(e.path));
  }

  function render() {
    renderBreadcrumbs();
    const rows = getFlatRows();
    const listWrap = $("fm-list-wrap");
    const gridWrap = $("fm-grid-wrap");
    $("fm-view-list").classList.toggle("active", fm.view === "list");
    $("fm-view-grid").classList.toggle("active", fm.view === "grid");

    if (fm.view === "list") {
      listWrap.classList.remove("hidden");
      gridWrap.classList.add("hidden");
      const tbody = $("fm-tbody");
      if (rows.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" class="muted" style="text-align:center;padding:28px">Direktori kosong atau tidak ada item cocok</td></tr>`;
      } else {
        tbody.innerHTML = rows.map(({ entry: e, depth }, idx) => {
          const isSel = fm.selected.has(e.path);
          const isExp = !!fm.expanded[e.path];
          const indent = depth * 22;
          const arc = !e.is_dir && isArchive(e.name);
          return `<tr data-idx="${idx}" data-path="${esc(e.path)}" class="${isSel ? "selected" : ""} ${idx === fm.focusedIdx ? "focused" : ""}">
            <td><input type="checkbox" class="fm-row-cb" data-path="${esc(e.path)}" ${isSel ? "checked" : ""} /></td>
            <td>
              <div class="fm-name-cell" style="padding-left:${indent}px">
                ${e.is_dir
                  ? `<button class="fm-exp-btn ${isExp ? "open" : ""}" data-expand="${esc(e.path)}" title="Expand / Collapse"><svg class="ico" style="width:13px;height:13px" viewBox="0 0 24 24"><polyline points="9 18 15 12 9 6"/></svg></button>`
                  : `<span class="fm-exp-spacer"></span>`}
                ${fileIconSvg(e)}
                <a class="fm-file-link" data-open="${esc(e.path)}" data-dir="${e.is_dir ? "1" : "0"}">${esc(e.name)}</a>
              </div>
            </td>
            <td class="muted">${e.is_dir ? "folder" : esc(e.ext || "-")}</td>
            <td>${e.is_dir ? "-" : fm.core.fmtBytes(e.size)}</td>
            <td class="muted">${fmtDate(e.modified)}</td>
            <td><code>${esc(e.mode)}</code></td>
            <td>
              <div class="fm-row-actions">
                ${!e.is_dir ? `<button class="fm-act-btn edit" data-act="edit" data-path="${esc(e.path)}" title="Edit"><svg class="ico" viewBox="0 0 24 24"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg></button>` : ""}
                <button class="fm-act-btn dl" data-act="download" data-path="${esc(e.path)}" title="${e.is_dir ? "Download Folder as ZIP" : "Download"}"><svg class="ico" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg></button>
                ${arc
                  ? `<button class="fm-act-btn" data-act="extract" data-path="${esc(e.path)}" title="Extract Archive"><svg class="ico" viewBox="0 0 24 24"><path d="M21 8v13H3V8"/><path d="M1 3h22v5H1z"/><polyline points="9 14 12 11 15 14"/></svg></button>`
                  : `<button class="fm-act-btn" data-act="zip" data-path="${esc(e.path)}" title="Compress ZIP"><svg class="ico" viewBox="0 0 24 24"><path d="M21 8v13H3V8"/><path d="M1 3h22v5H1z"/><path d="M10 12h4"/></svg></button>`}
                <button class="fm-act-btn" data-act="chmod" data-path="${esc(e.path)}" data-mode="${esc(e.mode)}" title="Permissions (Chmod)"><svg class="ico" viewBox="0 0 24 24"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></button>
                <button class="fm-act-btn" data-act="rename" data-path="${esc(e.path)}" data-name="${esc(e.name)}" title="Rename (F2)"><svg class="ico" viewBox="0 0 24 24"><path d="M17 3a2.828 2.828 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5L17 3z"/></svg></button>
                <button class="fm-act-btn" data-act="copy" data-path="${esc(e.path)}" title="Copy"><svg class="ico" viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></button>
                <button class="fm-act-btn" data-act="move" data-path="${esc(e.path)}" title="Move"><svg class="ico" viewBox="0 0 24 24"><polyline points="5 9 2 12 5 15"/><polyline points="9 5 12 2 15 5"/><polyline points="15 19 12 22 9 19"/><polyline points="19 9 22 12 19 15"/><line x1="2" y1="12" x2="22" y2="12"/><line x1="12" y1="2" x2="12" y2="22"/></svg></button>
                <button class="fm-act-btn del" data-act="delete" data-path="${esc(e.path)}" data-name="${esc(e.name)}" title="Delete"><svg class="ico" viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg></button>
              </div>
            </td>
          </tr>`;
        }).join("");
      }
      bindTableEvents();
    } else {
      listWrap.classList.add("hidden");
      gridWrap.classList.remove("hidden");
      if (rows.length === 0) {
        gridWrap.innerHTML = `<div class="muted" style="grid-column:1/-1;text-align:center;padding:28px">Direktori kosong</div>`;
      } else {
        gridWrap.innerHTML = rows.map(({ entry: e }, idx) => {
          const isSel = fm.selected.has(e.path);
          return `<div class="fm-grid-card ${isSel ? "selected" : ""}" data-idx="${idx}" data-path="${esc(e.path)}" data-dir="${e.is_dir ? "1" : "0"}">
            <input type="checkbox" class="fm-row-cb" data-path="${esc(e.path)}" ${isSel ? "checked" : ""} />
            ${fileIconSvg(e, true)}
            <div class="fm-grid-name" title="${esc(e.name)}">${esc(e.name)}</div>
            <div class="fm-grid-meta">${e.is_dir ? "Folder" : fm.core.fmtBytes(e.size)}</div>
          </div>`;
        }).join("");
      }
      bindGridEvents();
    }
    updateToolbarAndStatus(rows.length);
  }

  function bindTableEvents() {
    const tbody = $("fm-tbody");
    tbody.querySelectorAll(".fm-row-cb").forEach((cb) => {
      cb.onchange = (ev) => {
        ev.stopPropagation();
        if (cb.checked) fm.selected.add(cb.dataset.path);
        else fm.selected.delete(cb.dataset.path);
        render();
      };
    });
    tbody.querySelectorAll("[data-expand]").forEach((btn) => {
      btn.onclick = (ev) => { ev.stopPropagation(); toggleExpand(btn.dataset.expand); };
    });
    tbody.querySelectorAll("[data-open]").forEach((a) => {
      a.onclick = (ev) => {
        ev.preventDefault();
        if (a.dataset.dir === "1") loadDir(a.dataset.open);
        else openEditor(a.dataset.open);
      };
    });
    tbody.querySelectorAll("[data-act]").forEach((btn) => {
      btn.onclick = (ev) => {
        ev.stopPropagation();
        runSingleAction(btn.dataset.act, btn.dataset.path, btn.dataset.name, btn.dataset.mode);
      };
    });
    tbody.querySelectorAll("tr[data-path]").forEach((tr) => {
      tr.onclick = (ev) => {
        if (ev.target.closest("button,a,input")) return;
        fm.focusedIdx = Number(tr.dataset.idx);
        const p = tr.dataset.path;
        if (ev.ctrlKey || ev.metaKey) {
          if (fm.selected.has(p)) fm.selected.delete(p); else fm.selected.add(p);
        } else {
          fm.selected.clear(); fm.selected.add(p);
        }
        render();
      };
      tr.ondblclick = (ev) => {
        if (ev.target.closest("button,input")) return;
        const row = getFlatRows()[Number(tr.dataset.idx)];
        if (!row) return;
        if (row.entry.is_dir) loadDir(row.entry.path);
        else openEditor(row.entry.path);
      };
      tr.oncontextmenu = (ev) => {
        ev.preventDefault();
        const p = tr.dataset.path;
        if (!fm.selected.has(p)) { fm.selected.clear(); fm.selected.add(p); render(); }
        const row = getFlatRows().find((r) => r.entry.path === p);
        showContextMenu(ev.clientX, ev.clientY, row?.entry || null);
      };
    });
  }

  function bindGridEvents() {
    const wrap = $("fm-grid-wrap");
    wrap.querySelectorAll(".fm-row-cb").forEach((cb) => {
      cb.onclick = (ev) => ev.stopPropagation();
      cb.onchange = () => {
        if (cb.checked) fm.selected.add(cb.dataset.path); else fm.selected.delete(cb.dataset.path);
        render();
      };
    });
    wrap.querySelectorAll(".fm-grid-card").forEach((card) => {
      card.onclick = (ev) => {
        if (ev.target.closest("input")) return;
        const p = card.dataset.path;
        fm.focusedIdx = Number(card.dataset.idx);
        if (ev.ctrlKey || ev.metaKey) {
          if (fm.selected.has(p)) fm.selected.delete(p); else fm.selected.add(p);
        } else {
          fm.selected.clear(); fm.selected.add(p);
        }
        render();
      };
      card.ondblclick = () => {
        if (card.dataset.dir === "1") loadDir(card.dataset.path);
        else openEditor(card.dataset.path);
      };
      card.oncontextmenu = (ev) => {
        ev.preventDefault();
        const p = card.dataset.path;
        if (!fm.selected.has(p)) { fm.selected.clear(); fm.selected.add(p); render(); }
        const row = getFlatRows().find((r) => r.entry.path === p);
        showContextMenu(ev.clientX, ev.clientY, row?.entry || null);
      };
    });
  }

  async function toggleExpand(dirPath) {
    if (fm.expanded[dirPath]) {
      delete fm.expanded[dirPath];
      render();
      return;
    }
    fm.expanded[dirPath] = { loading: true, entries: [] };
    try {
      const d = await fm.core.api(`/api/files/list?path=${encodeURIComponent(dirPath)}`);
      fm.expanded[dirPath] = { loading: false, entries: d.entries || [] };
    } catch (e) {
      delete fm.expanded[dirPath];
      fm.core.toast(e.message);
    }
    render();
  }

  async function loadDir(targetPath) {
    try {
      const d = await fm.core.api(`/api/files/list?path=${encodeURIComponent(targetPath || "")}`);
      fm.path = d.path;
      fm.parent = d.parent || "/";
      fm.entries = d.entries || [];
      fm.expanded = {};
      fm.selected.clear();
      fm.focusedIdx = -1;
      localStorage.setItem("cp_file_path", fm.path);
      render();
    } catch (e) {
      fm.core.toast(e.message);
    }
  }

  // ---- CONTEXT MENU ----
  function hideContextMenu() {
    $("fm-ctx-menu")?.classList.add("hidden");
  }

  function showContextMenu(x, y, entry) {
    const menu = $("fm-ctx-menu");
    const items = [];
    if (entry && !entry.is_dir) {
      items.push({ label: "Edit File", kbd: "Shift+E", fn: () => openEditor(entry.path) });
    }
    if (entry && entry.is_dir) {
      items.push({ label: "Open Folder", kbd: "Enter", fn: () => loadDir(entry.path) });
    }
    if (entry) {
      items.push({ label: entry.is_dir ? "Download as ZIP" : "Download", kbd: "Shift+D", fn: () => downloadPaths([entry.path]) });
      items.push({ sep: true });
      items.push({ label: "Rename", kbd: "F2", fn: () => openRenameModal(entry.path, entry.name) });
      items.push({ label: "Copy", kbd: "Shift+C", fn: () => openCopyMoveModal([entry.path], false) });
      items.push({ label: "Move", kbd: "Shift+M", fn: () => openCopyMoveModal([entry.path], true) });
      items.push({ label: "Permissions (Chmod)", kbd: "", fn: () => openChmodModal(entry.path, entry.mode) });
      if (!entry.is_dir && isArchive(entry.name)) {
        items.push({ label: "Extract Archive", kbd: "", fn: () => extractArchive(entry.path) });
      } else {
        items.push({ label: "Compress (ZIP)", kbd: "", fn: () => compressPath(entry.path) });
      }
      items.push({ sep: true });
      items.push({ label: "Delete", kbd: "Del", danger: true, fn: () => confirmDelete([entry]) });
      items.push({ sep: true });
    }
    items.push({ label: "Create New Folder", kbd: "Shift+F", fn: openMkdirModal });
    items.push({ label: "Create New File", kbd: "Shift+N", fn: openNewFileModal });
    items.push({ label: "Upload Files", kbd: "Shift+U", fn: () => openUploadModal("files") });

    menu.innerHTML = items.map((it, i) => it.sep
      ? `<div class="fm-ctx-sep"></div>`
      : `<button class="fm-ctx-item ${it.danger ? "danger" : ""}" data-ci="${i}"><span class="fm-ctx-item-l">${esc(it.label)}</span>${it.kbd ? `<span class="fm-kbd">${esc(it.kbd)}</span>` : ""}</button>`
    ).join("");
    menu.classList.remove("hidden");
    const vw = window.innerWidth, vh = window.innerHeight;
    const rect = menu.getBoundingClientRect();
    menu.style.left = Math.min(x, vw - rect.width - 10) + "px";
    menu.style.top = Math.min(y, vh - rect.height - 10) + "px";

    menu.querySelectorAll("[data-ci]").forEach((btn) => {
      btn.onclick = () => { hideContextMenu(); items[Number(btn.dataset.ci)].fn(); };
    });
  }

  // ---- ACTIONS & MODALS ----
  function runSingleAction(act, path, name, mode) {
    if (act === "edit") openEditor(path);
    else if (act === "download") downloadPaths([path]);
    else if (act === "rename") openRenameModal(path, name);
    else if (act === "copy") openCopyMoveModal([path], false);
    else if (act === "move") openCopyMoveModal([path], true);
    else if (act === "chmod") openChmodModal(path, mode);
    else if (act === "zip") compressPath(path);
    else if (act === "extract") extractArchive(path);
    else if (act === "delete") confirmDelete([{ path, name }]);
  }

  function downloadPaths(paths) {
    paths.forEach((p, i) => {
      setTimeout(() => {
        const a = document.createElement("a");
        a.href = `/api/files/download?path=${encodeURIComponent(p)}`;
        a.download = "";
        document.body.appendChild(a);
        a.click();
        a.remove();
      }, i * 250);
    });
  }

  // Modern Code Editor Modal (Ezyro Style)
  async function openEditor(filePath) {
    try {
      const f = await fm.core.api(`/api/files/read?path=${encodeURIComponent(filePath)}`);
      const lang = detectLang(f.name);
      const backdrop = $("modal-backdrop");
      const box = backdrop.querySelector(".modal-box");
      box.classList.add("editor-box");
      box.innerHTML = `
        <div class="editor-header">
          <div class="editor-title-wrap">
            <h3>Edit File: ${esc(f.name)}</h3>
            <span class="editor-lang-badge">${esc(lang)}</span>
          </div>
          <div style="display:flex;gap:8px;align-items:center">
            <button id="ed-btn-fmt" class="btn small" title="Format code" style="color:var(--warn)">Format</button>
            <button id="ed-btn-x" class="btn-icon" aria-label="Close">✕</button>
          </div>
        </div>
        <div class="editor-body">
          <pre id="ed-gutter" class="editor-gutter">1</pre>
          <textarea id="ed-textarea" class="editor-textarea" spellcheck="false"></textarea>
        </div>
        <div class="editor-footer">
          <span id="ed-status" class="editor-status">Ready • ${esc(filePath)}</span>
          <div style="display:flex;gap:8px">
            <button id="ed-btn-cancel" class="btn small">Cancel</button>
            <button id="ed-btn-save" class="btn blue small">Save (Ctrl+S)</button>
            <button id="ed-btn-save-close" class="btn green small">Save &amp; Close</button>
          </div>
        </div>`;
      backdrop.classList.remove("hidden");

      const ta = $("ed-textarea");
      const gutter = $("ed-gutter");
      const status = $("ed-status");
      ta.value = f.content || "";

      function syncGutter() {
        const lines = ta.value.split("\n").length;
        let s = "";
        for (let i = 1; i <= lines; i++) s += i + "\n";
        gutter.textContent = s;
      }
      function updateCursor() {
        const before = ta.value.slice(0, ta.selectionStart);
        const ln = before.split("\n").length;
        const col = before.length - before.lastIndexOf("\n");
        status.textContent = `Ln ${ln}, Col ${col} • ${ta.value.length} chars`;
      }
      syncGutter();
      ta.oninput = () => { syncGutter(); updateCursor(); };
      ta.onscroll = () => { gutter.scrollTop = ta.scrollTop; };
      ta.onclick = updateCursor;
      ta.onkeyup = updateCursor;

      async function saveFile(andClose) {
        status.textContent = "Saving...";
        try {
          await fm.core.api("/api/files/write", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ path: filePath, content: ta.value }),
          });
          fm.core.toast(`Tersimpan: ${f.name}`);
          status.textContent = "Saved!";
          if (andClose) closeEditor();
          loadDir(fm.path);
        } catch (err) {
          status.textContent = "Error: " + err.message;
          fm.core.toast(err.message);
        }
      }

      function closeEditor() {
        box.classList.remove("editor-box");
        box.innerHTML = `<div class="modal-header"><h3 id="modal-title">Konfirmasi</h3><button id="modal-close" class="btn-icon" aria-label="Tutup">✕</button></div><div id="modal-body" class="modal-body"></div><div id="modal-footer" class="modal-footer"></div>`;
        $("modal-close").onclick = fm.core.closeModal;
        fm.core.closeModal();
      }

      ta.onkeydown = (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
          e.preventDefault(); saveFile(false);
        } else if (e.key === "Escape") {
          e.preventDefault(); closeEditor();
        } else if (e.key === "Tab") {
          e.preventDefault();
          const s = ta.selectionStart, end = ta.selectionEnd;
          ta.value = ta.value.substring(0, s) + "  " + ta.value.substring(end);
          ta.selectionStart = ta.selectionEnd = s + 2;
          syncGutter();
        }
      };

      $("ed-btn-fmt").onclick = () => {
        if (lang === "JSON") {
          try { ta.value = JSON.stringify(JSON.parse(ta.value), null, 2); syncGutter(); fm.core.toast("JSON diformat"); }
          catch (err) { fm.core.toast("JSON tidak valid: " + err.message); }
        } else {
          ta.value = ta.value.split("\n").map((l) => l.replace(/\s+$/, "")).join("\n");
          syncGutter();
          fm.core.toast("Trailing spaces dirapikan");
        }
      };
      $("ed-btn-x").onclick = closeEditor;
      $("ed-btn-cancel").onclick = closeEditor;
      $("ed-btn-save").onclick = () => saveFile(false);
      $("ed-btn-save-close").onclick = () => saveFile(true);
      ta.focus();
    } catch (e) {
      fm.core.toast(e.message);
    }
  }

  // 3-Mode Upload Modal (Ezyro Style)
  function openUploadModal(defaultMode = "files") {
    let selectedFiles = [];
    fm.core.showModal("Upload Files", `
      <p class="muted" style="margin-top:0">Upload files, folders, or archives to <code>${esc(fm.path)}</code></p>
      <div class="upload-mode-list">
        <label class="upload-mode-opt">
          <input type="radio" name="fm-up-mode" value="files" ${defaultMode === "files" ? "checked" : ""} />
          <div><b>Upload individual files</b><div class="muted small-text" style="margin:0">Pilih satu atau banyak file sekaligus</div></div>
        </label>
        <label class="upload-mode-opt">
          <input type="radio" name="fm-up-mode" value="folder" ${defaultMode === "folder" ? "checked" : ""} />
          <div><b>Upload entire folder</b><div class="muted small-text" style="margin:0">Upload seluruh folder beserta subfoldernya</div></div>
        </label>
        <label class="upload-mode-opt">
          <input type="radio" name="fm-up-mode" value="unzip" ${defaultMode === "unzip" ? "checked" : ""} />
          <div><b>Upload and extract archive</b><div class="muted small-text" style="margin:0">Upload .zip / .tar.gz / .tar lalu otomatis diekstrak</div></div>
        </label>
      </div>
      <div id="fm-up-drop" class="upload-drop-area">
        Klik di sini atau tarik &amp; lepas file
        <input type="file" id="fm-up-input-files" multiple hidden />
        <input type="file" id="fm-up-input-folder" webkitdirectory directory multiple hidden />
        <input type="file" id="fm-up-input-unzip" accept=".zip,.tar,.gz,.tgz" hidden />
      </div>
      <div id="fm-up-list" class="upload-file-list"></div>
    `, [
      { label: "Cancel upload", onClick: fm.core.closeModal },
      { label: "Start upload", cls: "blue", onClick: async () => {
        if (!selectedFiles.length) return fm.core.toast("Pilih file terlebih dahulu");
        const mode = document.querySelector('input[name="fm-up-mode"]:checked')?.value || "files";
        await performUpload(selectedFiles, mode === "unzip");
        fm.core.closeModal();
      }},
    ]);

    const drop = $("fm-up-drop");
    const listEl = $("fm-up-list");
    function setFiles(flist) {
      selectedFiles = Array.from(flist || []);
      listEl.innerHTML = selectedFiles.length
        ? `<b>${selectedFiles.length} file dipilih:</b><br/>` + selectedFiles.slice(0, 15).map((f) => `• ${esc(f.webkitRelativePath || f.name)} (${fm.core.fmtBytes(f.size)})`).join("<br/>") + (selectedFiles.length > 15 ? `<br/>... +${selectedFiles.length - 15} lainnya` : "")
        : "";
    }
    drop.onclick = () => {
      const mode = document.querySelector('input[name="fm-up-mode"]:checked')?.value || "files";
      if (mode === "folder") $("fm-up-input-folder").click();
      else if (mode === "unzip") $("fm-up-input-unzip").click();
      else $("fm-up-input-files").click();
    };
    $("fm-up-input-files").onchange = (e) => setFiles(e.target.files);
    $("fm-up-input-folder").onchange = (e) => setFiles(e.target.files);
    $("fm-up-input-unzip").onchange = (e) => setFiles(e.target.files);
    drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("dragover"); };
    drop.ondragleave = () => drop.classList.remove("dragover");
    drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove("dragover"); setFiles(e.dataTransfer.files); };
  }

  async function performUpload(files, unzip = false) {
    if (!files || !files.length) return;
    fm.core.toast(`Mengupload ${files.length} file...`);
    try {
      const fd = new FormData();
      fd.append("path", fm.path);
      if (unzip) fd.append("unzip", "1");
      for (const f of files) {
        fd.append("relpath", f.webkitRelativePath || f.name);
      }
      for (const f of files) {
        fd.append("file", f, f.name);
      }
      const r = await fm.core.api("/api/files/upload", { method: "POST", body: fd });
      if (unzip && r.extracted && r.extracted.length) {
        fm.core.toast(`Upload & ekstrak selesai (${r.count} file)`);
      } else {
        fm.core.toast(`Upload selesai (${r.count || files.length} file)`);
      }
      loadDir(fm.path);
    } catch (e) {
      fm.core.toast(e.message);
    }
  }

  function openNewFileModal() {
    fm.core.showModal("Create New File", `<label>Nama file baru<input type="text" id="fm-in-name" placeholder="index.html" /></label>`, [
      { label: "Batal", onClick: fm.core.closeModal },
      { label: "Buat File", cls: "blue", onClick: async () => {
        const n = $("fm-in-name").value.trim();
        if (!n) return;
        try {
          const full = (fm.path === "/" ? "" : fm.path) + "/" + n;
          await fm.core.api("/api/files/write", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ path: full, content: "" }) });
          fm.core.closeModal(); fm.core.toast(`File ${n} dibuat`); loadDir(fm.path);
        } catch (e) { fm.core.toast(e.message); }
      }},
    ]);
    setTimeout(() => $("fm-in-name")?.focus(), 40);
  }

  function openMkdirModal() {
    fm.core.showModal("Create New Folder", `<label>Nama folder baru<input type="text" id="fm-in-dir" placeholder="assets" /></label>`, [
      { label: "Batal", onClick: fm.core.closeModal },
      { label: "Buat Folder", cls: "blue", onClick: async () => {
        const n = $("fm-in-dir").value.trim();
        if (!n) return;
        try {
          await fm.core.api("/api/files/mkdir", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ path: fm.path, name: n }) });
          fm.core.closeModal(); fm.core.toast(`Folder ${n} dibuat`); loadDir(fm.path);
        } catch (e) { fm.core.toast(e.message); }
      }},
    ]);
    setTimeout(() => $("fm-in-dir")?.focus(), 40);
  }

  function openRenameModal(path, oldName) {
    fm.core.showModal("Rename", `<label>Nama baru untuk <code>${esc(oldName)}</code><input type="text" id="fm-in-ren" value="${esc(oldName)}" /></label>`, [
      { label: "Batal", onClick: fm.core.closeModal },
      { label: "Simpan", cls: "blue", onClick: async () => {
        const n = $("fm-in-ren").value.trim();
        if (!n || n === oldName) return fm.core.closeModal();
        try {
          await fm.core.api("/api/files/rename", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ path, new_name: n }) });
          fm.core.closeModal(); fm.core.toast("Berhasil diubah namanya"); loadDir(fm.path);
        } catch (e) { fm.core.toast(e.message); }
      }},
    ]);
    setTimeout(() => { const el = $("fm-in-ren"); if (el) { el.focus(); el.select(); } }, 40);
  }

  function openCopyMoveModal(paths, isMove) {
    const title = isMove ? `Move ${paths.length} item(s)` : `Copy ${paths.length} item(s)`;
    fm.core.showModal(title, `<label>Direktori tujuan<input type="text" id="fm-in-dst" value="${esc(fm.path)}" /></label>`, [
      { label: "Batal", onClick: fm.core.closeModal },
      { label: isMove ? "Pindahkan" : "Salin", cls: "blue", onClick: async () => {
        const dst = $("fm-in-dst").value.trim();
        if (!dst) return;
        try {
          for (const src of paths) {
            await fm.core.api("/api/files/copy_move", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ src, dst_dir: dst, move: isMove }) });
          }
          fm.core.closeModal();
          fm.core.toast(isMove ? `${paths.length} item dipindahkan` : `${paths.length} item disalin`);
          loadDir(fm.path);
        } catch (e) { fm.core.toast(e.message); }
      }},
    ]);
    setTimeout(() => $("fm-in-dst")?.focus(), 40);
  }

  function openChmodModal(path, curMode) {
    fm.core.showModal("Change Permissions (Chmod)", `<label>Permission oktal (mis. 755 atau 644)<input type="text" id="fm-in-chmod" value="${esc(curMode || "644")}" /></label>`, [
      { label: "Batal", onClick: fm.core.closeModal },
      { label: "Ubah", cls: "blue", onClick: async () => {
        const mode = $("fm-in-chmod").value.trim();
        if (!mode) return;
        try {
          await fm.core.api("/api/files/chmod", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ path, mode }) });
          fm.core.closeModal(); fm.core.toast(`Permission diubah ke ${mode}`); loadDir(fm.path);
        } catch (e) { fm.core.toast(e.message); }
      }},
    ]);
    setTimeout(() => $("fm-in-chmod")?.focus(), 40);
  }

  async function compressPath(path) {
    fm.core.toast("Mengompres ZIP...");
    try {
      const r = await fm.core.api("/api/files/compress", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ path, format: "zip" }) });
      fm.core.toast(`Dibuat: ${r.output}`);
      loadDir(fm.path);
    } catch (e) { fm.core.toast(e.message); }
  }

  async function extractArchive(path) {
    fm.core.toast("Mengekstrak arsip...");
    try {
      const r = await fm.core.api("/api/files/extract", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ path, dest: fm.path }) });
      fm.core.toast(r.output || "Selesai diekstrak");
      loadDir(fm.path);
    } catch (e) { fm.core.toast(e.message); }
  }

  function confirmDelete(entries) {
    if (!entries.length) return;
    const names = entries.map((e) => `<code>${esc(e.name)}</code>`).slice(0, 8).join(", ") + (entries.length > 8 ? ` (+${entries.length - 8})` : "");
    fm.core.showModal("Delete Confirmation", `<p>Hapus permanen <b>${entries.length}</b> item berikut?</p><p>${names}</p>`, [
      { label: "Batal", onClick: fm.core.closeModal },
      { label: "Hapus Permanen", cls: "danger", onClick: async () => {
        try {
          for (const e of entries) {
            await fm.core.api(`/api/files/delete?path=${encodeURIComponent(e.path)}`, { method: "DELETE" });
          }
          fm.core.closeModal();
          fm.core.toast(`${entries.length} item dihapus`);
          loadDir(fm.path);
        } catch (err) { fm.core.toast(err.message); }
      }},
    ]);
  }

  function openShortcutsModal() {
    const shortcuts = [
      ["Navigate up / down", "↑ / ↓"], ["Expand / collapse folder", "→ / ←"],
      ["Open folder / Edit file", "Enter"], ["Parent folder", "Backspace"],
      ["Toggle select", "Space"], ["Select / Deselect all", "Shift+A"],
      ["Upload files", "Shift+U"], ["New file", "Shift+N"],
      ["New folder", "Shift+F"], ["Edit selected file", "Shift+E"],
      ["Download selected", "Shift+D"], ["Copy selected", "Shift+C"],
      ["Move selected", "Shift+M"], ["Rename focused item", "F2"],
      ["Delete selected", "Delete"], ["Refresh directory", "Shift+R"],
      ["Focus search", "/"], ["Context menu", "Shift+F10"],
      ["Save in editor", "Ctrl+S"], ["Close dialog", "Esc"],
    ];
    fm.core.showModal("Keyboard Shortcuts", `<div class="kbd-grid">${shortcuts.map(([l, k]) => `<div class="kbd-row"><span>${l}</span><span class="fm-kbd">${k}</span></div>`).join("")}</div>`, [
      { label: "Tutup", cls: "blue", onClick: fm.core.closeModal },
    ]);
  }

  // ---- INIT & BINDINGS ----
  function init(core) {
    fm.core = core;
    document.addEventListener("click", hideContextMenu);

    // Sidebar Quick Access & Actions
    $("fm-qa-home").onclick = () => loadDir("/root");
    $("fm-qa-www").onclick = () => loadDir("/var/www");
    $("fm-qa-upload").onclick = () => openUploadModal("files");
    $("fm-qa-unzip").onclick = () => openUploadModal("unzip");
    $("fm-qa-mkdir").onclick = openMkdirModal;
    $("fm-qa-newfile").onclick = openNewFileModal;
    $("fm-act-refresh").onclick = () => loadDir(fm.path);
    $("fm-act-selall").onclick = () => toggleSelectAll();
    $("fm-pref-theme").onclick = () => {
      const cur = document.documentElement.getAttribute("data-theme") || "dark";
      const next = cur === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("cp_theme", next);
    };
    $("fm-pref-view").onclick = () => {
      fm.view = fm.view === "list" ? "grid" : "list";
      localStorage.setItem("fm_view", fm.view);
      render();
    };
    $("fm-pref-reset").onclick = () => {
      fm.view = "list"; fm.sortBy = "name"; fm.sortDir = "asc"; fm.search = "";
      $("fm-search").value = "";
      localStorage.removeItem("fm_view"); localStorage.removeItem("fm_sort_by"); localStorage.removeItem("fm_sort_dir");
      render(); fm.core.toast("Pengaturan File Manager direset");
    };

    // Toolbar buttons
    $("fm-btn-help").onclick = openShortcutsModal;
    $("fm-view-grid").onclick = () => { fm.view = "grid"; localStorage.setItem("fm_view", "grid"); render(); };
    $("fm-view-list").onclick = () => { fm.view = "list"; localStorage.setItem("fm_view", "list"); render(); };
    $("fm-btn-upload").onclick = () => openUploadModal("files");
    $("fm-btn-newfile").onclick = openNewFileModal;
    $("fm-btn-mkdir").onclick = openMkdirModal;
    $("fm-btn-edit").onclick = () => { const s = getSelectedEntries(); if (s[0] && !s[0].is_dir) openEditor(s[0].path); };
    $("fm-btn-download").onclick = () => downloadPaths(Array.from(fm.selected));
    $("fm-btn-copy").onclick = () => openCopyMoveModal(Array.from(fm.selected), false);
    $("fm-btn-move").onclick = () => openCopyMoveModal(Array.from(fm.selected), true);
    $("fm-btn-delete").onclick = () => confirmDelete(getSelectedEntries());

    $("fm-search").oninput = (e) => { fm.search = e.target.value; render(); };
    $("fm-select-all").onchange = (e) => toggleSelectAll(e.target.checked);

    // Click statusbar path pill to jump directly to any path
    $("fm-stat-path").style.cursor = "pointer";
    $("fm-stat-path").title = "Klik untuk lompat ke path tertentu";
    $("fm-stat-path").onclick = () => {
      fm.core.showModal("Go to Path", `<label>Masukkan path direktori<input type="text" id="fm-in-go" value="${esc(fm.path)}" /></label>`, [
        { label: "Batal", onClick: fm.core.closeModal },
        { label: "Buka", cls: "blue", onClick: () => { const v = $("fm-in-go").value.trim(); fm.core.closeModal(); if (v) loadDir(v); } },
      ]);
      setTimeout(() => $("fm-in-go")?.focus(), 40);
    };

    // Sortable headers
    document.querySelectorAll(".fm-table th.sortable").forEach((th) => {
      th.onclick = () => {
        const key = th.dataset.sort;
        if (fm.sortBy === key) fm.sortDir = fm.sortDir === "asc" ? "desc" : "asc";
        else { fm.sortBy = key; fm.sortDir = "asc"; }
        localStorage.setItem("fm_sort_by", fm.sortBy);
        localStorage.setItem("fm_sort_dir", fm.sortDir);
        render();
      };
    });

    // Drag & Drop upload on entire workspace
    const ws = $("fm-workspace");
    ws.ondragover = (e) => { e.preventDefault(); ws.classList.add("dragover"); };
    ws.ondragleave = (e) => { if (e.target === ws) ws.classList.remove("dragover"); };
    ws.ondrop = (e) => {
      e.preventDefault(); ws.classList.remove("dragover");
      if (e.dataTransfer.files && e.dataTransfer.files.length) performUpload(Array.from(e.dataTransfer.files), false);
    };
    ws.oncontextmenu = (e) => {
      if (e.target.closest("tr[data-path], .fm-grid-card")) return;
      e.preventDefault();
      showContextMenu(e.clientX, e.clientY, null);
    };

    // Keyboard shortcuts (only when Files tab is active & no modal/input focused)
    document.addEventListener("keydown", (e) => {
      if (!$("tab-files")?.classList.contains("active")) return;
      if (!$("modal-backdrop")?.classList.contains("hidden")) return;
      if (["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) {
        if (e.key === "Escape") document.activeElement.blur();
        return;
      }
      const rows = getFlatRows();
      const focused = rows[fm.focusedIdx]?.entry;
      if (e.key === "/") { e.preventDefault(); $("fm-search").focus(); }
      else if (e.key === "?") { e.preventDefault(); openShortcutsModal(); }
      else if (e.key === "ArrowDown") { e.preventDefault(); fm.focusedIdx = Math.min(rows.length - 1, fm.focusedIdx + 1); render(); }
      else if (e.key === "ArrowUp") { e.preventDefault(); fm.focusedIdx = Math.max(0, fm.focusedIdx - 1); render(); }
      else if (e.key === "ArrowRight" && focused?.is_dir && !fm.expanded[focused.path]) { e.preventDefault(); toggleExpand(focused.path); }
      else if (e.key === "ArrowLeft" && focused?.is_dir && fm.expanded[focused.path]) { e.preventDefault(); toggleExpand(focused.path); }
      else if (e.key === "Enter" && focused) { e.preventDefault(); focused.is_dir ? loadDir(focused.path) : openEditor(focused.path); }
      else if (e.key === "Backspace") { e.preventDefault(); loadDir(fm.parent); }
      else if (e.key === " " && focused) { e.preventDefault(); fm.selected.has(focused.path) ? fm.selected.delete(focused.path) : fm.selected.add(focused.path); render(); }
      else if (e.key === "F2" && focused) { e.preventDefault(); openRenameModal(focused.path, focused.name); }
      else if (e.key === "Delete" && fm.selected.size) { e.preventDefault(); confirmDelete(getSelectedEntries()); }
      else if (e.shiftKey && e.key === "F10") { e.preventDefault(); showContextMenu(280, 180, focused || null); }
      else if (e.shiftKey && e.key.toLowerCase() === "a") { e.preventDefault(); toggleSelectAll(); }
      else if (e.shiftKey && e.key.toLowerCase() === "u") { e.preventDefault(); openUploadModal("files"); }
      else if (e.shiftKey && e.key.toLowerCase() === "n") { e.preventDefault(); openNewFileModal(); }
      else if (e.shiftKey && e.key.toLowerCase() === "f") { e.preventDefault(); openMkdirModal(); }
      else if (e.shiftKey && e.key.toLowerCase() === "e" && focused && !focused.is_dir) { e.preventDefault(); openEditor(focused.path); }
      else if (e.shiftKey && e.key.toLowerCase() === "d" && fm.selected.size) { e.preventDefault(); downloadPaths(Array.from(fm.selected)); }
      else if (e.shiftKey && e.key.toLowerCase() === "c" && fm.selected.size) { e.preventDefault(); openCopyMoveModal(Array.from(fm.selected), false); }
      else if (e.shiftKey && e.key.toLowerCase() === "m" && fm.selected.size) { e.preventDefault(); openCopyMoveModal(Array.from(fm.selected), true); }
      else if (e.shiftKey && e.key.toLowerCase() === "r") { e.preventDefault(); loadDir(fm.path); }
    });
  }

  function toggleSelectAll(force) {
    const rows = getFlatRows();
    const shouldSelect = typeof force === "boolean" ? force : fm.selected.size < rows.length;
    fm.selected.clear();
    if (shouldSelect) rows.forEach((r) => fm.selected.add(r.entry.path));
    render();
  }

  window.FM = { init, load: loadDir };
})();
