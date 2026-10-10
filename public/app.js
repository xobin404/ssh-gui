/* ============================================================
   SSH GUI 前端
   ============================================================ */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

/* ---------------- 编码工具 ---------------- */
const _enc = new TextEncoder();
function b64ToBytes(b64) {
  const bin = atob(b64), n = bin.length, a = new Uint8Array(n);
  for (let i = 0; i < n; i++) a[i] = bin.charCodeAt(i);
  return a;
}
function bytesToB64(bytes) {
  let s = ''; const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
  }
  return btoa(s);
}
function strToB64(str) { return bytesToB64(_enc.encode(str)); }
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}
function fmtSize(b) {
  if (b == null) return '';
  if (b < 1024) return b + ' B';
  const u = ['KB', 'MB', 'GB', 'TB'];
  let i = -1;
  do { b /= 1024; i++; } while (b >= 1024 && i < u.length - 1);
  return b.toFixed(b < 10 ? 1 : 0) + ' ' + u[i];
}
function fmtTime(ms) {
  if (!ms) return '';
  const d = new Date(ms), p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
function uid(p) { return p + '_' + Math.random().toString(36).slice(2, 10); }

/* ---------------- Toast ---------------- */
function toast(message, level = 'info', title = '') {
  const box = $('#toasts');
  const el = document.createElement('div');
  el.className = 'toast ' + level;
  el.innerHTML = (title ? `<div class="tt">${esc(title)}</div>` : '') + esc(message);
  box.appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity .3s'; }, 5200);
  setTimeout(() => el.remove(), 5600);
}

/* ============================================================
   WebSocket 客户端
   ============================================================ */
const WS = {
  sock: null, ready: false, attempts: 0,
  pending: new Map(),           // reqId -> {resolve,reject,timer}
  events: new Map(),            // type -> [fn]
  queue: [],

  url() { return (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/ws'; },

  connect() {
    if (this.sock && (this.sock.readyState === 0 || this.sock.readyState === 1)) return;
    const sock = new WebSocket(this.url());
    this.sock = sock;
    sock.onopen = () => {
      this.ready = true; this.attempts = 0;
      $('#connState').classList.add('on');
      $('#connState').querySelector('span').textContent = '后端已连接';
      while (this.queue.length) sock.send(JSON.stringify(this.queue.shift()));
    };
    sock.onclose = () => {
      this.ready = false;
      $('#connState').classList.remove('on');
      $('#connState').querySelector('span').textContent = '后端已断开';
      // 失败所有等待
      for (const [, p] of this.pending) { clearTimeout(p.timer); p.reject(new Error('后端连接已断开')); }
      this.pending.clear();
      if (this.attempts++ < 20) setTimeout(() => this.connect(), 1200);
    };
    sock.onerror = () => {};
    sock.onmessage = (ev) => {
      let m; try { m = JSON.parse(ev.data); } catch { return; }
      if (m.reqId && this.pending.has(m.reqId)) {
        const p = this.pending.get(m.reqId);
        this.pending.delete(m.reqId);
        clearTimeout(p.timer);
        if (m.t === 'error') p.reject(new Error(m.message));
        else p.resolve(m);
        return;
      }
      const list = this.events.get(m.t);
      if (list) for (const fn of list) { try { fn(m); } catch (e) { console.error(e); } }
    };
  },

  send(obj) {
    const s = JSON.stringify(obj);
    if (this.ready) this.sock.send(s);
    else this.queue.push(s);
  },

  rpc(type, payload = {}, timeout = 90000) {
    return new Promise((resolve, reject) => {
      const reqId = uid('r');
      const timer = setTimeout(() => {
        this.pending.delete(reqId);
        reject(new Error(`请求超时: ${type}`));
      }, timeout);
      this.pending.set(reqId, { resolve, reject, timer });
      this.send(Object.assign({ t: type, reqId }, payload));
    });
  },

  on(type, fn) {
    if (!this.events.has(type)) this.events.set(type, []);
    this.events.get(type).push(fn);
  },
};

/* ============================================================
   会话
   ============================================================ */
const sessions = new Map();
let activeId = null;

/** 全局只注册一次的后端事件处理 */
function registerGlobalHandlers() {
  WS.on('output', (m) => {
    const s = sessions.get(m.sessionId);
    if (s && s.term) s.term.write(b64ToBytes(m.data));
  });
  WS.on('notice', (m) => {
    const s = sessions.get(m.sessionId);
    const lv = m.level === 'error' ? 'error' : m.level === 'success' ? 'success' : 'info';
    if (m.level !== 'info') toast(m.message, lv, s ? s.label : '');
    if (s && s.term && m.level === 'error') {
      s.term.writeln('\r\n\x1b[31m✖ ' + m.message + '\x1b[0m\r');
    }
  });
  WS.on('shell-ready', (m) => {
    const s = sessions.get(m.sessionId);
    if (!s) return;
    s.status = 'ok';
    renderTabs();
    detectOs(s);
    if (m.sessionId === activeId && $('#view-files').classList.contains('active')) syncFilesView();
  });
  WS.on('closed', (m) => {
    const s = sessions.get(m.sessionId);
    if (!s) return;
    s.status = 'err';
    renderTabs();
    if (s.term) s.term.writeln('\r\n\x1b[31m● 连接已断开\x1b[0m\r\n');
  });
}

function activeSession() { return activeId ? sessions.get(activeId) : null; }

function setActive(id) {
  if (id !== activeId) {
    // 切换会话时，屏幕监控与自定义命令的远端系统判断都要重置
    stopScreen();
    screenState.probe = null;
    screenState.method = null;
    screenState.frames = 0;
  }
  activeId = id;
  for (const [sid, s] of sessions) {
    const on = sid === id;
    s.tabEl.classList.toggle('active', on);
    if (s.hostEl) s.hostEl.style.display = on ? '' : 'none';
  }
  const s = sessions.get(id);
  $('#termEmpty').style.display = s ? 'none' : 'flex';
  $('#termTarget').textContent = s ? s.label : '—';
  $('#viewHint').textContent = s ? s.label : '';
  if (s) {
    setTimeout(() => { try { s.fit.fit(); s.term.focus(); } catch {} }, 30);
    if (s.status === 'ok') syncFilesView();
  }
  renderTabs();
}

function renderTabs() {
  const box = $('#tabs');
  box.innerHTML = '';
  for (const [sid, s] of sessions) {
    const el = document.createElement('div');
    el.className = 'tab ' + (s.status || '');
    el.innerHTML = `<span class="dot"></span><span>${esc(s.label)}</span><span class="x">×</span>`;
    el.onclick = (e) => {
      if (e.target.classList.contains('x')) { closeSession(sid); return; }
      setActive(sid);
    };
    s.tabEl = el;
    box.appendChild(el);
  }
}

const THEME = {
  background: '#14151c', foreground: '#c0caf5', cursor: '#7aa2f7',
  selectionBackground: '#33467c',
  black: '#414868', red: '#f7768e', green: '#9ece6a', yellow: '#e0af68',
  blue: '#7aa2f7', magenta: '#bb9af7', cyan: '#7dcfff', white: '#a9b1d6',
  brightBlack: '#565f89', brightRed: '#f7768e', brightGreen: '#9ece6a',
  brightYellow: '#e0af68', brightBlue: '#7aa2f7', brightMagenta: '#bb9af7',
  brightCyan: '#7dcfff', brightWhite: '#c0caf5',
};

function makeTerminal(session) {
  const host = document.createElement('div');
  host.className = 'term-host';
  host.style.display = 'none';
  $('#termWrap').appendChild(host);
  session.hostEl = host;

  const term = new window.Terminal({
    fontFamily: "'Cascadia Mono','JetBrains Mono',Consolas,monospace",
    fontSize: 13,
    lineHeight: 1.15,
    cursorBlink: true,
    scrollback: 8000,
    allowProposedApi: true,
    theme: THEME,
  });
  const fit = new window.FitAddon.FitAddon();
  term.loadAddon(fit);
  try {
    if (window.WebLinksAddon) term.loadAddon(new window.WebLinksAddon.WebLinksAddon());
  } catch {}
  term.open(host);
  session.term = term;
  session.fit = fit;

  term.onData((d) => WS.send({ t: 'input', sessionId: session.id, data: strToB64(d) }));
  term.onResize(({ cols, rows }) => {
    session.cols = cols; session.rows = rows;
    WS.send({ t: 'resize', sessionId: session.id, cols, rows });
  });
  requestAnimationFrame(() => { try { fit.fit(); } catch {} });
}

async function createSession(cfg) {
  const id = uid('s');
  const session = {
    id, cfg,
    label: cfg.label || `${cfg.username || 'root'}@${cfg.host}`,
    status: '', cols: 80, rows: 24,
    sftpCwd: null, os: null, fwd: [],
  };
  sessions.set(id, session);
  renderTabs();
  makeTerminal(session);
  setActive(id);

  session.term.writeln('\x1b[38;5;75m● 正在连接 ' + session.label + ' …\x1b[0m\r');

  try {
    await WS.rpc('connect', {
      sessionId: id,
      config: cfg,
      openShell: true,
      cols: session.cols, rows: session.rows,
    }, 40000);
  } catch (e) {
    session.status = 'err';
    renderTabs();
    session.term.writeln('\r\n\x1b[31m✖ 连接失败: ' + esc(e.message) + '\x1b[0m\r\n');
    toast('连接失败: ' + e.message, 'error', session.label);
  }
  return session;
}

function closeSession(id) {
  const s = sessions.get(id);
  if (!s) return;
  WS.send({ t: 'disconnect', sessionId: id });
  try { s.term.dispose(); } catch {}
  if (s.hostEl) s.hostEl.remove();
  sessions.delete(id);
  const rest = [...sessions.keys()];
  setActive(rest.length ? rest[rest.length - 1] : null);
}

/* ============================================================
   连接配置
   ============================================================ */
let profiles = [];
let editingProfileId = null;

async function loadProfiles() {
  try {
    profiles = await (await fetch('/api/profiles')).json();
  } catch { profiles = []; }
  renderProfiles();
}

function renderProfiles() {
  const box = $('#profileList');
  box.innerHTML = '';
  if (!profiles.length) {
    box.innerHTML = '<div style="padding:12px;color:var(--fg3);font-size:11px;text-align:center">还没有保存的连接<br>点右上 + 新建</div>';
    return;
  }
  for (const p of profiles) {
    const el = document.createElement('div');
    el.className = 'profile';
    el.innerHTML = `
      <div class="ico">${p.authType === 'key' ? '🔑' : p.authType === 'agent' ? '🤖' : '🔒'}</div>
      <div class="meta">
        <div class="nm">${esc(p.label || p.host)}</div>
        <div class="sub">${esc((p.username || '') + '@' + p.host + ':' + (p.port || 22))}</div>
      </div>
      <button class="del" title="删除">×</button>`;
    el.onclick = (e) => {
      if (e.target.classList.contains('del')) {
        e.stopPropagation();
        fetch('/api/profiles/' + p.id, { method: 'DELETE' }).then(loadProfiles);
        return;
      }
      openConnModal(p);
    };
    box.appendChild(el);
  }
}

function openConnModal(profile) {
  editingProfileId = profile ? profile.id : null;
  $('#connTitle').textContent = profile ? '连接到 ' + (profile.label || profile.host) : '新建 SSH 连接';
  $('#fHost').value = profile?.host || '';
  $('#fPort').value = profile?.port || '';
  $('#fUser').value = profile?.username || '';
  $('#fLabel').value = profile?.label || '';
  $('#fAuth').value = profile?.authType || 'auto';
  $('#fPassword').value = profile?.password || '';
  $('#fKeyPath').value = profile?.privateKeyPath || '';
  $('#fKeyText').value = profile?.privateKey || '';
  $('#fPassphrase').value = profile?.passphrase || '';
  $('#fLegacy').checked = !!profile?.legacy;
  $('#fIgnoreHostKey').checked = !!profile?.ignoreHostKey;
  $('#fUseSshConfig').checked = profile ? profile.useSshConfig !== false : true;
  $('#fSaveSecret').checked = !!(profile && (profile.password || profile.passphrase));
  $('#fSshHost').value = '';
  syncAuthRows();
  $('#connModal').classList.add('on');
  setTimeout(() => $('#fHost').focus(), 50);
}

function syncAuthRows() {
  const a = $('#fAuth').value;
  $('#rowPassword').style.display = (a === 'key' && !$('#fKeyPath').value) ? 'none' : '';
  $('#rowKeyPath').style.display = a === 'key' ? '' : 'none';
  $('#rowKeyText').style.display = a === 'key' ? '' : 'none';
  $('#rowPassphrase').style.display = a === 'key' ? '' : 'none';
  const pw = $('#rowPassword').querySelector('input');
  if (pw) {
    pw.placeholder = a === 'password'
      ? 'SSH 登录密码'
      : '（可选）密码，作为备选认证方式';
  }
}

/* ---------- ~/.ssh/config 主机列表 ---------- */
let sshHosts = [];

async function loadSshHosts() {
  try {
    const r = await (await fetch('/api/ssh-hosts')).json();
    sshHosts = r.hosts || [];
    const sel = $('#fSshHost');
    sel.innerHTML = '<option value="">— 不使用 —</option>';
    for (const h of sshHosts) {
      const o = document.createElement('option');
      o.value = h.alias;
      o.textContent = `${h.alias}  →  ${h.user ? h.user + '@' : ''}${h.hostName}:${h.port}` +
        (h.identityFile ? '  🔑' : '') + (h.proxyJump ? '  ⤳' + h.proxyJump : '');
      sel.appendChild(o);
    }
    $('#rowSshHost').style.display = sshHosts.length ? '' : 'none';
    return r;
  } catch {
    $('#rowSshHost').style.display = 'none';
    return null;
  }
}

function applySshHost(alias) {
  const h = sshHosts.find((x) => x.alias === alias);
  if (!h) return;
  $('#fHost').value = h.alias;
  $('#fPort').value = h.port && h.port !== 22 ? h.port : '';
  $('#fUser').value = h.user || '';
  if (!$('#fLabel').value) $('#fLabel').value = h.alias;
  if (h.identityFile) {
    $('#fAuth').value = 'key';
    $('#fKeyPath').value = h.identityFile;
  } else if ($('#fAuth').value === 'key') {
    $('#fAuth').value = 'auto';
  }
  syncAuthRows();
  toast(`已套用 ~/.ssh/config 中 ${h.alias} 的设置`, 'info');
}

async function submitConn() {
  const host = $('#fHost').value.trim();
  if (!host) { toast('请填写主机地址', 'warn'); return; }

  const authType = $('#fAuth').value;
  const keepSecret = $('#fSaveSecret').checked;
  const portRaw = $('#fPort').value.trim();
  const cfg = {
    host,
    port: portRaw ? Number(portRaw) : null,
    username: $('#fUser').value.trim() || '',
    label: $('#fLabel').value.trim() || '',
    authType,
    legacy: $('#fLegacy').checked,
    ignoreHostKey: $('#fIgnoreHostKey').checked,
    useSshConfig: $('#fUseSshConfig').checked,
  };
  if (authType !== 'key') cfg.password = $('#fPassword').value;
  if (authType === 'key') {
    cfg.privateKeyPath = $('#fKeyPath').value.trim();
    cfg.privateKey = $('#fKeyText').value.trim();
    cfg.passphrase = $('#fPassphrase').value;
    cfg.password = $('#fPassword').value;
    if (!cfg.privateKeyPath && !cfg.privateKey) { toast('请填写私钥路径或粘贴私钥内容', 'warn'); return; }
  }

  if ($('#fSave').checked) {
    const p = Object.assign({}, cfg, { id: editingProfileId || undefined });
    if (editingProfileId) p.id = editingProfileId;
    if (!keepSecret) { delete p.password; delete p.passphrase; }
    try {
      const r = await (await fetch('/api/profiles', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ profile: p }),
      })).json();
      if (!r.ok) throw new Error(r.error);
      editingProfileId = r.profile.id;
      await loadProfiles();
    } catch (e) { toast('保存配置失败: ' + e.message, 'error'); }
  }

  $('#connModal').classList.remove('on');
  await createSession(cfg);
}

/* ============================================================
   视图切换
   ============================================================ */
const views = ['terminal', 'files', 'commands', 'monitor', 'screen', 'forward'];
function switchView(name) {
  for (const v of views) {
    $('#view-' + v).classList.toggle('active', v === name);
  }
  $$('#viewNav button').forEach(b => b.classList.toggle('active', b.dataset.view === name));
  if (name !== 'screen') stopScreen();
  if (name === 'terminal') { const s = activeSession(); if (s) setTimeout(() => { s.fit.fit(); s.term.focus(); }, 30); }
  if (name === 'files') syncFilesView();
  if (name === 'monitor') refreshMonitor();
  if (name === 'screen') probeScreen(false);
  if (name === 'forward') refreshForwards();
}

/* ============================================================
   文件管理（SFTP）
   ============================================================ */
async function syncFilesView() {
  const s = activeSession();
  if (!s) { $('#fsList').innerHTML = '<div class="fs-empty">请先连接一个会话</div>'; return; }
  if (s.status !== 'ok') { $('#fsList').innerHTML = '<div class="fs-empty">会话尚未连接完成…</div>'; return; }
  if (!s.sftpCwd) {
    try {
      const r = await WS.rpc('sftp', { sessionId: s.id, op: 'list', path: '.' });
      s.sftpCwd = r.data.path;
    } catch (e) {
      $('#fsList').innerHTML = '<div class="fs-empty">SFTP 不可用：' + esc(e.message) + '</div>';
      return;
    }
  }
  fsGo(s.sftpCwd);
}

async function fsGo(path) {
  const s = activeSession();
  if (!s) return;
  if (s.status !== 'ok') { $('#fsList').innerHTML = '<div class="fs-empty">会话尚未连接完成…</div>'; return; }
  fsSearchState.active = false;
  $('#fsSearchInfo').hidden = true;
  $('#fsPath').value = path;
  $('#fsList').innerHTML = '<div class="fs-empty">读取中…</div>';
  try {
    const r = await WS.rpc('sftp', { sessionId: s.id, op: 'list', path });
    s.sftpCwd = r.data.path;
    $('#fsPath').value = r.data.path;
    renderFsList(r.data.entries, r.data.path);
  } catch (e) {
    $('#fsList').innerHTML = '<div class="fs-empty">打开失败：' + esc(e.message) + '</div>';
  }
}

function renderFsList(entries, base) {
  const box = $('#fsList');
  if (!entries.length) { box.innerHTML = '<div class="fs-empty">空目录</div>'; return; }
  box.innerHTML = '';
  for (const e of entries) {
    const row = document.createElement('div');
    row.className = 'fs-row' + (e.isDir ? ' dir' : '') + (e.isLink ? ' link' : '');
    const full = (base.replace(/\/+$/, '') + '/' + e.name);
    row.innerHTML = `
      <div class="nm">${e.isDir ? '📁' : '📄'} ${esc(e.name)}</div>
      <div class="sz">${e.isDir ? '—' : fmtSize(e.size)}</div>
      <div class="mt">${fmtTime(e.mtime)}</div>
      <div class="pm">${esc(e.modeStr)}</div>
      <div class="act"></div>`;
    const act = row.querySelector('.act');

    if (e.isDir) {
      act.appendChild(mkBtn('打开', () => fsGo(full)));
    } else {
      act.appendChild(mkBtn('编辑', () => editFile(full, e.name)));
      act.appendChild(mkBtn('下载', () => downloadFile(full, e.name)));
    }
    act.appendChild(mkBtn('重命名', async () => {
      const to = prompt('重命名为：', e.name);
      if (!to || to === e.name) return;
      const dst = base.replace(/\/+$/, '') + '/' + to;
      try {
        await WS.rpc('sftp', { sessionId: activeId, op: 'rename', from: full, to: dst });
        toast('已重命名 ' + e.name, 'success'); fsGo(base);
      } catch (err) { toast('重命名失败: ' + err.message, 'error'); }
    }));
    act.appendChild(mkBtn('删除', async () => {
      if (!confirm(`确定删除 ${e.isDir ? '目录' : '文件'} ${e.name}${e.isDir ? ' 及其全部内容' : ''}？`)) return;
      try {
        await WS.rpc('sftp', { sessionId: activeId, op: 'delete', path: full, isDir: e.isDir });
        toast('已删除 ' + e.name, 'success'); fsGo(base);
      } catch (err) { toast('删除失败: ' + err.message, 'error'); }
    }));

    row.querySelector('.nm').onclick = () => { if (e.isDir) fsGo(full); else editFile(full, e.name); };
    box.appendChild(row);
  }
}

function mkBtn(text, fn) {
  const b = document.createElement('button');
  b.textContent = text;
  b.onclick = fn;
  return b;
}

/* ------------------------------------------------------------
   高级搜索：模糊匹配 + 忽略大小写
   ------------------------------------------------------------ */
let fsSearchState = { active: false, results: [], info: null, query: '', caseSensitive: false };

/** 把命中的连续子串高亮出来 */
function highlightName(name, query, caseSensitive) {
  if (!query) return esc(name);
  const hay = caseSensitive ? name : name.toLowerCase();
  const needle = caseSensitive ? query : query.toLowerCase();
  const idx = hay.indexOf(needle);
  if (idx < 0) return esc(name);
  return esc(name.slice(0, idx))
    + '<mark>' + esc(name.slice(idx, idx + needle.length)) + '</mark>'
    + esc(name.slice(idx + needle.length));
}

async function doFsSearch() {
  const s = activeSession();
  if (!s) { toast('请先连接会话', 'warn'); return; }
  if (s.status !== 'ok') { toast('会话尚未连接完成', 'warn'); return; }
  const q = $('#fsSearch').value.trim();
  if (!q) { toast('请输入搜索关键词', 'warn'); return; }

  const btn = $('#fsSearchBtn');
  const oldLabel = btn.textContent;
  btn.disabled = true;
  btn.textContent = '搜索中…';
  $('#fsSearchInfo').hidden = false;
  $('#fsSearchInfo').innerHTML = `正在 <b>${esc(s.sftpCwd || '.')}</b> 下递归搜索 <b>${esc(q)}</b> …（深度越大越慢）`;
  $('#fsList').innerHTML = '<div class="fs-empty">搜索中…</div>';

  try {
    const r = await WS.rpc('sftp', {
      sessionId: s.id,
      op: 'search',
      root: s.sftpCwd || '.',
      query: q,
      caseSensitive: $('#fsSearchCase').checked,
      includeFiles: $('#fsSearchFiles').checked,
      includeDirs: $('#fsSearchDirs').checked,
      skipVcs: !$('#fsSearchVcs').checked,
      maxDepth: Number($('#fsSearchDepth').value) || 6,
      maxResults: 300,
      maxEntries: 40000,
      budgetMs: 15000,
    }, 90000);

    const d = r.data;
    fsSearchState = {
      active: true, results: d.results, info: d,
      query: q, caseSensitive: $('#fsSearchCase').checked,
    };
    renderFsSearch();
  } catch (e) {
    $('#fsList').innerHTML = '<div class="fs-empty">搜索失败：' + esc(e.message) + '</div>';
    $('#fsSearchInfo').innerHTML = '<span class="warn">搜索失败：' + esc(e.message) + '</span>';
  } finally {
    btn.disabled = false;
    btn.textContent = oldLabel || '搜索';
  }
}

function renderFsSearch() {
  const { results, info, query, caseSensitive } = fsSearchState;
  const infoBox = $('#fsSearchInfo');
  infoBox.hidden = false;
  infoBox.innerHTML =
    `匹配 <b>${results.length}</b> 项 · 已扫描 <b>${info.scanned}</b> 项`
    + ` · 用时 <b>${info.elapsedMs}</b> ms · 起点 <b>${esc(info.root)}</b>`
    + (info.truncated ? ' · <span class="warn">已达上限被截断（可减小深度或缩小搜索范围）</span>' : '');

  const box = $('#fsList');
  if (!results.length) {
    box.innerHTML = '<div class="fs-empty">没有匹配的文件名</div>';
    return;
  }
  box.innerHTML = '';
  for (const e of results) {
    const row = document.createElement('div');
    row.className = 'fs-row' + (e.isDir ? ' dir' : '');
    row.innerHTML = `
      <div class="nm-wrap">
        <span class="nm">${e.isDir ? '📁' : '📄'} ${highlightName(e.name, query, caseSensitive)}</span>
        <span class="path-sub">${esc(e.dir)}</span>
      </div>
      <div class="sz">${e.isDir ? '—' : fmtSize(e.size)}</div>
      <div class="mt">${fmtTime(e.mtime)}</div>
      <div class="pm"></div>
      <div class="act"></div>`;
    const act = row.querySelector('.act');
    act.appendChild(mkBtn('定位', () => { const d = e.dir; clearFsSearch(); fsGo(d); }));
    if (e.isDir) {
      act.appendChild(mkBtn('打开', () => { const p = e.path; clearFsSearch(); fsGo(p); }));
    } else {
      act.appendChild(mkBtn('编辑', () => editFile(e.path, e.name)));
      act.appendChild(mkBtn('下载', () => downloadFile(e.path, e.name)));
    }
    row.querySelector('.nm').onclick = () => {
      if (e.isDir) { const p = e.path; clearFsSearch(); fsGo(p); }
      else editFile(e.path, e.name);
    };
    box.appendChild(row);
  }
}

function clearFsSearch() {
  fsSearchState.active = false;
  $('#fsSearch').value = '';
  $('#fsSearchInfo').hidden = true;
  const s = activeSession();
  if (s) fsGo(s.sftpCwd || '.');
}

/* ------------------------------------------------------------
   新建文件 / 新建目录
   ------------------------------------------------------------ */
async function fsNewFile() {
  const s = activeSession();
  if (!s) { toast('请先连接会话', 'warn'); return; }
  if (s.status !== 'ok') { toast('会话尚未连接完成', 'warn'); return; }

  const base = (s.sftpCwd || '.').replace(/\/+$/, '');
  const name = prompt('新建文件名（可带子目录，例如 logs/app.log）：\n当前目录：' + base, '');
  if (!name) return;

  const target = base + '/' + name.replace(/^\/+/, '');
  try {
    await WS.rpc('sftp', { sessionId: s.id, op: 'create', path: target });
    toast('已创建 ' + name, 'success');
    fsGo(s.sftpCwd);
    if (confirm('文件已创建：\n' + target + '\n\n是否立即编辑？')) editFile(target, name);
  } catch (e) {
    toast('创建失败: ' + e.message, 'error');
  }
}

async function fsNewDir() {
  const s = activeSession();
  if (!s) { toast('请先连接会话', 'warn'); return; }
  if (s.status !== 'ok') { toast('会话尚未连接完成', 'warn'); return; }

  const base = (s.sftpCwd || '.').replace(/\/+$/, '');
  const name = prompt('新建目录名（可多级，例如 data/2024）：\n当前目录：' + base, '');
  if (!name) return;

  const target = base + '/' + name.replace(/^\/+/, '');
  try {
    const r = await WS.rpc('sftp', { sessionId: s.id, op: 'mkdirp', path: target });
    toast('已创建目录 ' + name + (r.data.made.length > 1 ? `（含 ${r.data.made.length - 1} 级父目录）` : ''), 'success');
    fsGo(s.sftpCwd);
  } catch (e) {
    toast('创建失败: ' + e.message, 'error');
  }
}

async function editFile(path, name) {
  const s = activeSession(); if (!s) return;
  let r;
  try {
    r = await WS.rpc('sftp', { sessionId: s.id, op: 'read', path });
  } catch (e) { toast('读取失败: ' + e.message, 'error'); return; }
  if (r.data.isBinary) { toast('二进制文件不支持编辑，请下载', 'warn'); return; }
  $('#editTitle').textContent = '编辑 ' + path;
  $('#editArea').value = r.data.content;
  $('#editHint').textContent = '大小 ' + fmtSize(r.data.size);
  $('#editModal').classList.add('on');
  $('#editModal').dataset.path = path;
  $('#editModal').dataset.sdir = s.sftpCwd || '/';
  setTimeout(() => $('#editArea').focus(), 50);
}

async function saveEdit() {
  const s = activeSession(); if (!s) return;
  const path = $('#editModal').dataset.path;
  try {
    await WS.rpc('sftp', { sessionId: s.id, op: 'write', path, content: $('#editArea').value });
    toast('已保存 ' + path, 'success');
    $('#editModal').classList.remove('on');
    fsGo(s.sftpCwd || '/');
  } catch (e) { toast('保存失败: ' + e.message, 'error'); }
}

async function downloadFile(path, name) {
  const dlId = uid('d');
  const chunks = [];
  const done = new Promise((resolve, reject) => {
    WS.on('download-chunk', (m) => { if (m.downloadId === dlId) chunks.push(b64ToBytes(m.data)); });
    WS.on('download-end', (m) => { if (m.downloadId === dlId) resolve(); });
    WS.on('download-error', (m) => { if (m.downloadId === dlId) reject(new Error(m.error)); });
  });
  try {
    await WS.rpc('sftp', { sessionId: activeId, op: 'download-begin', downloadId: dlId, path });
    toast('开始下载 ' + name + ' …');
    await done;
    const blob = new Blob(chunks);
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
    toast('已下载 ' + name + ' (' + fmtSize(blob.size) + ')', 'success');
  } catch (e) { toast('下载失败: ' + e.message, 'error'); }
}

async function uploadFiles(fileList) {
  const s = activeSession(); if (!s) { toast('请先连接会话', 'warn'); return; }
  const base = s.sftpCwd || '.';
  for (const file of fileList) {
    const upId = uid('u');
    const remote = base.replace(/\/+$/, '') + '/' + file.name;
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      await WS.rpc('sftp', { sessionId: s.id, op: 'upload-begin', uploadId: upId, path: remote });
      const CHUNK = 32 * 1024;
      for (let off = 0; off < buf.length; off += CHUNK) {
        await WS.rpc('sftp', {
          sessionId: s.id, op: 'upload-chunk', uploadId: upId,
          data: bytesToB64(buf.subarray(off, off + CHUNK)),
        });
      }
      await WS.rpc('sftp', { sessionId: s.id, op: 'upload-end', uploadId: upId });
      toast('已上传 ' + file.name + ' (' + fmtSize(buf.length) + ')', 'success');
    } catch (e) { toast('上传失败 ' + file.name + ': ' + e.message, 'error'); }
  }
  fsGo(base);
}

/* ============================================================
   命令面板
   ============================================================ */
/* flags: i=交互式(送终端)  d=仅macOS  l=仅Linux  s=危险需确认 */
const CMDS = [
  { name: 'macOS 语音', icon: '🔊', items: [
    ['say "Hello from SSH"', '朗读文本', 'd'],
    ['say -v Alex "Hello"', '指定语音', 'd'],
    ['say -v Tingting "你好"', '中文语音', 'd'],
    ['say -r 180 "语速180"', '调速朗读', 'd'],
    ['say -o /tmp/a.aiff "保存为音频"', '存成音频文件', 'd'],
  ]},
  { name: 'macOS 打开', icon: '📂', items: [
    ['open .', '在访达打开当前目录', 'd'],
    ['open /Applications', '打开应用程序目录', 'd'],
    ['open -a Safari', '打开 Safari', 'd'],
    ['open -a Calculator', '打开计算器', 'd'],
    ['open -a Terminal', '打开终端', 'd'],
    ['open -a "System Settings"', '打开系统设置', 'd'],
    ['open -R /etc/hosts', '在访达中显示文件', 'd'],
    ['open https://example.com', '用默认浏览器打开网址', 'd'],
  ]},
  { name: 'macOS AppleScript', icon: '🎛️', items: [
    ['osascript -e \'display notification "构建完成" with title "SSH"\'', '系统通知', 'd'],
    ['osascript -e \'display dialog "要继续吗?" buttons {"取消","确定"} default button 2\'', '确认对话框', 'd'],
    ['osascript -e \'text returned of (display dialog "输入名称" default answer "")\'', '文本输入框', 'd'],
    ['osascript -e \'set volume output volume 50\'', '设置音量50%', 'd'],
    ['osascript -e \'set volume output muted true\'', '静音', 'd'],
    ['osascript -e \'tell app "System Events" to keystroke "h" using command down\'', '模拟 Cmd+H', 'd'],
    ['osascript -e \'tell app "Finder" to get name of every disk\'', '列出磁盘', 'd'],
    ['osascript -e \'tell app "System Events" to get name of every process\'', '列出进程名', 'd'],
    ['osascript -e \'tell app "Safari" to get URL of front document\'', '取 Safari 当前网址', 'd'],
    ['osascript -e \'tell app "Terminal" to do script "echo hi"\'', '在终端执行命令', 'd'],
    ['osascript -e \'tell app "System Events" to sleep\'', '让机器睡眠', 'd'],
    ['osascript -e \'tell app "System Events" to restart\'', '重启（危险）', 'ds'],
    ['osascript -e \'tell app "System Events" to shut down\'', '关机（危险）', 'ds'],
  ]},
  { name: 'macOS 系统', icon: '🍎', items: [
    ['sw_vers', '系统版本', 'd'],
    ['system_profiler SPHardwareDataType', '硬件概览', 'd'],
    ['pmset -g batt', '电池状态', 'd'],
    ['caffeinate -u -t 5', '防休眠5秒', 'd'],
    ['softwareupdate -l', '检查系统更新', 'd'],
    ['networksetup -listallhardwareports', '网络接口列表', 'd'],
    ['scutil --dns | head -20', 'DNS 配置', 'd'],
    ['launchctl list | head -30', '启动服务列表', 'd'],
    ['defaults read -g AppleInterfaceStyle', '当前外观模式', 'd'],
    ['diskutil list', '磁盘分区列表', 'd'],
  ]},
  { name: '系统信息', icon: '📊', items: [
    ['uname -a', '内核信息'],
    ['hostname', '主机名'],
    ['whoami', '当前用户'],
    ['id', '用户与组'],
    ['uptime', '运行时长与负载'],
    ['date', '当前时间'],
    ['w', '在线用户'],
    ['last -n 10', '最近登录'],
    ['cat /etc/os-release', '发行版信息', 'l'],
    ['nproc', 'CPU 核心数', 'l'],
  ]},
  { name: '磁盘与文件', icon: '💾', items: [
    ['df -h', '磁盘使用率'],
    ['df -i', 'inode 使用率'],
    ['du -sh * 2>/dev/null | sort -rh | head -20', '当前目录大文件 Top20'],
    ['du -sh /var/* 2>/dev/null | sort -rh | head', '/var 占用'],
    ['ls -lah', '详细列表'],
    ['ls -laht | head -20', '按时间排序'],
    ['pwd', '当前路径'],
    ['find . -type f -size +100M 2>/dev/null', '查找大于100M的文件'],
    ['find . -name "*.log" -mtime +7 2>/dev/null | head', '7天前的日志'],
    ['stat /etc/hosts', '文件详情'],
    ['md5sum /etc/hosts', 'MD5', 'l'],
    ['shasum -a 256 /etc/hosts', 'SHA256', 'd'],
  ]},
  { name: '进程', icon: '⚙️', items: [
    ['ps aux | head -25', '进程列表'],
    ['ps aux --sort=-%cpu | head -15', 'CPU 占用 Top15', 'l'],
    ['ps -Ao pid,user,pcpu,pmem,comm -r | head -15', 'CPU 占用 Top15', 'd'],
    ['pgrep -l ssh', '按名查进程'],
    ['top -bn1 | head -20', '资源快照', 'l'],
    ['top -l 1 -n 10', '资源快照', 'd'],
    ['htop', '交互式监控', 'i'],
    ['top', '交互式 top', 'i'],
  ]},
  { name: '网络', icon: '🌐', items: [
    ['curl -s ifconfig.me; echo', '公网 IP'],
    ['curl -s ipinfo.io', 'IP 归属信息'],
    ['ping -c 4 1.1.1.1', '网络连通性'],
    ['dig +short google.com', 'DNS 解析'],
    ['nslookup google.com', 'DNS 查询'],
    ['traceroute 1.1.1.1', '路由追踪', 'i'],
    ['ss -tlnp', '监听端口', 'l'],
    ['netstat -an | grep LISTEN', '监听端口'],
    ['ip -br addr', '网卡地址', 'l'],
    ['ifconfig', '网卡信息', 'd'],
    ['curl -sI https://example.com | head -5', 'HTTP 响应头'],
    ['cat /etc/resolv.conf', 'DNS 配置'],
    ['arp -a', 'ARP 表'],
  ]},
  { name: '文本处理', icon: '📝', items: [
    ['cat -n /etc/hosts', '带行号查看'],
    ['head -30 /var/log/syslog', '前30行', 'l'],
    ['tail -n 100 /var/log/messages', '后100行'],
    ['tail -f /var/log/syslog', '实时跟踪', 'i'],
    ['wc -l /etc/hosts', '统计行数'],
    ['grep -rn "root" /etc 2>/dev/null | head -20', '递归搜索'],
    ['sed -n "1,10p" /etc/hosts', '打印1-10行'],
    ['awk -F: \'{print $1}\' /etc/passwd | head', '提取第一列'],
    ['sort /etc/hosts | uniq', '排序去重'],
    ['cut -d: -f1,3 /etc/passwd | head', '按分隔符取列'],
  ]},
  { name: '压缩归档', icon: '📦', items: [
    ['tar -czf /tmp/backup.tar.gz /etc 2>/dev/null && ls -lh /tmp/backup.tar.gz', '打包 /etc'],
    ['tar -tzf /tmp/backup.tar.gz | head', '查看包内容'],
    ['tar -xzf /tmp/backup.tar.gz -C /tmp', '解包到 /tmp'],
    ['zip -r /tmp/a.zip /etc/hosts', 'zip 压缩'],
    ['unzip -l /tmp/a.zip', '列出 zip 内容'],
    ['gzip -k /etc/hosts && ls -lh /etc/hosts.gz', 'gzip 压缩'],
  ]},
  { name: '权限', icon: '🔐', items: [
    ['ls -la /root 2>/dev/null || sudo ls -la /root', '查看 root 目录'],
    ['find / -perm -4000 -type f 2>/dev/null | head -20', 'SUID 文件'],
    ['stat -c "%a %U:%G %n" /etc/hosts', '查看权限与属主', 'l'],
    ['umask', '默认权限掩码'],
    ['sudo -n true && echo "sudo 免密可用" || echo "sudo 需要密码"', '检查 sudo 免密'],
  ]},
  { name: '软件包', icon: '📦', items: [
    ['apt list --installed 2>/dev/null | head -20', '已安装包', 'l'],
    ['apt list --upgradable 2>/dev/null | head', '可升级包', 'l'],
    ['yum list installed | head -20', '已安装包', 'l'],
    ['dnf repolist', '软件源', 'l'],
    ['brew list | head -30', 'Homebrew 包', 'd'],
    ['pip3 list 2>/dev/null | head -20', 'Python 包'],
    ['npm ls -g --depth=0 2>/dev/null', '全局 npm 包'],
  ]},
  { name: '服务', icon: '🏗️', items: [
    ['systemctl list-units --type=service --state=running | head -25', '运行中的服务', 'l'],
    ['systemctl --failed', '失败的服务', 'l'],
    ['journalctl -n 40 --no-pager', '最近系统日志', 'l'],
    ['launchctl list | head -30', '启动项', 'd'],
    ['ps -ef | grep -c ""', '进程总数'],
  ]},
  { name: '开发运维', icon: '🛠️', items: [
    ['git -C . status 2>/dev/null | head', 'git 状态'],
    ['docker ps --format "table {{.Names}}\\t{{.Image}}\\t{{.Status}}" 2>/dev/null', '运行中容器'],
    ['docker images 2>/dev/null | head', '镜像列表'],
    ['docker stats --no-stream 2>/dev/null | head', '容器资源'],
    ['kubectl get pods -A 2>/dev/null | head -20', 'K8s Pod'],
    ['python3 --version; node -v; go version 2>/dev/null', '运行时版本'],
    ['crontab -l 2>/dev/null || echo "无计划任务"', '计划任务'],
    ['env | sort | head -30', '环境变量'],
  ]},
  { name: '危险操作', icon: '☠️', items: [
    ['sudo reboot', '重启', 's'],
    ['sudo shutdown -h now', '关机', 's'],
    ['sudo systemctl restart sshd || sudo systemctl restart ssh', '重启 SSH 服务', 's'],
    ['kill -9 -1', '杀死所有进程（极危险）', 's'],
    ['sudo rm -rf /tmp/*', '清空 /tmp', 's'],
  ]},
];

let activeCat = CMDS[0].name;
const CUSTOM_CAT = '__custom__';

/* ---------------- 自定义命令（服务端持久化） ---------------- */
let customCmds = [];

async function loadCustomCmds() {
  try {
    const r = await (await fetch('/api/cmd-custom')).json();
    customCmds = r.commands || [];
  } catch { customCmds = []; }
  renderCats();
  renderChips($('#cmdSearch').value);
}

function customItems() {
  const os = remoteOs();
  const auto = $('#cmdAutoDetect')?.checked !== false;
  return customCmds.filter((c) => {
    if (!auto || !os || c.os === 'any') return true;
    if (c.os === 'darwin') return os === 'Darwin';
    if (c.os === 'linux') return os !== 'Darwin';
    return true;
  });
}

function renderCats() {
  const box = $('#cmdCats');
  box.innerHTML = '';
  for (const c of CMDS) {
    const n = filterItems(c).length;
    if (!n) continue;
    const el = document.createElement('div');
    el.className = 'cat' + (activeCat === c.name ? ' active' : '');
    el.innerHTML = `<span>${c.icon}</span><span>${esc(c.name)}</span><span class="cat-n">${n}</span>`;
    el.onclick = () => { activeCat = c.name; renderCats(); renderChips(); };
    box.appendChild(el);
  }
  // 自定义分类始终可见
  const nc = customItems().length;
  const cel = document.createElement('div');
  cel.className = 'cat' + (activeCat === CUSTOM_CAT ? ' active' : '');
  cel.innerHTML = `<span>⭐</span><span>自定义命令</span><span class="cat-n">${nc}</span>`;
  cel.onclick = () => { activeCat = CUSTOM_CAT; renderCats(); renderChips(); };
  box.appendChild(cel);
}

function remoteOs() {
  const s = activeSession();
  return s && s.os ? s.os : null;
}

function filterItems(cat) {
  const os = remoteOs();
  const auto = $('#cmdAutoDetect')?.checked !== false;
  return cat.items.filter(it => {
    const f = it[2] || '';
    if (!auto || !os) return true;
    if (f.includes('d') && os !== 'Darwin') return false;
    if (f.includes('l') && os === 'Darwin') return false;
    return true;
  });
}

function renderChips(keyword = '') {
  const box = $('#cmdChips');
  box.innerHTML = '';
  const kw = keyword.trim().toLowerCase();
  const cat = CMDS.find(c => c.name === activeCat);
  let count = 0;

  // 卡片：命令原文 + 中文说明 + 标记徽章。点击仅预览，不执行。
  const mkChip = (cmd, desc, flags, catName) => {
    const el = document.createElement('div');
    el.className = 'chip ' + (flags.includes('s') ? 'rosa' : flags.includes('i') ? 'org'
      : flags.includes('d') ? 'pur' : flags.includes('l') ? 'cyn' : 'grn');
    el.setAttribute('role', 'button');
    el.tabIndex = 0;

    const badges = [];
    if (flags.includes('d')) badges.push(['mac', 'macOS 专用']);
    if (flags.includes('l')) badges.push(['lin', 'Linux 专用']);
    if (flags.includes('i')) badges.push(['it', '交互式 → 建议送终端']);
    if (flags.includes('s')) badges.push(['dg', '危险操作']);

    el.innerHTML =
      `<span class="cc">${esc(cmd)}</span>` +
      `<span class="cd">${esc(desc)}${catName ? ` <em>· ${esc(catName)}</em>` : ''}</span>` +
      (badges.length
        ? `<span class="cb">${badges.map(([k, t]) => `<i class="${k}" title="${t}">${
            { mac: '🍎 macOS', lin: '🐧 Linux', it: '⌨ 交互', dg: '⚠ 危险' }[k]
          }</i>`).join('')}</span>`
        : '');

    el.title = `${cmd}\n${desc}${catName ? '\n分类：' + catName : ''}\n\n（点击仅预览到输入框，不执行）`;
    el.onclick = () => previewChip(cmd, flags, el);
    el.onkeydown = (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); previewChip(cmd, flags, el); } };
    box.appendChild(el);
    count++;
    return el;
  };

  // 自定义命令卡片：额外带编辑 / 删除
  const mkCustomChip = (c) => {
    const el = document.createElement('div');
    el.className = 'chip custom ' + (c.danger ? 'rosa' : 'grn');
    el.setAttribute('role', 'button');
    el.tabIndex = 0;
    el.innerHTML =
      `<span class="cc">${esc(c.cmd)}</span>` +
      `<span class="cd">${esc(c.desc)} <em>· ${esc(c.cat)}</em></span>` +
      `<span class="cb">`
        + `<i class="cu">${c.mode === 'exec' ? '⚡ 取值' : '⌨ 终端'}</i>`
        + (c.os === 'darwin' ? '<i>🍎 macOS</i>' : c.os === 'linux' ? '<i>🐧 Linux</i>' : '')
        + (c.danger ? '<i class="dg">⚠ 危险</i>' : '')
      + `</span>` +
      `<span class="row-ops"><button data-op="edit">编辑</button><button data-op="del" class="del">删除</button></span>`;

    el.onclick = (ev) => {
      const op = ev.target && ev.target.dataset ? ev.target.dataset.op : null;
      if (op === 'edit') { ev.stopPropagation(); openCmdModal(c); return; }
      if (op === 'del') { ev.stopPropagation(); deleteCustomCmd(c); return; }
      previewChip(c.cmd, c.danger ? 's' : (c.mode === 'terminal' ? 'i' : ''), el);
    };
    el.title = `${c.cmd}\n${c.desc}\n分类：${c.cat}\n\n（点击仅预览到输入框，不执行）`;
    box.appendChild(el);
    count++;
  };

  if (kw) {
    for (const c of CMDS) for (const it of filterItems(c)) {
      if (it[0].toLowerCase().includes(kw) || it[1].toLowerCase().includes(kw)) {
        mkChip(it[0], it[1], it[2] || '', c.name);
      }
    }
    for (const c of customItems()) {
      if (c.cmd.toLowerCase().includes(kw) || c.desc.toLowerCase().includes(kw) || c.cat.toLowerCase().includes(kw)) {
        mkCustomChip(c);
      }
    }
  } else if (activeCat === CUSTOM_CAT) {
    for (const c of customItems()) mkCustomChip(c);
  } else if (cat) {
    for (const it of filterItems(cat)) mkChip(it[0], it[1], it[2] || '', '');
  }

  if (!count) {
    box.innerHTML = activeCat === CUSTOM_CAT && !kw
      ? '<div style="color:var(--fg3);font-size:12px;padding:6px;line-height:1.8">还没有自定义命令。<br>点右上角「+ 新建命令」添加你自己的命令，支持增 / 删 / 改 / 查。</div>'
      : '<div style="color:var(--fg3);font-size:12px;padding:6px">没有匹配的命令</div>';
  }
}

/** 点击命令卡片：只把命令填入输入框预览，绝不直接执行 */
function previewChip(cmd, flags, el) {
  const input = $('#cmdInput');
  input.value = cmd;
  $('#cmdPreviewTag').hidden = false;
  $$('#cmdChips .chip').forEach(c => c.classList.remove('active'));
  if (el) el.classList.add('active');

  const isInteractive = (flags || '').includes('i');
  const isDanger = (flags || '').includes('s');
  $('#cmdOut').textContent =
    '【预览 —— 尚未执行】\n\n' + cmd + '\n\n'
    + '确认无误后：\n'
    + '  ▶ 终端执行   送入终端 shell（适合交互式 / 需要实时输出的命令）\n'
    + '  ⚡ 取值       执行并返回 stdout、stderr 与退出码\n'
    + (isInteractive ? '\n提示：这条是交互式命令，建议用「终端执行」。' : '')
    + (isDanger ? '\n\n⚠ 这是危险操作，执行时会再次确认。' : '');

  input.focus();
  try { input.setSelectionRange(cmd.length, cmd.length); } catch { }
}

async function runChip(cmd, flags) {
  // 兼容旧调用：只预览，不执行
  previewChip(cmd, flags, null);
}

function sendToTerminal(cmd) {
  const s = activeSession();
  if (!s) { toast('请先连接会话', 'warn'); return; }
  WS.send({ t: 'input', sessionId: s.id, data: strToB64(cmd + '\n') });
  switchView('terminal');
  toast('已发送到终端', 'success');
}

async function execOnce(cmd) {
  const s = activeSession();
  if (!s) { toast('请先连接会话', 'warn'); return; }
  const out = $('#cmdOut');
  out.textContent = '$ ' + cmd + '\n\n执行中…';
  $('#cmdPreviewTag').hidden = true;
  try {
    const r = await WS.rpc('exec', { sessionId: s.id, command: cmd });
    const d = r;
    let text = '$ ' + cmd + '\n';
    if (d.stdout) text += '\n' + d.stdout;
    if (d.stderr) text += '\n[stderr]\n' + d.stderr;
    text += `\n\n[退出码 ${d.code}  耗时 ${d.ms} ms]`;
    out.textContent = text;
  } catch (e) {
    out.textContent = '$ ' + cmd + '\n\n执行失败: ' + e.message;
  }
}

/* ---------------- 自定义命令 增 / 删 / 改 / 查 ---------------- */
let editingCmdId = null;

function openCmdModal(c) {
  editingCmdId = c ? c.id : null;
  $('#cmdModalTitle').textContent = c ? '编辑自定义命令' : '新建自定义命令';
  $('#cmCmd').value = c ? c.cmd : '';
  $('#cmDesc').value = c ? c.desc : '';
  $('#cmCat').value = c ? c.cat : '自定义';
  $('#cmMode').value = c ? c.mode : 'exec';
  $('#cmOs').value = c ? c.os : 'any';
  $('#cmDanger').checked = c ? !!c.danger : false;
  $('#cmHint').textContent = c ? '创建于 ' + fmtTime(c.createdAt) : '保存后会出现在左侧「自定义命令」分类';

  const cats = new Set(['自定义', ...CMDS.map(x => x.name), ...customCmds.map(x => x.cat)]);
  $('#cmCatList').innerHTML = Array.from(cats).map(n => `<option value="${esc(n)}"></option>`).join('');

  $('#cmdModal').classList.add('on');
  setTimeout(() => $('#cmCmd').focus(), 50);
}

async function saveCmdModal() {
  const cmd = $('#cmCmd').value.trim();
  if (!cmd) { toast('命令内容不能为空', 'warn'); $('#cmCmd').focus(); return; }
  try {
    const r = await (await fetch('/api/cmd-custom', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        command: {
          id: editingCmdId || undefined,
          cmd,
          desc: $('#cmDesc').value.trim(),
          cat: $('#cmCat').value.trim() || '自定义',
          mode: $('#cmMode').value,
          os: $('#cmOs').value,
          danger: $('#cmDanger').checked,
        },
      }),
    })).json();
    if (!r.ok) throw new Error(r.error);
    toast(r.created ? '已新建命令' : '已更新命令', 'success');
    $('#cmdModal').classList.remove('on');
    activeCat = CUSTOM_CAT;
    await loadCustomCmds();
  } catch (e) {
    toast('保存失败: ' + e.message, 'error');
  }
}

async function deleteCustomCmd(c) {
  if (!confirm(`确定删除这条自定义命令？\n\n${c.cmd}\n${c.desc}`)) return;
  try {
    const r = await (await fetch('/api/cmd-custom/' + encodeURIComponent(c.id), { method: 'DELETE' })).json();
    if (!r.ok) throw new Error(r.error || '删除失败');
    toast('已删除', 'success');
    await loadCustomCmds();
  } catch (e) {
    toast('删除失败: ' + e.message, 'error');
  }
}

function exportCustomCmds() {
  if (!customCmds.length) { toast('还没有自定义命令可导出', 'warn'); return; }
  const blob = new Blob([JSON.stringify({ version: 1, exportedAt: new Date().toISOString(), commands: customCmds }, null, 2)],
    { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'ssh-gui-custom-commands.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 3000);
  toast('已导出 ' + customCmds.length + ' 条命令', 'success');
}

async function importCustomCmds(file) {
  try {
    const text = await file.text();
    const parsed = JSON.parse(text);
    const commands = Array.isArray(parsed) ? parsed : (parsed.commands || []);
    if (!commands.length) throw new Error('文件里没有命令');
    const r = await (await fetch('/api/cmd-custom-import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ commands }),
    })).json();
    if (!r.ok) throw new Error(r.error);
    toast(`导入完成：新增 ${r.added} 条，更新 ${r.updated} 条`, 'success');
    activeCat = CUSTOM_CAT;
    await loadCustomCmds();
  } catch (e) {
    toast('导入失败: ' + e.message, 'error');
  }
}

/* ============================================================
   监控
   ============================================================ */
let monTimer = null;
let monBusy = false;

async function detectOs(session) {
  try {
    const r = await WS.rpc('exec', { sessionId: session.id, command: 'uname -s' });
    session.os = (r.stdout || '').trim() || 'Linux';
  } catch { session.os = 'Linux'; }
  $('#monOs').textContent = '远端: ' + (session.os === 'Darwin' ? 'macOS' : session.os);
  rerenderChipsForOs();
}

function rerenderChipsForOs() { renderCats(); renderChips($('#cmdSearch').value); }

async function refreshMonitor() {
  const s = activeSession();
  if (!s) { $('#monCards').innerHTML = '<div class="fs-empty">请先连接一个会话</div>'; return; }
  if (monBusy) return;
  monBusy = true;
  try {
    if (!s.os) await detectOs(s);
    const mac = s.os === 'Darwin';
    const job = async (cmd) => {
      try { const r = await WS.rpc('exec', { sessionId: s.id, command: cmd }); return r.stdout || ''; }
      catch { return ''; }
    };

    const [sysOut, uptimeOut, loadOut, ncpuOut, memOut, diskOut, procOut] = await Promise.all([
      job(mac ? 'hostname; whoami; sw_vers -productVersion' : 'hostname; whoami; . /etc/os-release 2>/dev/null; echo $PRETTY_NAME'),
      job('uptime'),
      job(mac ? 'sysctl -n vm.loadavg' : 'cat /proc/loadavg'),
      job(mac ? 'sysctl -n hw.ncpu' : 'nproc'),
      job(mac ? 'sysctl -n hw.memsize; vm_stat' : 'free -m'),
      job('df -h /'),
      job(mac ? 'ps -Ao pid,user,pcpu,pmem,comm -r | head -16'
              : 'ps -eo pid,user,pcpu,pmem,comm --sort=-pcpu | head -16'),
    ]);

    const cards = [];
    const sys = sysOut.trim().split('\n').map(x => x.trim()).filter(Boolean);
    cards.push(card('主机', sys[0] || '—', `${sys[1] || ''}  ·  ${sys[2] || ''}`, ''));

    // 负载
    let l1 = 0, l5 = 0, l15 = 0;
    if (mac) {
      const m = loadOut.match(/([\d.]+)\s+([\d.]+)\s+([\d.]+)/);
      if (m) { l1 = +m[1]; l5 = +m[2]; l15 = +m[3]; }
    } else {
      const a = loadOut.trim().split(/\s+/);
      l1 = +a[0] || 0; l5 = +a[1] || 0; l15 = +a[2] || 0;
    }
    const ncpu = parseInt(ncpuOut.trim(), 10) || 1;
    const loadPct = (l1 / ncpu) * 100;
    cards.push(card('CPU 负载', l1.toFixed(2),
      `${ncpu} 核  ·  5分钟 ${l5.toFixed(2)}  15分钟 ${l15.toFixed(2)}`, bar(loadPct)));

    // 内存
    let memTotal = 0, memUsed = 0;
    if (mac) {
      const lines = memOut.split('\n');
      const bytes = parseInt((lines[0] || '').trim(), 10) || 0;
      memTotal = bytes / 1048576;
      const ps = +(memOut.match(/page size of (\d+) bytes/) || [, 4096])[1];
      const g = (k) => +((memOut.match(new RegExp(k + ':\\s+(\\d+)')) || [, 0])[1]);
      memUsed = ((g('Pages active') + g('Pages inactive') + g('Pages wired down')
        + g('Pages occupied by compressor') + g('Pages purgeable')) * ps) / 1048576;
    } else {
      const m = memOut.match(/Mem:\s+(\d+)\s+(\d+)/);
      if (m) { memTotal = +m[1]; memUsed = +m[2]; }
    }
    const memPct = memTotal ? (memUsed / memTotal) * 100 : 0;
    cards.push(card('内存', memTotal ? `${memUsed.toFixed(0)} / ${memTotal.toFixed(0)} MB` : '—',
      memTotal ? `已用 ${memPct.toFixed(1)}%` : '无法读取', bar(memPct)));

    // 磁盘
    const dLine = diskOut.split('\n').find((l, i) => i > 0 && l.trim());
    let diskPct = 0, diskTxt = '—', diskSub = '';
    if (dLine) {
      const f = dLine.trim().split(/\s+/);
      const pctField = f.find(x => /%$/.test(x)) || '0%';
      diskPct = parseFloat(pctField) || 0;
      const fs = f[0], size = f[1];
      // Size Used Avail 是前三个数值字段
      const vals = f.filter(x => /^[\d.]+[KMGT]?i?$/i.test(x) || /^[\d.]+$/.test(x));
      diskTxt = `${vals[1] || '?'} / ${vals[0] || '?'}`;
      diskSub = `${fs}  可用 ${vals[2] || '?'}  已用 ${diskPct}%`;
    }
    cards.push(card('根分区磁盘', diskTxt, diskSub, bar(diskPct)));

    cards.push(card('运行时长',
      (uptimeOut.match(/up\s+(.+?),\s+\d+\s+user/) || [, uptimeOut.trim().slice(0, 34)])[1],
      uptimeOut.trim().slice(0, 110), ''));

    const procLines = procOut.trim() ? procOut.trim().split('\n').length - 1 : 0;
    cards.push(card('进程数', String(Math.max(procLines, 0)), '来自 ps 采样', ''));

    $('#monCards').innerHTML = cards.join('');
    $('#monProc').textContent = procOut || '无数据';
  } finally {
    monBusy = false;
  }
}

function card(k, v, s, barHtml) {
  return `<div class="card"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div>
    <div class="s">${esc(s)}</div>${barHtml || ''}</div>`;
}
function bar(pct) {
  pct = Math.max(0, Math.min(100, pct || 0));
  const cls = pct > 88 ? 'crit' : pct > 68 ? 'warn' : '';
  return `<div class="bar"><i class="${cls}" style="width:${pct.toFixed(1)}%"></i></div>`;
}

function setupMonAuto() {
  if (monTimer) clearInterval(monTimer);
  monTimer = setInterval(() => {
    if ($('#monAuto').checked && $('#view-monitor').classList.contains('active') && activeSession()) refreshMonitor();
  }, 3000);
}

/* ============================================================
   端口转发
   ============================================================ */
async function startForward() {
  const s = activeSession();
  if (!s) { toast('请先连接会话', 'warn'); return; }
  const mode = $('#fwdMode').value;
  const srcPort = Number($('#fwdSrcPort').value);
  if (!srcPort) { toast('请填写本地端口', 'warn'); return; }
  const payload = {
    sessionId: s.id,
    forwardId: uid('f'),
    action: 'start',
    mode,
    srcHost: '127.0.0.1',
    srcPort,
    dstHost: $('#fwdDstHost').value.trim() || '127.0.0.1',
    dstPort: Number($('#fwdDstPort').value) || 80,
  };
  try {
    const r = await WS.rpc('forward', payload, 20000);
    toast('转发已启动: 127.0.0.1:' + srcPort + (mode === 'socks5' ? ' (SOCKS5)' : ` → ${payload.dstHost}:${payload.dstPort}`), 'success');
    refreshForwards();
  } catch (e) { toast('启动失败: ' + e.message, 'error'); }
}

async function refreshForwards() {
  const s = activeSession();
  const box = $('#fwdList');
  if (!s) { box.innerHTML = '<div class="fs-empty">请先连接一个会话</div>'; return; }
  try {
    const r = await WS.rpc('forward-list', { sessionId: s.id });
    const list = r.data || [];
    if (!list.length) { box.innerHTML = '<div class="fs-empty">暂无转发规则</div>'; return; }
    box.innerHTML = '';
    for (const f of list) {
      const row = document.createElement('div');
      row.className = 'fs-row';
      const desc = f.type === 'socks5'
        ? `127.0.0.1:${f.srcPort}  SOCKS5 动态代理`
        : `127.0.0.1:${f.srcPort}  →  ${f.dstHost}:${f.dstPort}`;
      row.innerHTML = `<div class="nm">🔀 ${esc(desc)}</div>
        <div class="sz">${esc(f.type)}</div><div class="mt"></div><div class="pm"></div><div class="act"></div>`;
      row.querySelector('.act').appendChild(mkBtn('停止', async () => {
        try {
          await WS.rpc('forward', { sessionId: s.id, action: 'stop', forwardId: f.forwardId });
          toast('已停止', 'success'); refreshForwards();
        } catch (e) { toast('停止失败: ' + e.message, 'error'); }
      }));
      box.appendChild(row);
    }
  } catch (e) { box.innerHTML = '<div class="fs-empty">读取失败：' + esc(e.message) + '</div>'; }
}

/* ============================================================
   远端屏幕实时监控
   ============================================================ */
const screenState = { timer: null, busy: false, probing: false, method: null, probe: null, frames: 0, errors: 0, last: null };

async function probeScreen(force) {
  const s = activeSession();
  const info = $('#scrInfo');
  const empty = $('#scrEmpty');

  if (!s || s.status !== 'ok') {
    info.textContent = '—';
    empty.hidden = false;
    empty.innerHTML = '请先连接一个会话';
    $('#scrStat').textContent = '未连接';
    return null;
  }
  if (screenState.probing) return screenState.probe;

  screenState.probing = true;
  info.textContent = '探测中…';
  try {
    const r = await WS.rpc('screen-probe', { sessionId: s.id, refresh: !!force }, 40000);
    const d = r.data;
    screenState.probe = d;

    if (!d.methods.length) {
      info.textContent = '无可用截屏方式';
      empty.hidden = false;
      const present = Object.entries(d.tools).filter(([, v]) => v).map(([k]) => `<code>${esc(k)}</code>`).join(' ');
      empty.innerHTML =
        `<div style="font-size:13px;color:var(--yellow);margin-bottom:10px">⚠ 远端无法截屏</div>` +
        `<div>系统 <code>${esc(d.os)}</code>　DISPLAY <code>${esc(d.display || '（空）')}</code>`
          + (d.wayland ? `　WAYLAND <code>${esc(d.wayland)}</code>` : '') + `</div>` +
        `<div style="margin-top:8px">已安装的截屏工具：${present || '（无）'}</div>` +
        `<div style="margin-top:12px;color:var(--fg3);font-size:11px;line-height:1.8">` +
        `云服务器 / Docker 容器通常是 headless（没有图形界面），这是正常现象，不是故障。<br>` +
        `若确实需要看画面，可先在远端启动 VNC / X11 转发，或改用其他远程桌面方案。</div>`;
      return d;
    }

    screenState.method = d.methods[0].id;
    const writesTemp = ['scrot', 'gnome', 'macos'].includes(screenState.method);
    screenState.writesTemp = writesTemp;
    info.textContent = d.methods.map(m => m.label).join('  /  ')
      + (writesTemp ? '　· 截图临时文件用完即删' : '　· 直接输出，远端不落盘');
    empty.hidden = true;
    $('#scrStat').textContent = '就绪（未开始）';
    return d;
  } catch (e) {
    info.textContent = '探测失败';
    empty.hidden = false;
    empty.innerHTML = '探测失败：' + esc(e.message);
    $('#scrStat').textContent = '探测失败';
    return null;
  } finally {
    screenState.probing = false;
  }
}

async function grabFrame() {
  if (screenState.busy) return;
  const s = activeSession();
  if (!s || s.status !== 'ok') { stopScreen(); return; }

  screenState.busy = true;
  try {
    const r = await WS.rpc('screen', {
      sessionId: s.id,
      methodId: screenState.method,
      opts: { scale: Number($('#scrScale').value) || 1280, quality: Number($('#scrQuality').value) || 60 },
    }, 40000);

    const d = r.data;
    const img = $('#scrImg');
    img.src = `data:${d.mime};base64,${d.data}`;
    img.hidden = false;
    $('#scrEmpty').hidden = true;
    screenState.frames++;
    screenState.errors = 0;
    screenState.last = d;
    $('#scrStat').textContent =
      `运行中 · ${d.label} · ${d.ms} ms · ${fmtSize(d.bytes)} · 第 ${screenState.frames} 帧`;
    if (!$('#view-screen').classList.contains('active')) stopScreen();
  } catch (e) {
    screenState.errors++;
    $('#scrStat').textContent = `抓帧失败（连续 ${screenState.errors} 次）：${e.message}`;
    if (screenState.errors >= 4) {
      stopScreen();
      toast('连续抓帧失败，已自动停止：' + e.message, 'error');
    }
  } finally {
    screenState.busy = false;
  }
}

function startScreen() {
  const s = activeSession();
  if (!s || s.status !== 'ok') { toast('请先连接会话', 'warn'); return; }
  if (screenState.timer) return;
  if (screenState.probe && !screenState.probe.methods.length) { toast('远端不支持截屏', 'warn'); return; }

  screenState.frames = 0;
  screenState.errors = 0;
  $('#scrToggle').textContent = '■ 停止';
  $('#scrToggle').classList.remove('primary');
  grabFrame();

  const iv = Number($('#scrInterval').value) || 1000;
  screenState.timer = setInterval(() => grabFrame(), iv);
}

function stopScreen() {
  if (screenState.timer) {
    clearInterval(screenState.timer);
    screenState.timer = null;
    const st = $('#scrStat');
    if (st && st.textContent.startsWith('运行中')) st.textContent += '（已停止）';
    // 通知后端兜底清理远端可能残留的截屏临时文件（正常路径已由 trap 删除）
    const s = activeSession();
    if (s && s.status === 'ok') WS.send({ t: 'screen-stop', sessionId: s.id });
  }
  const btn = $('#scrToggle');
  if (btn) { btn.textContent = '▶ 开始'; btn.classList.add('primary'); }
}

function saveScreenFrame() {
  const img = $('#scrImg');
  if (!img || img.hidden || !img.src) { toast('还没有可保存的画面', 'warn'); return; }
  const a = document.createElement('a');
  a.href = img.src;
  a.download = 'remote-screen-' + new Date().toISOString().replace(/[:.]/g, '-')
    + (img.src.startsWith('data:image/png') ? '.png' : '.jpg');
  a.click();
  toast('已保存当前帧', 'success');
}

/* ============================================================
   事件绑定
   ============================================================ */
function bind() {
  $('#newSessionBtn').onclick = () => openConnModal(null);
  $('#addProfileBtn').onclick = () => openConnModal(null);
  $('#termEmptyBtn').onclick = () => openConnModal(null);
  $('#connCancel').onclick = () => $('#connModal').classList.remove('on');
  $('#connOk').onclick = submitConn;
  $('#fAuth').onchange = syncAuthRows;
  $('#fKeyPath').oninput = syncAuthRows;
  $('#fSshHost').onchange = (e) => applySshHost(e.target.value);
  $('#connModal').onclick = (e) => { if (e.target.id === 'connModal') $('#connModal').classList.remove('on'); };

  $$('#viewNav button').forEach(b => b.onclick = () => switchView(b.dataset.view));

  // 终端工具栏
  $$('[data-term]').forEach(b => b.onclick = () => {
    const s = activeSession(); if (!s) return;
    const k = b.dataset.term;
    const map = { 'ctrl-c': '\x03', 'ctrl-d': '\x04', 'ctrl-z': '\x1a' };
    if (k === 'clear') { s.term.clear(); return; }
    WS.send({ t: 'input', sessionId: s.id, data: strToB64(map[k]) });
    s.term.focus();
  });
  $('#disconnectBtn').onclick = () => { if (activeId) closeSession(activeId); };
  $('#reconnectBtn').onclick = async () => {
    const s = activeSession(); if (!s) return;
    s.term.writeln('\r\n\x1b[38;5;75m● 重新连接中…\x1b[0m');
    try {
      await WS.rpc('connect', { sessionId: s.id, config: s.cfg, openShell: true, cols: s.cols, rows: s.rows }, 40000);
      s.status = ''; renderTabs();
    } catch (e) { toast('重连失败: ' + e.message, 'error'); }
  };

  // 文件
  $('#fsUp').onclick = () => { const s = activeSession(); if (!s) return; const p = (s.sftpCwd || '/').replace(/\/[^/]*\/?$/, '') || '/'; fsGo(p); };
  $('#fsHome').onclick = () => fsGo('.');
  $('#fsRoot').onclick = () => fsGo('/');
  $('#fsGo').onclick = () => fsGo($('#fsPath').value.trim() || '/');
  $('#fsRefresh').onclick = () => { const s = activeSession(); if (s) fsGo(s.sftpCwd || '.'); };
  $('#fsPath').onkeydown = (e) => { if (e.key === 'Enter') fsGo($('#fsPath').value.trim() || '/'); };
  $('#fsNewFile').onclick = fsNewFile;
  $('#fsMkdir').onclick = fsNewDir;
  $('#fsUpload').onclick = () => $('#fsFileInput').click();
  $('#fsFileInput').onchange = (e) => { if (e.target.files.length) uploadFiles(e.target.files); e.target.value = ''; };

  // 文件高级搜索
  $('#fsSearchBtn').onclick = doFsSearch;
  $('#fsSearchClear').onclick = clearFsSearch;
  $('#fsSearch').onkeydown = (e) => {
    if (e.key === 'Enter') { e.preventDefault(); doFsSearch(); }
    if (e.key === 'Escape') clearFsSearch();
  };
  ['fsSearchDepth', 'fsSearchCase', 'fsSearchFiles', 'fsSearchDirs', 'fsSearchVcs'].forEach((id) => {
    $('#' + id).onchange = () => {
      if (fsSearchState.active && $('#fsSearch').value.trim()) doFsSearch();
    };
  });

  // 编辑弹窗
  $('#editCancel').onclick = () => $('#editModal').classList.remove('on');
  $('#editSave').onclick = saveEdit;

  // 命令
  $('#cmdSearch').oninput = (e) => renderChips(e.target.value);
  $('#cmdAutoDetect').onchange = rerenderChipsForOs;
  $('#cmdSend').onclick = () => { const v = $('#cmdInput').value.trim(); if (v) sendToTerminal(v); };
  $('#cmdExec').onclick = () => { const v = $('#cmdInput').value.trim(); if (v) execOnce(v); };
  $('#cmdInput').onkeydown = (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); execOnce($('#cmdInput').value.trim()); }
    if (e.key === 'Enter' && e.shiftKey) { e.preventDefault(); sendToTerminal($('#cmdInput').value.trim()); }
    if (e.key === 'Escape') { $('#cmdPreviewTag').hidden = true; }
  };
  $('#cmdInput').oninput = () => { $('#cmdPreviewTag').hidden = true; };

  // 自定义命令 增 / 删 / 改 / 查
  $('#cmdNew').onclick = () => openCmdModal(null);
  $('#cmCancel').onclick = () => $('#cmdModal').classList.remove('on');
  $('#cmSave').onclick = saveCmdModal;
  $('#cmdModal').onclick = (e) => { if (e.target.id === 'cmdModal') $('#cmdModal').classList.remove('on'); };
  $('#cmCmd').onkeydown = (e) => { if (e.key === 'Enter') { e.preventDefault(); saveCmdModal(); } };
  $('#cmdExport').onclick = exportCustomCmds;
  $('#cmdImport').onclick = () => $('#cmdImportFile').click();
  $('#cmdImportFile').onchange = (e) => { if (e.target.files.length) importCustomCmds(e.target.files[0]); e.target.value = ''; };

  // 屏幕
  $('#scrToggle').onclick = () => { if (screenState.timer) stopScreen(); else startScreen(); };
  $('#scrProbe').onclick = () => { screenState.method = null; probeScreen(true); };
  $('#scrSave').onclick = saveScreenFrame;
  $('#scrFull').onclick = () => $('#scrImg').classList.toggle('zoom');
  $('#scrInterval').onchange = () => { if (screenState.timer) { stopScreen(); startScreen(); } };
  $('#scrScale').onchange = () => { $('#scrFull').title = '缩放宽度 ' + $('#scrScale').value + 'px'; };
  $('#scrImg').onclick = () => $('#scrImg').classList.toggle('zoom');

  // 监控
  $('#monRefresh').onclick = refreshMonitor;
  setupMonAuto();

  // 转发
  $('#fwdStart').onclick = startForward;
  $('#fwdRefresh').onclick = refreshForwards;
  $('#fwdMode').onchange = () => {
    const socks = $('#fwdMode').value === 'socks5';
    $('#fwdArrow').style.display = socks ? 'none' : '';
    $('#fwdDstHost').style.display = socks ? 'none' : '';
    $('#fwdDstPort').style.display = socks ? 'none' : '';
  };

  // 全局快捷键
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && $('#view-commands').classList.contains('active')) {
      e.preventDefault(); execOnce($('#cmdInput').value.trim());
    }
    if (e.key === 'Escape') {
      $('#connModal').classList.remove('on');
      $('#editModal').classList.remove('on');
      $('#cmdModal').classList.remove('on');
    }
  });

  window.addEventListener('resize', () => {
    for (const [, s] of sessions) { if (s.id === activeId) { try { s.fit.fit(); } catch {} } }
  });
}

/* ============================================================
   启动
   ============================================================ */
/** 启动自检：依赖库与关键 DOM 缺失时直接报到页面错误面板 */
function selfCheck() {
  const problems = [];
  if (!window.Terminal) problems.push('xterm.js 未加载（window.Terminal 缺失）');
  if (!window.FitAddon || !window.FitAddon.FitAddon) problems.push('addon-fit 未加载（window.FitAddon.FitAddon 缺失）');
  const need = [
    'view-terminal', 'view-files', 'view-commands', 'view-monitor', 'view-screen', 'view-forward',
    'cmdInput', 'cmdChips', 'cmdCats', 'cmdOut', 'cmdPreviewTag', 'cmdSearch', 'cmdModal',
    'fsList', 'fsSearch', 'fsSearchInfo', 'fsPath',
    'scrImg', 'scrToggle', 'scrStat', 'scrInfo', 'scrEmpty',
    'connModal', 'editModal', 'toasts', 'tabs', 'viewNav', 'profileList',
  ];
  for (const id of need) {
    if (!document.getElementById(id)) problems.push('缺少 DOM 元素 #' + id);
  }
  if (problems.length && typeof window.__sshGuiFatal === 'function') {
    window.__sshGuiFatal('启动自检未通过', problems.join('；'));
  }
  return problems;
}

(async function main() {
  selfCheck();
  WS.connect();
  registerGlobalHandlers();
  bind();
  renderCats();
  renderChips();
  await loadProfiles();
  loadSshHosts();
  await loadCustomCmds();
  $('#fsList').innerHTML = '<div class="fs-empty">请先连接一个会话</div>';
  $('#fwdList').innerHTML = '<div class="fs-empty">请先连接一个会话</div>';
  $('#monCards').innerHTML = '<div class="fs-empty">请先连接一个会话</div>';
  switchView('terminal');

  if (profiles.length) {
    toast('已加载 ' + profiles.length + ' 个连接配置，点击左侧即可连接', 'info', 'SSH GUI');
  } else {
    toast('点右上角 + 新建第一个 SSH 连接', 'info', 'SSH GUI 已就绪');
  }
})();
