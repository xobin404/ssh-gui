'use strict';
/**
 * SSH GUI —— 真实 SSH 后端
 *  - 真实连接：ssh2（密码 / 私钥 / passphrase / agent / keyboard-interactive）
 *  - PTY 交互终端（WebSocket 双向流）
 *  - 一次性命令执行（exec）
 *  - SFTP 文件管理（列表/读/写/上传/下载/新建/重命名/删除）
 *  - 本地端口转发 + SOCKS5 动态转发
 *  - 主机密钥 TOFU 校验（known_hosts）
 */
const http = require('http');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const net = require('net');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');
const { Client } = require('ssh2');
const sshconfig = require('./sshconfig');

const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const DATA_DIR = path.join(ROOT, 'data');
const PROFILES_FILE = path.join(DATA_DIR, 'profiles.json');
const KNOWN_HOSTS_FILE = path.join(DATA_DIR, 'known_hosts.json');
const CUSTOM_CMDS_FILE = path.join(DATA_DIR, 'custom-commands.json');

const HOST = process.env.SSHGUI_HOST || '127.0.0.1';
const PORT = Number(process.env.SSHGUI_PORT || 7788);

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

/* ------------------------------------------------------------------ */
/* 工具                                                                */
/* ------------------------------------------------------------------ */
function log(...a) {
  console.log(`[${new Date().toLocaleTimeString()}]`, ...a);
}

async function readJson(file, fallback) {
  try {
    const t = await fsp.readFile(file, 'utf8');
    return JSON.parse(t);
  } catch {
    return fallback;
  }
}

async function writeJson(file, obj) {
  await fsp.writeFile(file, JSON.stringify(obj, null, 2), { encoding: 'utf8', mode: 0o600 });
}

function fingerprint(keyBuf) {
  return 'SHA256:' + crypto.createHash('sha256').update(keyBuf).digest('base64').replace(/=+$/, '');
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function id(prefix) {
  return prefix + '_' + crypto.randomBytes(8).toString('hex');
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.map': 'application/json; charset=utf-8',
};

/* ------------------------------------------------------------------ */
/* 主机密钥 TOFU                                                        */
/* ------------------------------------------------------------------ */
let knownHosts = {};

async function loadKnownHosts() {
  knownHosts = await readJson(KNOWN_HOSTS_FILE, {});
}
async function saveKnownHosts() {
  await writeJson(KNOWN_HOSTS_FILE, knownHosts).catch(() => {});
}

function makeHostVerifier(ctx, events) {
  return function hostVerifier(key, callback) {
    let done = false;
    const finish = (ok, msg) => {
      if (done) return;
      done = true;
      if (msg) events.push(msg);
      callback(ok);
    };
    try {
      const fp = fingerprint(key);
      if (ctx.ignoreHostKey) {
        knownHosts[ctx.hostKey] = fp;
        saveKnownHosts();
        return finish(true, `已忽略主机密钥校验: ${fp}`);
      }
      const recorded = knownHosts[ctx.hostKey];
      if (!recorded) {
        // 命令行 ssh 已信任过的主机，这里直接沿用，不必重新确认
        if (sshconfig.isTrustedByOpenSsh(ctx.host, ctx.port, fp)) {
          knownHosts[ctx.hostKey] = fp;
          saveKnownHosts();
          return finish(true, `已沿用 ~/.ssh/known_hosts 中的主机指纹: ${fp}`);
        }
        knownHosts[ctx.hostKey] = fp;
        saveKnownHosts();
        return finish(true, `首次连接，已记录主机指纹: ${fp}`);
      }
      if (safeEqual(recorded, fp)) return finish(true);
      return finish(false,
        `主机密钥不匹配！已记录 ${recorded}，实际 ${fp}。` +
        `若确认服务器已更换密钥，请勾选「忽略主机密钥校验」后重连。`);
    } catch (e) {
      return finish(false, '主机密钥校验异常: ' + e.message);
    }
  };
}

/* ------------------------------------------------------------------ */
/* 连接参数构建                                                         */
/* ------------------------------------------------------------------ */
const BASE_ALGORITHMS = {
  kex: [
    'curve25519-sha256', 'curve25519-sha256@libssh.org',
    'ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521',
    'diffie-hellman-group-exchange-sha256',
    'diffie-hellman-group16-sha512', 'diffie-hellman-group18-sha512',
    'diffie-hellman-group14-sha256',
  ],
  cipher: [
    'chacha20-poly1305@openssh.com',
    'aes128-gcm@openssh.com', 'aes256-gcm@openssh.com',
    'aes128-ctr', 'aes192-ctr', 'aes256-ctr',
  ],
  serverHostKey: [
    'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521',
    'rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa',
  ],
  hmac: ['hmac-sha2-256-etm@openssh.com', 'hmac-sha2-512-etm@openssh.com', 'hmac-sha2-256', 'hmac-sha2-512', 'hmac-sha1'],
};

const LEGACY_ADDITIONS = {
  kex: ['diffie-hellman-group14-sha1', 'diffie-hellman-group1-sha1', 'diffie-hellman-group-exchange-sha1'],
  cipher: ['aes128-cbc', 'aes256-cbc', '3des-cbc'],
  serverHostKey: ['ssh-dss'],
  hmac: ['hmac-sha1-96', 'hmac-md5'],
};

/**
 * 判断某个认证候选失败后，是否可以继续尝试下一个候选。
 *  - 认证被拒 / agent 不可用 / 私钥无法解析  → 换下一种
 *  - 网络不通 / 主机密钥不匹配 / 协议层错误  → 换什么都没用，直接失败
 */
const FATAL_LEVELS = ['handshake', 'protocol', 'client-timeout', 'client-socket', 'client-dns'];
const FATAL_MSG = /Host denied|verification failed|ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND|EHOSTUNREACH|ENETUNREACH|Timed out while waiting|No matching (key exchange|host key|cipher|MAC)/i;
const SKIP_MSG = /Cannot parse privateKey|does not contain a \(valid\) private key|Encrypted private key|Cannot connect to agent|No agent|agent/i;

function isAuthSkippable(e) {
  if (!e) return false;
  const lv = e.level || '';
  const msg = e.message || '';
  if (FATAL_LEVELS.includes(lv)) return false;
  if (FATAL_MSG.test(msg)) return false;
  if (lv === 'client-authentication' || lv === 'agent') return true;
  if (SKIP_MSG.test(msg)) return true;
  return false;
}

/**
 * 解析连接目标：支持 ~/.ssh/config 里的 Host 别名
 * （HostName / Port / User 缺省时由别名补齐，但界面显式填写的值优先）
 */
function resolveTarget(cfg, events) {
  const t = {
    host: String(cfg.host || '').trim(),
    port: Number(cfg.port) || null,
    username: String(cfg.username || '').trim() || null,
  };

  if (cfg.useSshConfig !== false) {
    const alias = sshconfig.resolveAlias(t.host);
    if (alias) {
      if (alias.hostName) {
        if (alias.hostName !== t.host) events.push(`~/.ssh/config: ${t.host} → ${alias.hostName}`);
        t.host = alias.hostName;
      }
      if (!t.port && alias.port) { t.port = alias.port; events.push(`~/.ssh/config: 端口 ${alias.port}`); }
      if (!t.username && alias.user) { t.username = alias.user; events.push(`~/.ssh/config: 用户 ${alias.user}`); }
      if (alias.identityFile && alias.identityFile.length) {
        events.push(`~/.ssh/config: 私钥 ${alias.identityFile.map((p) => path.basename(p)).join(', ')}`);
      }
      if (alias.proxyJump) t.proxyJump = alias.proxyJump;
    }
  }

  t.port = t.port || 22;
  t.username = t.username || 'root';
  return t;
}

/**
 * 构建认证候选列表，顺序模仿 OpenSSH：
 *   agent → ~/.ssh/config 指定私钥 → 默认私钥 → 密码
 * 每种候选都是可直接交给 ssh2 的字段集合。
 */
async function buildAuthCandidates(cfg, target) {
  const list = [];
  const alias = (cfg.useSshConfig !== false) ? sshconfig.resolveAlias(String(cfg.host || '').trim()) : null;

  const addKeyPath = async (p, label) => {
    const full = sshconfig.expandHome(p);
    try {
      const key = await fsp.readFile(full);
      list.push({ privateKey: key, passphrase: cfg.passphrase || undefined, label });
    } catch (e) {
      // 私钥不存在/不可读：跳过，不影响其他候选
    }
  };

  if (cfg.authType === 'password') {
    list.push({ password: cfg.password || '', label: '密码' });
    return list;
  }

  if (cfg.authType === 'key') {
    if (cfg.privateKey && String(cfg.privateKey).trim()) {
      list.push({ privateKey: String(cfg.privateKey), passphrase: cfg.passphrase || undefined, label: '粘贴的私钥' });
    }
    if (cfg.privateKeyPath) await addKeyPath(cfg.privateKeyPath, path.basename(cfg.privateKeyPath));
    if (cfg.password) list.push({ password: cfg.password, label: '密码' });
    return list;
  }

  if (cfg.authType === 'agent') {
    const a = sshconfig.detectAgent();
    if (a) list.push({ agent: a, label: 'SSH Agent' });
    if (cfg.password) list.push({ password: cfg.password, label: '密码' });
    return list;
  }

  /* ---- auto：与命令行 ssh 行为对齐 ---- */
  const agent = sshconfig.detectAgent();
  if (agent) list.push({ agent, label: 'SSH Agent' });

  if (alias && alias.identityFile) {
    for (const p of alias.identityFile) {
      await addKeyPath(p, path.basename(p) + ' (ssh config)');
    }
  }
  for (const p of sshconfig.defaultKeyPaths()) {
    await addKeyPath(p, path.basename(p));
  }
  if (cfg.password) list.push({ password: cfg.password, label: '密码' });
  return list;
}

/* ------------------------------------------------------------------ */
/* 会话管理                                                             */
/* ------------------------------------------------------------------ */
/** sessionId -> session object */
const sessions = new Map();

class Session {
  constructor(sessionId, ws, cfg) {
    this.id = sessionId;
    this.ws = ws;
    this.cfg = cfg;
    this.conn = null;
    this.stream = null;
    this.sftp = null;
    this.forwards = new Map();
    this.closed = false;
    this.label = cfg.label || `${cfg.username || 'root'}@${cfg.host}`;
  }

  send(obj) {
    if (this.ws.readyState === 1) {
      try { this.ws.send(JSON.stringify(obj)); } catch { /* ignore */ }
    }
  }

  sendB64(type, buf) {
    this.send({ t: type, sessionId: this.id, data: Buffer.from(buf).toString('base64') });
  }

  notify(level, message) {
    this.send({ t: 'notice', sessionId: this.id, level, message });
  }

  async connect(shellOpts) {
    const events = [];
    this._events = events;
    const target = resolveTarget(this.cfg, events);
    this.target = target;
    if (this.cfg.label) this.label = this.cfg.label;
    else this.label = `${target.username}@${target.host}`;

    log(`→ 连接 ${target.username}@${target.host}:${target.port} (认证: ${this.cfg.authType || 'auto'})`);
    for (const ev of events) this.notify('info', ev);

    const candidates = await buildAuthCandidates(this.cfg, target);
    if (!candidates.length) {
      throw new Error('没有可用的认证方式：请填写密码，或确认本机存在 ~/.ssh 私钥 / 已启动 ssh-agent');
    }

    let lastErr = null;
    for (let i = 0; i < candidates.length; i++) {
      const cand = candidates[i];
      if (candidates.length > 1) {
        this.notify('info', `认证 [${i + 1}/${candidates.length}]：${cand.label}`);
      }
      try {
        await this._tryConnect(target, cand);
        this._authUsed = cand.label;
        this.notify('success', `已连接 ${this.label}（认证方式：${cand.label}）`);
        if (shellOpts && shellOpts.open) {
          await this.openShell(shellOpts.cols || 80, shellOpts.rows || 24);
        }
        return this;
      } catch (e) {
        lastErr = e;
        if (isAuthSkippable(e)) {
          this.notify('info', `${cand.label} 不可用（${e.message}），换下一种`);
          continue;
        }
        throw e;
      }
    }
    throw new Error(
      `所有认证方式均失败（已尝试 ${candidates.length} 种：${candidates.map((c) => c.label).join(' → ')}）` +
      (lastErr ? `；最后一次错误：${lastErr.message}` : '')
    );
  }

  /** 单次连接尝试（SSH 层） */
  _tryConnect(target, cand) {
    return new Promise((resolve, reject) => {
      const config = {
        host: target.host,
        port: target.port,
        username: target.username,
        readyTimeout: Number(this.cfg.readyTimeout) || 20000,
        keepaliveInterval: Number(this.cfg.keepaliveInterval) || 15000,
        keepaliveCountMax: 6,
        tryKeyboard: true,
      };
      for (const k of Object.keys(cand)) {
        if (k !== 'label') config[k] = cand[k];
      }
      if (this.cfg.legacy) {
        config.algorithms = {};
        for (const k of Object.keys(BASE_ALGORITHMS)) {
          config.algorithms[k] = [...BASE_ALGORITHMS[k], ...(LEGACY_ADDITIONS[k] || [])];
        }
      }
      if (this.cfg.agentForward) config.agentForward = true;
      config.hostVerifier = makeHostVerifier(
        {
          hostKey: `${target.host}:${target.port}`,
          host: target.host,
          port: target.port,
          ignoreHostKey: !!this.cfg.ignoreHostKey,
        },
        this._events,
      );
      if (process.env.SSHGUI_DEBUG) config.debug = (s) => console.log('  [ssh2]', s);

      const conn = new Client();
      let settled = false;
      const ok = () => { if (!settled) { settled = true; resolve(); } };
      const fail = (e) => {
        if (settled) return;
        settled = true;
        try { conn.end(); } catch { }
        reject(e);
      };

      conn.on('banner', (msg) => this.notify('info', String(msg).trim()));
      conn.on('greeting', (msg) => this.notify('info', String(msg).trim()));

      // 键盘交互（部分服务器用它代替 password）
      conn.on('keyboard-interactive', (name, instr, lang, prompts, finish) => {
        const pw = this.cfg.password || (cand.password !== undefined ? cand.password : '');
        finish(prompts.map(() => pw));
      });

      conn.on('ready', () => {
        this.conn = conn;
        log(`✔ SSH 握手成功 ${this.label} (${cand.label})`);
        this.send({ t: 'connected', sessionId: this.id, label: this.label });
        ok();
      });

      conn.on('error', (err) => {
        log(`✖ 连接失败 ${this.label} [${cand.label}]: ${err.message}`);
        fail(err);
      });

      conn.on('close', () => {
        if (this.conn === conn) {
          this.send({ t: 'closed', sessionId: this.id, reason: '连接已关闭' });
          cleanupSession(this.id);
        }
      });

      try {
        conn.connect(config);
      } catch (e) {
        fail(e);
      }
    });
  }

  openShell(cols, rows) {
    return new Promise((resolve, reject) => {
      if (!this.conn) return reject(new Error('未连接'));
      if (this.stream) return resolve();
      this.conn.shell(
        { term: 'xterm-256color', cols, rows, width: 0, height: 0 },
        (err, stream) => {
          if (err) return reject(err);
          this.stream = stream;
          stream.on('data', (d) => this.sendB64('output', d));
          stream.stderr && stream.stderr.on('data', (d) => this.sendB64('output', d));
          stream.on('close', () => {
            this.send({ t: 'shell-closed', sessionId: this.id });
            this.stream = null;
          });
          this.send({ t: 'shell-ready', sessionId: this.id });
          resolve();
        }
      );
    });
  }

  write(data) {
    if (this.stream) {
      try { this.stream.write(data); } catch { /* ignore */ }
      return true;
    }
    return false;
  }

  resize(cols, rows) {
    if (this.stream && this.stream.setWindow) {
      try { this.stream.setWindow(rows, cols, 0, 0); } catch { /* ignore */ }
    }
  }

  /** 一次性执行命令，返回 {stdout, stderr, code} */
  exec(command) {
    return new Promise((resolve, reject) => {
      if (!this.conn) return reject(new Error('未连接'));
      this.conn.exec(command, { pty: false }, (err, stream) => {
        if (err) return reject(err);
        let stdout = '';
        let stderr = '';
        let code = null;
        stream.on('data', (d) => { stdout += d.toString('utf8'); });
        stream.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
        stream.on('exit', (c) => { code = c; });
        stream.on('close', (c) => {
          resolve({ stdout, stderr, code: code === null ? c : code });
        });
      });
    });
  }

  /** 一次性执行命令，返回原始二进制 stdout（截屏、导出等场景） */
  execBinary(command, maxBytes = 16 * 1024 * 1024) {
    return new Promise((resolve, reject) => {
      if (!this.conn) return reject(new Error('未连接'));
      this.conn.exec(command, { pty: false }, (err, stream) => {
        if (err) return reject(err);
        const chunks = [];
        let total = 0;
        let stderr = '';
        let code = null;
        let over = false;
        stream.on('data', (d) => {
          total += d.length;
          if (total > maxBytes) { over = true; return; }
          chunks.push(d);
        });
        stream.stderr.on('data', (d) => { if (stderr.length < 4000) stderr += d.toString('utf8'); });
        stream.on('exit', (c) => { code = c; });
        stream.on('close', (c) => {
          if (over) return reject(new Error(`输出超过上限 ${(maxBytes / 1048576).toFixed(0)} MB`));
          resolve({ buffer: Buffer.concat(chunks), code: code === null ? c : code, stderr });
        });
      });
    });
  }

  /** 兜底清理截屏可能在远端留下的临时文件（尽力而为，失败不影响主流程） */
  async sweepScreenTemp() {
    if (!this.conn || this.closed) return false;
    try {
      await this.exec(SCREEN_SWEEP_CMD);
      return true;
    } catch {
      return false;
    }
  }

  async getSftp() {
    if (this.sftp) return this.sftp;
    if (!this.conn) throw new Error('未连接');
    this.sftp = await new Promise((resolve, reject) => {
      this.conn.sftp((err, sftp) => (err ? reject(err) : resolve(sftp)));
    });
    return this.sftp;
  }

  async startLocalForward(fwd) {
    const key = fwd.forwardId;
    if (this.forwards.has(key)) throw new Error('转发已存在');

    const server = net.createServer((socket) => {
      this.conn.forwardOut(
        fwd.srcHost || '127.0.0.1',
        fwd.srcPort,
        fwd.dstHost,
        fwd.dstPort,
        (err, stream) => {
          if (err) {
            this.notify('error', `转发失败 ${fwd.srcPort}→${fwd.dstHost}:${fwd.dstPort}: ${err.message}`);
            socket.destroy();
            return;
          }
          socket.pipe(stream).pipe(socket);
          stream.on('close', () => socket.destroy());
          socket.on('error', () => stream.destroy());
          stream.on('error', () => socket.destroy());
        }
      );
    });

    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(fwd.srcPort, fwd.srcHost || '127.0.0.1', resolve);
    });

    this.forwards.set(key, { type: 'local', server, fwd });
    return { listening: server.address() };
  }

  async startSocksForward(fwd) {
    const key = fwd.forwardId;
    if (this.forwards.has(key)) throw new Error('转发已存在');

    const server = net.createServer((socket) => {
      let stage = 'greeting';
      let buf = Buffer.alloc(0);

      const onData = (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        try {
          if (stage === 'greeting') {
            if (buf.length < 2) return;
            const nMethods = buf[1];
            if (buf.length < 2 + nMethods) return;
            buf = buf.slice(2 + nMethods);
            socket.write(Buffer.from([0x05, 0x00]));
            stage = 'request';
          }
          if (stage === 'request') {
            if (buf.length < 4) return;
            const atyp = buf[3];
            let host, port, need;
            if (atyp === 0x01) {
              need = 4 + 4 + 2;
              if (buf.length < need) return;
              host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
              port = buf.readUInt16BE(8);
            } else if (atyp === 0x03) {
              const len = buf[4];
              need = 4 + 1 + len + 2;
              if (buf.length < need) return;
              host = buf.slice(5, 5 + len).toString('utf8');
              port = buf.readUInt16BE(5 + len);
            } else if (atyp === 0x04) {
              need = 4 + 16 + 2;
              if (buf.length < need) return;
              const parts = [];
              for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(4 + i).toString(16));
              host = parts.join(':');
              port = buf.readUInt16BE(20);
            } else {
              socket.destroy();
              return;
            }
            buf = buf.slice(need);
            socket.removeListener('data', onData);
            stage = 'connected';

            this.conn.forwardOut('127.0.0.1', 0, host, port, (err, stream) => {
              if (err) {
                socket.write(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                socket.destroy();
                return;
              }
              const rep = Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
              socket.write(rep);
              if (buf.length) stream.write(buf);
              socket.pipe(stream).pipe(socket);
              stream.on('close', () => socket.destroy());
              stream.on('error', () => socket.destroy());
            });
          }
        } catch {
          socket.destroy();
        }
      };
      socket.on('data', onData);
      socket.on('error', () => {});
    });

    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(fwd.srcPort, fwd.srcHost || '127.0.0.1', resolve);
    });

    this.forwards.set(key, { type: 'socks5', server, fwd });
    return { listening: server.address() };
  }

  stopForward(forwardId) {
    const f = this.forwards.get(forwardId);
    if (!f) return false;
    try { f.server.close(); } catch { /* ignore */ }
    this.forwards.delete(forwardId);
    return true;
  }

  dispose() {
    this.closed = true;
    for (const [k] of this.forwards) this.stopForward(k);
    try { if (this.sftp) this.sftp.end(); } catch {}
    try { if (this.stream) this.stream.end(); } catch {}

    const conn = this.conn;
    this.conn = null;

    if (conn && this._screenUsed) {
      // 本次会话用过截屏：断开前先兜底清理远端临时目录，给它一点时间完成
      try { conn.exec(SCREEN_SWEEP_CMD, () => {}); } catch { /* ignore */ }
      setTimeout(() => { try { conn.end(); } catch { /* ignore */ } }, 500);
    } else {
      try { if (conn) conn.end(); } catch { /* ignore */ }
    }
  }
}

function cleanupSession(sessionId) {
  const s = sessions.get(sessionId);
  if (s) {
    s.dispose();
    sessions.delete(sessionId);
  }
}

/* ------------------------------------------------------------------ */
/* SFTP 操作                                                            */
/* ------------------------------------------------------------------ */
async function sftpList(session, p) {
  const sftp = await session.getSftp();
  const target = p || '.';
  const list = await new Promise((resolve, reject) => {
    sftp.readdir(target, (err, items) => (err ? reject(err) : resolve(items)));
  });
  const entries = list
    .filter((it) => it.filename !== '.' && it.filename !== '..')
    .map((it) => {
      const a = it.attrs || {};
      const mode = a.mode || 0;
      const isDir = (mode & 0o170000) === 0o040000;
      const isLink = (mode & 0o170000) === 0o120000;
      return {
        name: it.filename,
        size: a.size || 0,
        mtime: (a.mtime || 0) * 1000,
        mode: mode & 0o7777,
        modeStr: modeToString(mode),
        isDir,
        isLink,
        uid: a.uid,
        gid: a.gid,
      };
    })
    .sort((x, y) => (x.isDir === y.isDir ? x.name.localeCompare(y.name) : x.isDir ? -1 : 1));

  const cwd = await new Promise((resolve) => {
    sftp.realpath(target, (err, abs) => resolve(err ? target : abs));
  });
  return { path: cwd, entries };
}

function modeToString(mode) {
  const t = mode & 0o170000;
  let s = t === 0o040000 ? 'd' : t === 0o120000 ? 'l' : '-';
  const bits = ['r', 'w', 'x'];
  for (let i = 8; i >= 0; i--) s += mode & (1 << i) ? bits[(8 - i) % 3] : '-';
  return s;
}

async function sftpRead(session, p, maxBytes = 2 * 1024 * 1024) {
  const sftp = await session.getSftp();
  const stat = await new Promise((resolve, reject) => {
    sftp.stat(p, (err, st) => (err ? reject(err) : resolve(st)));
  });
  if (stat.size > maxBytes) {
    throw new Error(`文件过大 (${(stat.size / 1048576).toFixed(2)} MB)，超过编辑器上限 ${(maxBytes / 1048576).toFixed(0)} MB`);
  }
  const buf = await new Promise((resolve, reject) => {
    sftp.readFile(p, (err, data) => (err ? reject(err) : resolve(data)));
  });
  // 二进制检测
  const isBinary = buf.slice(0, 8000).includes(0);
  return { content: isBinary ? null : buf.toString('utf8'), size: stat.size, isBinary };
}

async function sftpWrite(session, p, content) {
  const sftp = await session.getSftp();
  await new Promise((resolve, reject) => {
    sftp.writeFile(p, Buffer.from(content, 'utf8'), (err) => (err ? reject(err) : resolve()));
  });
  return { ok: true };
}

async function sftpMkdir(session, p) {
  const sftp = await session.getSftp();
  await new Promise((resolve, reject) => {
    sftp.mkdir(p, { mode: 0o755 }, (err) => (err ? reject(err) : resolve()));
  });
  return { ok: true };
}

async function sftpDelete(session, p, isDir) {
  const sftp = await session.getSftp();
  const call = (fn, ...args) => new Promise((res, rej) => sftp[fn](...args, (e, r) => (e ? rej(e) : res(r))));
  const rmrf = async (target) => {
    const items = await call('readdir', target);
    for (const it of items) {
      if (it.filename === '.' || it.filename === '..') continue;
      const child = target.replace(/\/+$/, '') + '/' + it.filename;
      const childIsDir = ((it.attrs.mode & 0o170000) === 0o040000);
      if (childIsDir) await rmrf(child);
      else await call('unlink', child);
    }
    await call('rmdir', target);
  };
  if (isDir) await rmrf(p);
  else await call('unlink', p);
  return { ok: true };
}

async function sftpRename(session, from, to) {
  const sftp = await session.getSftp();
  await new Promise((resolve, reject) => {
    sftp.rename(from, to, (err) => (err ? reject(err) : resolve()));
  });
  return { ok: true };
}

async function sftpStat(session, p) {
  const sftp = await session.getSftp();
  const st = await new Promise((resolve, reject) => {
    sftp.stat(p, (err, s) => (err ? reject(err) : resolve(s)));
  });
  return { size: st.size, mtime: st.mtime * 1000, mode: modeToString(st.mode), isDir: (st.mode & 0o170000) === 0o040000 };
}

/* ------------------------------------------------------------------ */
/* 文件名模糊搜索（忽略大小写）                                          */
/* ------------------------------------------------------------------ */
/**
 * 模糊匹配打分。默认忽略大小写。
 *   完全相等 → 最高分；连续子串 → 次高（越靠前越高）；
 *   否则按子序列顺序匹配（fuzzy），越紧凑 / 越靠前 / 连续命中越多分越高。
 * 不匹配返回 null。
 */
function fuzzyScore(query, target, caseSensitive) {
  const q = caseSensitive ? query : query.toLowerCase();
  const t = caseSensitive ? target : target.toLowerCase();
  if (!q) return 0;
  if (t === q) return 100000;

  const idx = t.indexOf(q);
  if (idx >= 0) {
    return 50000 + Math.max(0, 400 - idx) + Math.round((q.length / Math.max(t.length, 1)) * 500);
  }

  let ti = 0, firstIdx = -1, lastIdx = -1, streak = 0, bestStreak = 0;
  for (let qi = 0; qi < q.length; qi++) {
    const ch = q[qi];
    let found = -1;
    while (ti < t.length) {
      if (t[ti] === ch) { found = ti; ti++; break; }
      ti++;
    }
    if (found < 0) return null;
    if (firstIdx < 0) firstIdx = found;
    if (lastIdx >= 0 && found === lastIdx + 1) streak++; else streak = 1;
    if (streak > bestStreak) bestStreak = streak;
    lastIdx = found;
  }
  const span = Math.max(lastIdx - firstIdx + 1, 1);
  return 1000
    + Math.round((q.length / span) * 600)
    + Math.max(0, 300 - firstIdx)
    + bestStreak * 40;
}

const SKIP_DIRS = new Set(['.git', '.svn', '.hg', 'node_modules', '__pycache__', '.cache', '.npm']);

/** 递归模糊搜索文件名；带深度 / 扫描量 / 时间预算，避免拖垮远端 */
async function sftpSearch(session, opts = {}) {
  const sftp = await session.getSftp();
  const call = (fn, ...args) => new Promise((res, rej) => sftp[fn](...args, (e, r) => (e ? rej(e) : res(r))));

  const root = opts.root || '.';
  const query = String(opts.query || '');
  const caseSensitive = !!opts.caseSensitive;
  const includeDirs = opts.includeDirs !== false;
  const includeFiles = opts.includeFiles !== false;
  const maxDepth = Math.min(Math.max(Number(opts.maxDepth) || 6, 1), 24);
  const maxResults = Math.min(Math.max(Number(opts.maxResults) || 300, 1), 3000);
  const maxEntries = Math.min(Math.max(Number(opts.maxEntries) || 40000, 100), 400000);
  const budgetMs = Math.min(Math.max(Number(opts.budgetMs) || 12000, 500), 120000);
  const skipVcs = opts.skipVcs !== false;
  const started = Date.now();

  const hardCap = maxResults * 3;
  const results = [];
  let scanned = 0;
  let truncated = false;
  const seen = new Set();

  let frontier = [{ dir: root, depth: 0 }];
  const CONCURRENCY = 6;

  while (frontier.length) {
    if (Date.now() - started > budgetMs) { truncated = true; break; }
    if (scanned >= maxEntries) { truncated = true; break; }
    if (results.length >= hardCap) { truncated = true; break; }

    const batch = frontier.splice(0, CONCURRENCY);
    const listings = await Promise.all(batch.map(async ({ dir, depth }) => {
      try { return { dir, depth, items: await call('readdir', dir) }; }
      catch { return { dir, depth, items: [] }; }
    }));

    const nextDirs = [];
    for (const { dir, depth, items } of listings) {
      const base = dir.replace(/\/+$/, '') || '/';
      for (const it of items) {
        const name = it.filename;
        if (name === '.' || name === '..') continue;
        scanned++;
        if (scanned > maxEntries) { truncated = true; break; }

        const full = base === '/' ? '/' + name : base + '/' + name;
        const mode = (it.attrs && it.attrs.mode) || 0;
        const isDir = (mode & 0o170000) === 0o040000;

        const sc = fuzzyScore(query, name, caseSensitive);
        if (sc !== null && ((isDir && includeDirs) || (!isDir && includeFiles))) {
          results.push({
            name, path: full, dir: base, isDir, score: sc,
            size: (it.attrs && it.attrs.size) || 0,
            mtime: ((it.attrs && it.attrs.mtime) || 0) * 1000,
            modeStr: modeToString(mode),
          });
        }

        if (isDir && depth + 1 < maxDepth && !seen.has(full)) {
          if (!(skipVcs && SKIP_DIRS.has(name))) {
            seen.add(full);
            nextDirs.push({ dir: full, depth: depth + 1 });
          }
        }
      }
    }
    frontier = frontier.concat(nextDirs);
  }

  results.sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
  if (results.length > maxResults) truncated = true;

  const cwd = await new Promise((res) => {
    sftp.realpath(root, (e, abs) => res(e ? root : abs));
  });

  return {
    root: cwd, query, scanned, matched: results.length,
    truncated, elapsedMs: Date.now() - started,
    results: results.slice(0, maxResults),
  };
}

/** 新建文件（默认不覆盖已存在文件） */
async function sftpCreate(session, p, content, overwrite) {
  const sftp = await session.getSftp();
  const call = (fn, ...args) => new Promise((res, rej) => sftp[fn](...args, (e, r) => (e ? rej(e) : res(r))));
  let exists = false;
  try { await call('stat', p); exists = true; } catch { exists = false; }
  if (exists && !overwrite) throw new Error('目标已存在：' + p);
  await call('writeFile', p, Buffer.from(content || '', 'utf8'));
  return { ok: true, path: p, created: !exists };
}

/** 递归创建目录（已存在则跳过） */
async function sftpMkdirp(session, p) {
  const sftp = await session.getSftp();
  const call = (fn, ...args) => new Promise((res, rej) => sftp[fn](...args, (e, r) => (e ? rej(e) : res(r))));
  const norm = String(p).replace(/\\/g, '/');
  const parts = norm.split('/').filter(Boolean);
  let cur = norm.startsWith('/') ? '' : '.';
  const made = [];
  for (const part of parts) {
    cur = cur === '' ? '/' + part : (cur === '.' ? part : cur + '/' + part);
    try { await call('mkdir', cur, { mode: 0o755 }); made.push(cur); }
    catch { /* 已存在 */ }
  }
  return { ok: true, path: norm, made };
}

/* ------------------------------------------------------------------ */
/* 远端屏幕截取                                                         */
/* ------------------------------------------------------------------ */
const screencap = require('./screencap');
const SCREEN_SWEEP_CMD = screencap.SCREEN_SWEEP_CMD;
const screenCommand = screencap.screenCommand;
const screenMethodWritesTemp = screencap.screenMethodWritesTemp;

/** 探测远端可用的截屏方式（结果缓存在 session 上） */
async function detectScreenMethods(session, force) {
  if (session._screenInfo && !force) return session._screenInfo;
  const r = await session.exec(screencap.SCREEN_PROBE_CMD);
  const info = screencap.parseProbeOutput(r.stdout || '');
  session._screenInfo = info;
  return info;
}

/** 截取一帧，返回 base64 JPEG/PNG。同一会话内串行，避免并发抓帧互相干扰 */
async function captureScreen(session, methodId, opts = {}) {
  const info = await detectScreenMethods(session, !!opts.refreshProbe);
  const method = (methodId ? info.methods.find((m) => m.id === methodId) : null) || info.methods[0];

  if (!method) {
    const detail = info.os === 'Darwin'
      ? '远端未找到 screencapture'
      : (info.display || info.wayland
        ? `远端缺少截屏工具（已检测：DISPLAY=${info.display || '空'}${info.wayland ? '，WAYLAND=' + info.wayland : ''}）`
        : '远端没有图形界面（headless，DISPLAY 为空），无法截屏');
    throw new Error(detail);
  }

  if (session._screenBusy) throw new Error('上一帧尚未完成，请稍后再试');

  const o = {
    display: opts.display || info.display || ':0.0',
    scale: Math.min(Math.max(Number(opts.scale) || 1280, 160), 3840),
    quality: Math.min(Math.max(Number(opts.quality) || 60, 10), 95),
  };

  session._screenBusy = true;
  const t0 = Date.now();
  try {
    const r = await session.execBinary(screenCommand(method.id, o), 20 * 1024 * 1024);
    const ms = Date.now() - t0;

    if (!r.buffer.length) {
      const hint = (r.stderr || '').trim().slice(0, 200);
      throw new Error(`截屏失败（${method.label}）${hint ? '：' + hint : '：无输出'}`);
    }
    if (r.buffer.length < 128) {
      throw new Error(`截屏输出异常（仅 ${r.buffer.length} 字节）`);
    }

    const isPng = r.buffer.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
    return {
      method: method.id,
      label: method.label,
      mime: isPng ? 'image/png' : 'image/jpeg',
      data: r.buffer.toString('base64'),
      bytes: r.buffer.length,
      ms,
      writesTempFile: screenMethodWritesTemp(method.id),
      tempCleanup: screenMethodWritesTemp(method.id) ? 'trap-exit' : 'stdout-only',
    };
  } catch (e) {
    // 抓帧异常（超时/超限/中断）时，远端命令可能被掐断，这里补一次兜底清理
    if (screenMethodWritesTemp(method.id)) {
      session.sweepScreenTemp().catch(() => {});
    }
    throw e;
  } finally {
    session._screenBusy = false;
    session._screenUsed = session._screenUsed || screenMethodWritesTemp(method.id);
  }
}

/* ------------------------------------------------------------------ */
/* HTTP 静态服务                                                        */
/* ------------------------------------------------------------------ */
const VENDOR = {
  '/vendor/xterm.js': path.join(ROOT, 'node_modules/@xterm/xterm/lib/xterm.js'),
  '/vendor/xterm.css': path.join(ROOT, 'node_modules/@xterm/xterm/css/xterm.css'),
  '/vendor/addon-fit.js': path.join(ROOT, 'node_modules/@xterm/addon-fit/lib/addon-fit.js'),
  '/vendor/addon-web-links.js': path.join(ROOT, 'node_modules/@xterm/addon-web-links/lib/addon-web-links.js'),
};

async function serveFile(res, file) {
  try {
    const data = await fsp.readFile(file);
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
    res.end(data);
  } catch {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('404 Not Found: ' + path.basename(file));
  }
}

function readBody(req, limit = 4 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new Error('请求体过大')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = decodeURIComponent(url.pathname);

  // --- API: profiles ---
  if (pathname === '/api/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, version: '2.0.0', sessions: sessions.size }));
  }

  if (pathname === '/api/ssh-hosts' && req.method === 'GET') {
    // 供界面展示 ~/.ssh/config 中的主机，实现「像命令行一样直接选别名」
    let hosts = [];
    let error = null;
    try { hosts = sshconfig.listHosts(); } catch (e) { error = e.message; }
    const keys = sshconfig.defaultKeyPaths().map((p) => path.basename(p));
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({
      ok: true,
      configFile: sshconfig.CONFIG_FILE,
      hosts,
      defaultKeys: keys,
      agent: sshconfig.detectAgent() || null,
      error,
    }));
  }

  if (pathname === '/api/profiles' && req.method === 'GET') {
    const list = await readJson(PROFILES_FILE, []);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify(list));
  }

  if (pathname === '/api/profiles' && req.method === 'POST') {
    try {
      const body = JSON.parse(await readBody(req));
      const list = await readJson(PROFILES_FILE, []);
      const p = body.profile || {};
      if (!p.host) throw new Error('缺少 host');
      if (!p.id) p.id = id('p');
      const idx = list.findIndex((x) => x.id === p.id);
      if (idx >= 0) list[idx] = p; else list.push(p);
      await writeJson(PROFILES_FILE, list);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, profile: p }));
    } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, error: e.message }));
    }
  }

  if (pathname.startsWith('/api/profiles/') && req.method === 'DELETE') {
    const pid = pathname.split('/').pop();
    let list = await readJson(PROFILES_FILE, []);
    list = list.filter((x) => x.id !== pid);
    await writeJson(PROFILES_FILE, list);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ ok: true }));
  }

  /* ---------------- 自定义命令 CRUD ---------------- */
  if (pathname === '/api/cmd-custom' && req.method === 'GET') {
    const list = await readJson(CUSTOM_CMDS_FILE, []);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, commands: list }));
  }

  if (pathname === '/api/cmd-custom' && req.method === 'POST') {
    try {
      const body = JSON.parse(await readBody(req));
      const c = body.command || {};
      if (!c.cmd || !String(c.cmd).trim()) throw new Error('命令内容不能为空');

      const list = await readJson(CUSTOM_CMDS_FILE, []);
      const rec = {
        id: c.id || id('c'),
        cat: String(c.cat || '自定义').trim() || '自定义',
        cmd: String(c.cmd).trim(),
        desc: String(c.desc || '').trim() || '（无说明）',
        mode: c.mode === 'exec' ? 'exec' : 'terminal',   // terminal=送终端, exec=取值
        danger: !!c.danger,
        os: ['any', 'darwin', 'linux'].includes(c.os) ? c.os : 'any',
        updatedAt: Date.now(),
      };
      const idx = list.findIndex((x) => x.id === rec.id);
      const created = idx < 0;
      if (created) { rec.createdAt = Date.now(); list.push(rec); } else { list[idx] = rec; }
      await writeJson(CUSTOM_CMDS_FILE, list);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, command: rec, created }));
    } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, error: e.message }));
    }
  }

  if (pathname.startsWith('/api/cmd-custom/') && req.method === 'DELETE') {
    const cid = pathname.split('/').pop();
    let list = await readJson(CUSTOM_CMDS_FILE, []);
    const before = list.length;
    list = list.filter((x) => x.id !== cid);
    await writeJson(CUSTOM_CMDS_FILE, list);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, removed: before - list.length }));
  }

  if (pathname === '/api/cmd-custom-import' && req.method === 'POST') {
    try {
      const body = JSON.parse(await readBody(req));
      const incoming = Array.isArray(body.commands) ? body.commands : [];
      const list = await readJson(CUSTOM_CMDS_FILE, []);
      let added = 0, updated = 0;
      for (const raw of incoming) {
        if (!raw || !raw.cmd) continue;
        const rec = {
          id: raw.id || id('c'),
          cat: String(raw.cat || '自定义').trim() || '自定义',
          cmd: String(raw.cmd).trim(),
          desc: String(raw.desc || '').trim() || '（无说明）',
          mode: raw.mode === 'exec' ? 'exec' : 'terminal',
          danger: !!raw.danger,
          os: ['any', 'darwin', 'linux'].includes(raw.os) ? raw.os : 'any',
          createdAt: raw.createdAt || Date.now(),
          updatedAt: raw.updatedAt || Date.now(),
        };
        const idx = list.findIndex((x) => x.id === rec.id);
        if (idx < 0) { list.push(rec); added++; } else { list[idx] = rec; updated++; }
      }
      await writeJson(CUSTOM_CMDS_FILE, list);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, added, updated, total: list.length }));
    } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, error: e.message }));
    }
  }

  if (VENDOR[pathname]) return serveFile(res, VENDOR[pathname]);

  // --- 静态资源 ---
  let rel = pathname === '/' ? '/index.html' : pathname;
  const filePath = path.join(PUBLIC_DIR, rel);
  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    return res.end('Forbidden');
  }
  if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
    return serveFile(res, filePath);
  }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('404 Not Found');
});

/* ------------------------------------------------------------------ */
/* WebSocket                                                            */
/* ------------------------------------------------------------------ */
const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 64 * 1024 * 1024 });

wss.on('connection', (ws, req) => {
  const owned = new Set();
  const uploads = new Map();
  const downloads = new Map();
  log('WebSocket 已连接', req.socket.remoteAddress);

  const reply = (obj) => { if (ws.readyState === 1) ws.send(JSON.stringify(obj)); };

  ws.on('message', async (raw) => {
    let msg;
    try { msg = JSON.parse(raw.toString('utf8')); } catch { return reply({ t: 'error', message: '非法消息' }); }
    const { t } = msg;

    try {
      switch (t) {
        /* ---------------- 连接 ---------------- */
        case 'connect': {
          const sid = msg.sessionId || id('s');
          if (sessions.has(sid)) cleanupSession(sid);
          const s = new Session(sid, ws, msg.config || {});
          sessions.set(sid, s);
          owned.add(sid);
          reply({ t: 'session-created', sessionId: sid, label: s.label });
          await s.connect({ open: msg.openShell !== false, cols: msg.cols, rows: msg.rows });
          // 必须回复 reqId，否则前端 RPC 会一直等待
          reply({ t: 'connect-ok', reqId: msg.reqId, sessionId: sid, label: s.label });
          break;
        }

        /* ---------------- 终端 ---------------- */
        case 'open-shell': {
          const s = sessions.get(msg.sessionId);
          if (!s) throw new Error('会话不存在');
          await s.openShell(msg.cols || 80, msg.rows || 24);
          reply({ t: 'open-shell-ok', reqId: msg.reqId, sessionId: msg.sessionId });
          break;
        }
        case 'input': {
          const s = sessions.get(msg.sessionId);
          if (!s) throw new Error('会话不存在');
          s.write(Buffer.from(msg.data, 'base64'));
          break;
        }
        case 'input-text': {
          const s = sessions.get(msg.sessionId);
          if (!s) throw new Error('会话不存在');
          s.write(msg.text);
          break;
        }
        case 'resize': {
          const s = sessions.get(msg.sessionId);
          if (s) s.resize(msg.cols, msg.rows);
          break;
        }

        /* ---------------- 执行 ---------------- */
        case 'exec': {
          const s = sessions.get(msg.sessionId);
          if (!s) throw new Error('会话不存在');
          const started = Date.now();
          const r = await s.exec(msg.command, msg.timeoutMs);
          reply({
            t: 'exec-result', reqId: msg.reqId, sessionId: msg.sessionId,
            command: msg.command, stdout: r.stdout, stderr: r.stderr,
            code: r.code, ms: Date.now() - started,
          });
          break;
        }

        /* ---------------- SFTP ---------------- */
        case 'sftp': {
          const s = sessions.get(msg.sessionId);
          if (!s) throw new Error('会话不存在');
          const op = msg.op;
          let data;
          switch (op) {
            case 'list': data = await sftpList(s, msg.path); break;
            case 'read': data = await sftpRead(s, msg.path); break;
            case 'write': data = await sftpWrite(s, msg.path, msg.content); break;
            case 'mkdir': data = await sftpMkdir(s, msg.path); break;
            case 'delete': data = await sftpDelete(s, msg.path, msg.isDir); break;
            case 'rename': data = await sftpRename(s, msg.from, msg.to); break;
            case 'stat': data = await sftpStat(s, msg.path); break;
            case 'create': data = await sftpCreate(s, msg.path, msg.content, msg.overwrite); break;
            case 'mkdirp': data = await sftpMkdirp(s, msg.path); break;
            case 'search': data = await sftpSearch(s, {
              root: msg.root, query: msg.query,
              caseSensitive: msg.caseSensitive,
              includeDirs: msg.includeDirs, includeFiles: msg.includeFiles,
              maxDepth: msg.maxDepth, maxResults: msg.maxResults,
              maxEntries: msg.maxEntries, budgetMs: msg.budgetMs,
              skipVcs: msg.skipVcs,
            }); break;

            case 'download-begin': {
              const sftp = await s.getSftp();
              const stream = sftp.createReadStream(msg.path);
              downloads.set(msg.downloadId, true);
              stream.on('data', (c) => reply({ t: 'download-chunk', downloadId: msg.downloadId, data: c.toString('base64') }));
              stream.on('end', () => reply({ t: 'download-end', downloadId: msg.downloadId }));
              stream.on('error', (e) => reply({ t: 'download-error', downloadId: msg.downloadId, error: e.message }));
              data = { started: true };
              break;
            }

            case 'upload-begin': {
              const sftp = await s.getSftp();
              const stream = sftp.createWriteStream(msg.path);
              const rec = { stream, path: msg.path, bytes: 0 };
              rec.finished = new Promise((resolve, reject) => {
                stream.on('close', () => {
                  reply({ t: 'upload-end', uploadId: msg.uploadId, bytes: rec.bytes });
                  resolve();
                });
                stream.on('error', (e) => {
                  reply({ t: 'upload-error', uploadId: msg.uploadId, error: e.message });
                  reject(e);
                });
              });
              rec.finished.catch(() => {});
              uploads.set(msg.uploadId, rec);
              data = { started: true };
              break;
            }

            case 'upload-chunk': {
              const u = uploads.get(msg.uploadId);
              if (!u) throw new Error('上传会话不存在');
              const buf = Buffer.from(msg.data, 'base64');
              u.bytes += buf.length;
              await new Promise((resolve, reject) => {
                const ok = u.stream.write(buf, (e) => (e ? reject(e) : resolve()));
                if (!ok) u.stream.once('drain', resolve);
              });
              data = { received: u.bytes };
              break;
            }

            case 'upload-end': {
              const u = uploads.get(msg.uploadId);
              if (u) {
                u.stream.end();
                await u.finished.catch(() => {});
                uploads.delete(msg.uploadId);
              }
              data = { ok: true, bytes: u ? u.bytes : 0 };
              break;
            }

            default:
              throw new Error('未知 SFTP 操作: ' + op);
          }
          reply({ t: 'sftp-result', reqId: msg.reqId, op, ok: true, data });
          break;
        }

        /* ---------------- 远端屏幕 ---------------- */
        case 'screen-probe': {
          const s = sessions.get(msg.sessionId);
          if (!s) throw new Error('会话不存在');
          const info = await detectScreenMethods(s, !!msg.refresh);
          reply({ t: 'screen-probe-result', reqId: msg.reqId, ok: true, data: info });
          break;
        }

        case 'screen': {
          const s = sessions.get(msg.sessionId);
          if (!s) throw new Error('会话不存在');
          const frame = await captureScreen(s, msg.methodId, msg.opts || {});
          reply({ t: 'screen-result', reqId: msg.reqId, ok: true, data: frame });
          break;
        }

        case 'screen-stop': {
          // 客户端停止监控：兜底清理命名空间内可能残留的截屏临时文件
          const s = sessions.get(msg.sessionId);
          const swept = s ? await s.sweepScreenTemp() : false;
          reply({ t: 'screen-stop-result', reqId: msg.reqId, ok: true, swept });
          break;
        }

        /* ---------------- 端口转发 ---------------- */
        case 'forward': {
          const s = sessions.get(msg.sessionId);
          if (!s) throw new Error('会话不存在');
          if (msg.action === 'stop') {
            const ok = s.stopForward(msg.forwardId);
            reply({ t: 'forward-result', reqId: msg.reqId, ok, stopped: true });
          } else {
            const r = msg.mode === 'socks5'
              ? await s.startSocksForward(msg)
              : await s.startLocalForward(msg);
            reply({ t: 'forward-result', reqId: msg.reqId, ok: true, data: r });
          }
          break;
        }

        case 'forward-list': {
          const s = sessions.get(msg.sessionId);
          const list = s ? [...s.forwards.values()].map((f) => ({ type: f.type, ...f.fwd })) : [];
          reply({ t: 'forward-list', reqId: msg.reqId, ok: true, data: list });
          break;
        }

        /* ---------------- 断连 ---------------- */
        case 'disconnect': {
          cleanupSession(msg.sessionId);
          reply({ t: 'closed', sessionId: msg.sessionId, reason: '已主动断开' });
          break;
        }

        case 'ping':
          reply({ t: 'pong' });
          break;

        default:
          reply({ t: 'error', message: '未知消息类型: ' + t });
      }
    } catch (e) {
      reply({ t: 'error', reqId: msg.reqId, sessionId: msg.sessionId, message: e.message });
    }
  });

  ws.on('close', () => {
    for (const sid of owned) cleanupSession(sid);
    uploads.clear();
    downloads.clear();
    log('WebSocket 已断开');
  });

  ws.on('error', () => {});
});

/* ------------------------------------------------------------------ */
/* 启动                                                                 */
/* ------------------------------------------------------------------ */
/** 用系统默认浏览器打开页面（stdio:'ignore' + detached，不占用管道） */
function openBrowser(url) {
  const { spawn } = require('child_process');
  try {
    let cmd, args;
    if (process.platform === 'win32') { cmd = 'cmd'; args = ['/c', 'start', '', url]; }
    else if (process.platform === 'darwin') { cmd = 'open'; args = [url]; }
    else { cmd = 'xdg-open'; args = [url]; }
    spawn(cmd, args, { detached: true, stdio: 'ignore' }).unref();
  } catch (e) {
    log('打开浏览器失败(可手动访问): ' + e.message);
  }
}

(async () => {
  await loadKnownHosts();
  server.listen(PORT, HOST, () => {
    const shown = HOST === '0.0.0.0' ? '127.0.0.1' : HOST;
    const url = `http://${shown}:${PORT}`;
    log(`SSH GUI 已启动: ${url}`);
    log(`可用 Ctrl+C 停止`);
    if (process.env.SSHGUI_OPEN) openBrowser(url);
  });
})();

process.on('uncaughtException', (e) => log('未捕获异常:', e.message));
process.on('unhandledRejection', (e) => log('未处理拒绝:', e && e.message));

module.exports = { server, sessions };
