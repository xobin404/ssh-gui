'use strict';
/**
 * OpenSSH 兼容层
 *  - 解析 ~/.ssh/config（Host 别名 → HostName / Port / User / IdentityFile / ProxyJump）
 *  - 发现默认私钥（id_ed25519 / id_ecdsa / id_rsa / id_dsa）
 *  - 探测 SSH agent
 *  - 导入 ~/.ssh/known_hosts 中已信任的主机指纹
 *
 * 目的：让网页端的连接行为与命令行的 `ssh 别名` 一致，
 *      避免出现「命令行能连、网页连不上」的情况。
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const HOME = os.homedir();
const SSH_DIR = process.env.SSHGUI_SSH_DIR || path.join(HOME, '.ssh');
// 可用 SSHGUI_SSH_CONFIG 指向其他配置文件（测试/多环境用）
const CONFIG_FILE = process.env.SSHGUI_SSH_CONFIG || path.join(SSH_DIR, 'config');
const KNOWN_HOSTS_FILE = path.join(SSH_DIR, 'known_hosts');

function expandHome(p) {
  if (!p) return p;
  return String(p).replace(/^~(?=$|[\\/])/, HOME);
}

/* ------------------------------------------------------------------ */
/* ~/.ssh/config                                                       */
/* ------------------------------------------------------------------ */
let cfgCache = { at: 0, entries: [] };

function parseSshConfig() {
  let text = '';
  try { text = fs.readFileSync(CONFIG_FILE, 'utf8'); } catch { return []; }

  const entries = [];
  let cur = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = line.match(/^(\S+)[\s=]+(.*)$/);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const val = m[2].trim().replace(/^"(.*)"$/, '$1');
    if (!val) continue;

    if (key === 'host') {
      cur = {
        patterns: val.split(/\s+/).filter(Boolean),
        hostName: null, port: null, user: null,
        identityFile: [], proxyJump: null, proxyCommand: null,
      };
      entries.push(cur);
    } else if (cur) {
      if (key === 'hostname') cur.hostName = val;
      else if (key === 'port') cur.port = parseInt(val, 10) || null;
      else if (key === 'user') cur.user = val;
      else if (key === 'identityfile') cur.identityFile.push(expandHome(val));
      else if (key === 'proxyjump') cur.proxyJump = val;
      else if (key === 'proxycommand') cur.proxyCommand = val;
    }
  }
  return entries;
}

function getEntries() {
  const now = Date.now();
  if (now - cfgCache.at < 5000) return cfgCache.entries;
  cfgCache = { at: now, entries: parseSshConfig() };
  return cfgCache.entries;
}

function patternToRe(pat) {
  const esc = pat.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp('^' + esc + '$', 'i');
}

/** OpenSSH 语义：首个匹配的 Host 块生效；`!pattern` 表示排除 */
function resolveAlias(alias) {
  if (!alias) return null;
  const name = String(alias).trim();
  for (const e of getEntries()) {
    for (const pat of e.patterns) {
      if (pat.startsWith('!')) {
        if (patternToRe(pat.slice(1)).test(name)) return null;
        continue;
      }
      if (patternToRe(pat).test(name)) return Object.assign({ alias: name }, e);
    }
  }
  return null;
}

/** 供界面下拉选择：排除带通配符的模板条目 */
function listHosts() {
  const seen = new Set();
  const out = [];
  for (const e of getEntries()) {
    for (const pat of e.patterns) {
      if (pat.startsWith('!') || /[*?]/.test(pat) || seen.has(pat)) continue;
      seen.add(pat);
      out.push({
        alias: pat,
        hostName: e.hostName || pat,
        port: e.port || 22,
        user: e.user || null,
        identityFile: e.identityFile[0] || null,
        proxyJump: e.proxyJump || null,
      });
    }
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* 默认私钥 / agent                                                    */
/* ------------------------------------------------------------------ */
const DEFAULT_KEY_NAMES = ['id_ed25519', 'id_ecdsa', 'id_rsa', 'id_dsa'];

function defaultKeyPaths() {
  const out = [];
  for (const n of DEFAULT_KEY_NAMES) {
    const p = path.join(SSH_DIR, n);
    try { if (fs.statSync(p).isFile()) out.push(p); } catch { /* 不存在 */ }
  }
  return out;
}

/** 返回 agent 描述（ssh2 可直接使用），找不到返回 null */
function detectAgent() {
  const sock = process.env.SSH_AUTH_SOCK;
  if (sock) return sock;
  if (process.platform === 'win32') return 'pageant';   // 未运行时会失败，自动降级到下一个候选
  return null;
}

/* ------------------------------------------------------------------ */
/* known_hosts 导入                                                    */
/* ------------------------------------------------------------------ */
let knownCache = { at: 0, map: new Map() };

/** host(可含 [host]:port) -> [ 'SHA256:...' ] */
function loadOpenSshKnownHosts() {
  const now = Date.now();
  if (now - knownCache.at < 5000) return knownCache.map;

  const map = new Map();
  let text = '';
  try { text = fs.readFileSync(KNOWN_HOSTS_FILE, 'utf8'); } catch { }
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#') || t.startsWith('|')) continue;   // 跳过哈希化条目
    const parts = t.split(/\s+/);
    if (parts.length < 3) continue;
    const hostsField = parts[0];
    const keyB64 = parts[2];
    let fp;
    try {
      const blob = Buffer.from(keyB64, 'base64');
      fp = 'SHA256:' + crypto.createHash('sha256').update(blob).digest('base64').replace(/=+$/, '');
    } catch { continue; }
    for (let h of hostsField.split(',')) {
      h = h.trim();
      if (!h) continue;
      if (!map.has(h)) map.set(h, []);
      map.get(h).push(fp);
    }
  }
  knownCache = { at: now, map };
  return map;
}

/** 查 OpenSSH known_hosts 里是否已信任该主机密钥 */
function isTrustedByOpenSsh(host, port, fingerprint) {
  const map = loadOpenSshKnownHosts();
  const keys = [String(host)];
  const p = Number(port) || 22;
  if (p !== 22) keys.push(`[${host}]:${p}`);
  for (const k of keys) {
    const list = map.get(k);
    if (list && list.includes(fingerprint)) return true;
  }
  return false;
}

module.exports = {
  SSH_DIR,
  CONFIG_FILE,
  KNOWN_HOSTS_FILE,
  expandHome,
  resolveAlias,
  listHosts,
  defaultKeyPaths,
  detectAgent,
  isTrustedByOpenSsh,
  loadOpenSshKnownHosts,
};
