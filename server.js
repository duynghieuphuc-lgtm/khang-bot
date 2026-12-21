#!/usr/bin/env node
const express = require('express');
const http = require('http');
const path = require('path');
const fs = require('fs');
const os = require('os');
const crypto = require('crypto');
const { spawn, execSync } = require('child_process');
const { WebSocketServer } = require('ws');
const multer = require('multer');
const JSZip = require('jszip');

const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });

const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const SERVERS_DIR = path.join(ROOT, 'servers');
const BACKUPS_DIR = path.join(ROOT, 'backups');
const DATA_DIR = path.join(ROOT, 'data');
[SERVERS_DIR, BACKUPS_DIR, DATA_DIR].forEach(d => fs.mkdirSync(d, { recursive: true }));

function detectPython() {
  const candidates = process.platform === 'win32'
    ? ['python', 'py', 'python3']
    : ['python3', 'python'];
  for (const c of candidates) {
    try {
      const v = execSync(`${c} --version`, { stdio: 'pipe' }).toString().trim();
      if (v.toLowerCase().includes('python')) return c;
    } catch {}
  }
  return null;
}
const PY = process.env.PYTHON || detectPython();
const NODE_BIN = process.env.NODE_BIN || 'node';
let DOCKER = false;
try {
  execSync('docker --version', { stdio: 'ignore' });
  execSync('docker info', { stdio: 'ignore' });
  DOCKER = true;
} catch { DOCKER = false; }

console.log(`Python: ${PY || '❌ NOT FOUND'} | Node: ${NODE_BIN} | Docker: ${DOCKER}`);

app.use(express.json({ limit: '100mb' }));

// ============================================================
//  PING / KEEP-ALIVE (giữ web Render không ngủ)
// ============================================================
app.get('/api/ping', (req, res) => {
  res.json({
    ok: true,
    time: Date.now(),
    uptime: Math.floor(process.uptime()),
    serversRunning: Array.from(running.keys()).length,
  });
});

// Self-ping nếu chạy trên Render
if (process.env.RENDER || process.env.RENDER_EXTERNAL_URL) {
  const SELF_URL = process.env.RENDER_EXTERNAL_URL || `https://khang-bot.onrender.com`;
  const INTERVAL = 10 * 60 * 1000;
  setInterval(async () => {
    try {
      const r = await fetch(SELF_URL + '/api/ping');
      console.log(`[KEEP-ALIVE] ping -> ${r.status} | ${new Date().toLocaleTimeString()}`);
    } catch (e) {
      console.log('[KEEP-ALIVE] lỗi ping:', e.message);
    }
  }, INTERVAL);
}

// ============================================================
//  STORAGE
// ============================================================
const USERS_FILE = path.join(DATA_DIR, 'users.json');
function loadUsers() {
  try {
    const data = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
    return data && typeof data === 'object' ? data : {};
  } catch { return {}; }
}
function saveUsers(u) { fs.writeFileSync(USERS_FILE, JSON.stringify(u, null, 2)); }
function hashPw(pw, salt) { return crypto.createHash('sha256').update(salt + ':' + pw).digest('hex'); }
function makeToken() { return crypto.randomBytes(24).toString('hex'); }
const TOKENS = new Map();

function authReq(req, res, next) {
  const t = req.headers['x-auth-token'] || req.query.token;
  if (!t || !TOKENS.has(t)) return res.status(401).json({ error: 'unauthorized' });
  req.user = TOKENS.get(t);
  next();
}

app.post('/api/auth/register', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password || username.length < 3 || password.length < 4)
    return res.status(400).json({ error: 'username >=3, password >=4' });
  const users = loadUsers();
  if (users[username]) return res.status(400).json({ error: 'exists' });
  const salt = crypto.randomBytes(8).toString('hex');
  users[username] = { salt, pw: hashPw(password, salt), coins: 0, lastClaim: null, hostings: [] };
  saveUsers(users);
  const token = makeToken(); TOKENS.set(token, username);
  res.json({ token, username });
});

app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  const users = loadUsers();
  const u = users[username];
  if (!u || u.pw !== hashPw(password, u.salt)) return res.status(400).json({ error: 'bad creds' });
  const token = makeToken(); TOKENS.set(token, username);
  res.json({ token, username });
});

app.get('/api/auth/me', authReq, (req, res) => {
  const users = loadUsers();
  const u = users[req.user];
  res.json({ username: req.user, coins: u.coins, lastClaim: u.lastClaim, hostings: u.hostings || [] });
});

app.post('/api/auth/claim', authReq, (req, res) => {
  const users = loadUsers();
  const u = users[req.user];
  const today = new Date().toISOString().slice(0, 10);
  if (u.lastClaim === today) return res.status(400).json({ error: 'already' });
  u.coins += 10; u.lastClaim = today;
  saveUsers(users);
  res.json({ coins: u.coins });
});

app.post('/api/auth/save', authReq, (req, res) => {
  const users = loadUsers();
  const u = users[req.user];
  if (typeof req.body.coins === 'number') u.coins = req.body.coins;
  if (Array.isArray(req.body.hostings)) u.hostings = req.body.hostings;
  saveUsers(users);
  res.json({ ok: true });
});

// ============================================================
//  HELPERS
// ============================================================
function srvDir(id) {
  if (!/^srv_[a-z0-9]{4,12}$/.test(id)) throw new Error('bad id');
  const d = path.join(SERVERS_DIR, id);
  fs.mkdirSync(d, { recursive: true });
  return d;
}
function safeJoin(base, name) {
  const p = path.normalize(path.join(base, name));
  if (!p.startsWith(base + path.sep) && p !== base) throw new Error('path escape');
  return p;
}
function listFiles(id, sub = '') {
  const dir = safeJoin(srvDir(id), sub);
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { withFileTypes: true }).map(e => {
    const full = path.join(dir, e.name);
    let stat; try { stat = fs.statSync(full); } catch { return null; }
    return { name: e.name, isDir: e.isDirectory(), size: stat.size, mtime: stat.mtimeMs, path: sub ? `${sub}/${e.name}` : e.name };
  }).filter(Boolean);
}
function readMemoryMB(pid) {
  try {
    const st = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
    const m = st.match(/VmRSS:\s+(\d+)\s+kB/);
    if (m) return parseFloat((parseInt(m[1]) / 1024).toFixed(2));
  } catch {}
  return 0;
}
function dirSizeMB(dir) {
  let total = 0;
  (function walk(d) {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else try { total += fs.statSync(p).size; } catch {}
    }
  })(dir);
  return parseFloat((total / (1024 * 1024)).toFixed(2));
}
function wildcardPath(req) {
  const s = req.params.splat;
  return Array.isArray(s) ? s.join('/') : (s || '');
}

// ============================================================
//  PROCESS MANAGER
// ============================================================
const running = new Map();

function broadcast(id, msg) {
  const r = running.get(id);
  if (!r) return;
  const data = JSON.stringify(msg);
  for (const ws of r.wsClients) if (ws.readyState === 1) ws.send(data);
}

app.post('/api/servers/:id/start', authReq, (req, res) => {
  const id = req.params.id;
  if (running.has(id)) {
    try {
      const old = running.get(id);
      if (process.platform === 'win32' && old.proc.pid) execSync(`taskkill /PID ${old.proc.pid} /T /F`, { stdio: 'ignore' });
      else old.proc.kill('SIGKILL');
    } catch {}
    running.delete(id);
  }
  if (!PY && (req.body.language || 'python') === 'python')
    return res.status(400).json({ error: 'Python not found on host. Install Python 3.' });

  const dir = srvDir(id);
  const lang = req.body.language || 'python';
  const entry = lang === 'python' ? 'main.py' : (req.body.entry || 'index.js');
  const mem = req.body.memoryMB || 256;
  const cpu = req.body.cpu || 0.3;
  const entryPath = path.join(dir, entry);
  if (!fs.existsSync(entryPath)) return res.status(400).json({ error: `entry not found: ${entry}` });

  let proc, docker = false, containerId = null;
  if (DOCKER && lang === 'python') {
    docker = true;
    containerId = 'wb_' + id + '_' + Date.now();
    proc = spawn('docker', [
      'run', '--rm', '-i', '--name', containerId,
      '--memory', `${mem}m`, '--cpus', String(cpu),
      '-v', `${dir}:/app`, '-w', '/app',
      'python:3.11-slim', 'python', '-u', entry,
    ], { stdio: ['pipe', 'pipe', 'pipe'] });
  } else {
    const cmd = lang === 'python' ? PY : NODE_BIN;
    const args = lang === 'python' ? ['-u', entry] : [entry];
    proc = spawn(cmd, args, {
      cwd: dir,
      env: { ...process.env, PYTHONUNBUFFERED: '1', PYTHONIOENCODING: 'utf-8' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  }

  const rec = {
    proc,
    startedAt: Date.now(),
    wsClients: new Set(),
    logBuffer: [],
    docker,
    containerId,
    memoryLimit: mem,
    cpuLimit: cpu,
    dir,
    lang,
    entry,
  };
  running.set(id, rec);

  const emit = (stream, text) => {
    const lines = text.toString('utf8').split(/\r?\n/);
    for (const line of lines) {
      if (!line.trim()) continue;
      const msg = { type: 'log', stream, text: line, time: Date.now() };
      rec.logBuffer.push(msg);
      if (rec.logBuffer.length > 500) rec.logBuffer.shift();
      broadcast(id, msg);
    }
  };

  proc.stdout.on('data', d => emit('out', d));
  proc.stderr.on('data', d => emit('err', d));
  proc.on('exit', (code, signal) => {
    emit('sys', `Process exited (code=${code}, signal=${signal})`);
    broadcast(id, { type: 'exit', code, signal });
    running.delete(id);
  });
  proc.on('error', err => { emit('err', `Spawn error: ${err.message}`); running.delete(id); });

  res.json({ ok: true, pid: proc.pid, docker, python: PY, entry });
});

app.post('/api/servers/:id/stop', authReq, (req, res) => {
  const id = req.params.id;
  const r = running.get(id);
  if (!r) return res.json({ ok: true, note: 'already stopped' });
  try {
    if (r.docker && r.containerId) {
      execSync(`docker stop -t 2 ${r.containerId}`);
    } else if (process.platform === 'win32' && r.proc.pid) {
      execSync(`taskkill /PID ${r.proc.pid} /T /F`, { stdio: 'ignore' });
    } else {
      r.proc.kill('SIGTERM');
      setTimeout(() => { try { r.proc.kill('SIGKILL'); } catch {} }, 2000);
    }
  } catch (e) {}
  running.delete(id);
  broadcast(id, { type: 'exit', code: 0, signal: 'SIGTERM' });
  res.json({ ok: true });
});

app.post('/api/servers/:id/stdin', authReq, (req, res) => {
  const r = running.get(req.params.id);
  if (!r) return res.status(400).json({ error: 'not running' });
  r.proc.stdin.write(req.body.line + '\n');
  res.json({ ok: true });
});

app.get('/api/servers/:id/status', authReq, (req, res) => {
  const r = running.get(req.params.id);
  if (!r) return res.json({ running: false, uptime: 0, pid: null, memoryMB: 0, diskMB: dirSizeMB(srvDir(req.params.id)) });
  const mem = r.docker ? 0 : readMemoryMB(r.proc.pid);
  res.json({
    running: true,
    uptime: Math.floor((Date.now() - r.startedAt) / 1000),
    pid: r.proc.pid,
    memoryMB: mem,
    diskMB: dirSizeMB(r.dir),
    docker: r.docker,
  });
});

// ============================================================
//  FILES
// ============================================================
app.get('/api/servers/:id/files', authReq, (req, res) => {
  try { res.json(listFiles(req.params.id, req.query.path || '')); }
  catch (e) { res.status(400).json({ error: e.message }); }
});

app.get('/api/servers/:id/files/*splat', authReq, (req, res) => {
  try {
    const p = safeJoin(srvDir(req.params.id), wildcardPath(req));
    res.type('text/plain').send(fs.readFileSync(p, 'utf8'));
  } catch (e) { res.status(404).json({ error: e.message }); }
});

app.post('/api/servers/:id/files/*splat', authReq, (req, res) => {
  try {
    const p = safeJoin(srvDir(req.params.id), wildcardPath(req));
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, req.body.content ?? '', 'utf8');
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

app.delete('/api/servers/:id/files/*splat', authReq, (req, res) => {
  try {
    fs.rmSync(safeJoin(srvDir(req.params.id), wildcardPath(req)), { recursive: true, force: true });
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

app.post('/api/servers/:id/mkdir', authReq, (req, res) => {
  try { fs.mkdirSync(safeJoin(srvDir(req.params.id), req.body.name), { recursive: true }); res.json({ ok: true }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});

app.post('/api/servers/:id/rename', authReq, (req, res) => {
  try {
    const base = srvDir(req.params.id);
    fs.renameSync(safeJoin(base, req.body.from), safeJoin(base, req.body.to));
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 100 * 1024 * 1024 } });
app.post('/api/servers/:id/upload', authReq, upload.single('file'), (req, res) => {
  try {
    const p = safeJoin(srvDir(req.params.id), req.file.originalname);
    fs.writeFileSync(p, req.file.buffer);
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

app.post('/api/servers/:id/unzip/*splat', authReq, async (req, res) => {
  try {
    const dir = srvDir(req.params.id);
    const zipPath = safeJoin(dir, wildcardPath(req));
    const zip = await JSZip.loadAsync(fs.readFileSync(zipPath));
    let count = 0;
    for (const [name, f] of Object.entries(zip.files)) {
      if (f.dir) continue;
      const target = safeJoin(dir, name);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, await f.async('nodebuffer'));
      count++;
    }
    res.json({ ok: true, count });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// ============================================================
//  BACKUPS
// ============================================================
app.get('/api/servers/:id/backups', authReq, (req, res) => {
  const dir = path.join(BACKUPS_DIR, req.params.id);
  fs.mkdirSync(dir, { recursive: true });
  const list = fs.readdirSync(dir).map(f => {
    const st = fs.statSync(path.join(dir, f));
    return { name: f, size: st.size, mtime: st.mtimeMs };
  });
  res.json(list);
});

app.post('/api/servers/:id/backups', authReq, async (req, res) => {
  try {
    const id = req.params.id;
    const dir = path.join(BACKUPS_DIR, id);
    fs.mkdirSync(dir, { recursive: true });
    const zip = new JSZip();
    const src = srvDir(id);
    (function walk(d, rel = '') {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        const r = rel ? `${rel}/${e.name}` : e.name;
        if (e.isDirectory()) walk(p, r);
        else zip.file(r, fs.readFileSync(p));
      }
    })(src);
    const name = `backup_${Date.now()}.zip`;
    fs.writeFileSync(path.join(dir, name), await zip.generateAsync({ type: 'nodebuffer' }));
    res.json({ ok: true, name });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

app.post('/api/servers/:id/backups/:name/restore', authReq, async (req, res) => {
  try {
    const id = req.params.id;
    const zip = await JSZip.loadAsync(fs.readFileSync(path.join(BACKUPS_DIR, id, req.params.name)));
    const target = srvDir(id);
    fs.rmSync(target, { recursive: true, force: true });
    fs.mkdirSync(target, { recursive: true });
    for (const [name, f] of Object.entries(zip.files)) {
      if (f.dir) continue;
      const p = safeJoin(target, name);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, await f.async('nodebuffer'));
    }
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

app.delete('/api/servers/:id/backups/:name', authReq, (req, res) => {
  try {
    fs.rmSync(path.join(BACKUPS_DIR, req.params.id, req.params.name), { force: true });
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// ============================================================
//  NETWORK
// ============================================================
const NETWORK_FILE = path.join(DATA_DIR, 'network.json');
function loadNet() { try { return JSON.parse(fs.readFileSync(NETWORK_FILE, 'utf8')); } catch { return {}; } }
function saveNet(n) { fs.writeFileSync(NETWORK_FILE, JSON.stringify(n, null, 2)); }

app.get('/api/servers/:id/network', authReq, (req, res) => {
  const n = loadNet();
  const id = req.params.id;
  if (!n[id]) {
    const used = new Set(Object.values(n).map(x => x.port));
    let port = 20500; while (used.has(port)) port++;
    n[id] = { host: os.hostname(), port, protocol: 'tcp' };
    saveNet(n);
  }
  res.json(n[id]);
});

// ============================================================
//  WEBSOCKET
// ============================================================
wss.on('connection', (ws, req) => {
  const url = new URL(req.url, 'http://x');
  const id = url.searchParams.get('server');
  if (!id) return ws.close();

  ws.isAlive = true;
  ws.serverId = id;
  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('message', (data) => {
    try {
      const msg = JSON.parse(data.toString());
      if (msg.type === 'ping') ws.send(JSON.stringify({ type: 'pong', t: Date.now() }));
    } catch {}
  });

  const attach = (r) => {
    r.wsClients.add(ws);
    if (r.logBuffer) {
      for (const l of r.logBuffer) ws.send(JSON.stringify(l));
    }
    ws.on('close', () => r.wsClients.delete(ws));
  };

  const r = running.get(id);
  ws.send(JSON.stringify({ type: 'status', running: !!r }));
  if (r) attach(r);
  else {
    const t = setInterval(() => {
      const rr = running.get(id);
      if (rr) { clearInterval(t); attach(rr); }
    }, 400);
    ws.on('close', () => clearInterval(t));
  }
});

setInterval(() => {
  wss.clients.forEach(ws => {
    if (ws.readyState !== 1) return;
    if (ws.isAlive === false) return ws.terminate();
    ws.isAlive = false;
    try { ws.ping(); } catch {}
  });
}, 25000);

// ============================================================
//  SERVE HTML
// ============================================================
app.get('/', (req, res) => { res.type('text/html').send(HTML); });

const HTML = `<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Wispbyte — Client Dashboard</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #0b0e14; color: #c9d1d9; min-height: 100vh; font-size: 14px; }
  a { color: #58a6ff; text-decoration: none; }
  button { background: #238636; color: #fff; border: none; padding: 8px 16px; border-radius: 6px; font-weight: 600; cursor: pointer; font-size: 13px; }
  button:hover { filter: brightness(1.1); }
  button:disabled { background: #30363d; color: #6e7681; cursor: not-allowed; }
  button.blue { background: #1f6feb; }
  button.red { background: #da3633; }
  button.gray { background: #30363d; color: #c9d1d9; }
  input, select { background: #0d1117; border: 1px solid #30363d; color: #c9d1d9; padding: 10px 12px; border-radius: 6px; outline: none; font-size: 13px; }
  input:focus { border-color: #58a6ff; }
  .auth-wrap { max-width: 380px; margin: 100px auto; background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 32px; }
  .auth-wrap h1 { color: #fff; font-size: 22px; margin-bottom: 8px; }
  .auth-wrap p { color: #6e7681; font-size: 13px; margin-bottom: 24px; }
  .auth-wrap input { width: 100%; margin-bottom: 12px; }
  .auth-wrap button { width: 100%; padding: 12px; font-size: 14px; }
  .auth-switch { text-align: center; margin-top: 16px; font-size: 13px; color: #6e7681; }
  .layout { display: flex; min-height: 100vh; }
  .sidebar { width: 240px; background: #161b22; border-right: 1px solid #30363d; padding: 20px 12px; }
  .brand { color: #fff; font-size: 18px; font-weight: 700; padding: 0 12px 20px 12px; display: flex; align-items: center; gap: 8px; }
  .brand-dot { width: 10px; height: 10px; background: #39d353; border-radius: 50%; }
  .nav-item { padding: 10px 12px; border-radius: 6px; cursor: pointer; color: #8b949e; margin-bottom: 2px; display: flex; align-items: center; gap: 10px; font-size: 14px; }
  .nav-item:hover { background: #21262d; color: #c9d1d9; }
  .nav-item.active { background: #1f6feb22; color: #58a6ff; border-left: 2px solid #58a6ff; }
  .main { flex: 1; padding: 24px 32px; overflow-y: auto; }
  .topbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; }
  .topbar h1 { color: #fff; font-size: 22px; font-weight: 600; }
  .user-chip { display: flex; align-items: center; gap: 12px; }
  .coin { background: #1f2a37; color: #fbbf24; padding: 6px 12px; border-radius: 6px; font-weight: 600; font-size: 13px; }
  .avatar { width: 32px; height: 32px; border-radius: 50%; background: #1f6feb; display: grid; place-items: center; color: #fff; font-weight: 700; }
  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
  @media (max-width: 900px) { .grid-2 { grid-template-columns: 1fr; } }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 20px; }
  .card h2 { color: #fff; font-size: 16px; margin-bottom: 12px; font-weight: 600; }
  .muted { color: #6e7681; font-size: 13px; }
  .plan-box { background: #0d1117; border: 1px solid #30363d; border-radius: 8px; padding: 16px; margin-bottom: 12px; }
  .plan-box h3 { color: #fff; font-size: 15px; margin-bottom: 6px; }
  .plan-box .price { color: #fbbf24; font-weight: 700; font-size: 18px; margin: 10px 0; }
  .plan-box button { width: 100%; }
  .srv-card { background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 16px 20px; margin-bottom: 12px; cursor: pointer; transition: border-color 0.15s; }
  .srv-card:hover { border-color: #58a6ff; }
  .srv-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; }
  .srv-name { color: #fff; font-weight: 600; font-size: 15px; }
  .badge { font-size: 11px; padding: 2px 8px; border-radius: 10px; font-weight: 600; }
  .badge.on { background: #1f6feb33; color: #58a6ff; }
  .badge.off { background: #30363d; color: #8b949e; }
  .srv-meta { color: #6e7681; font-size: 12px; }
  .dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; }
  .dot.on { background: #39d353; }
  .dot.off { background: #6e7681; }
  .modal { position: fixed; inset: 0; background: rgba(0,0,0,0.7); display: none; justify-content: center; align-items: center; z-index: 1000; padding: 10px; }
  .modal.show { display: flex; }
  .modal-box { background: #161b22; border: 1px solid #30363d; border-radius: 10px; width: 100%; max-width: 1100px; height: 90vh; display: flex; flex-direction: column; overflow: hidden; }
  .modal-header { padding: 16px 20px; border-bottom: 1px solid #30363d; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; }
  .modal-header h2 { color: #fff; font-size: 18px; margin: 0; }
  .modal-header p { color: #6e7681; font-size: 12px; margin-top: 2px; }
  .tabs { display: flex; background: #0d1117; border-bottom: 1px solid #30363d; overflow-x: auto; padding: 0 12px; }
  .tab { padding: 12px 16px; cursor: pointer; color: #8b949e; font-size: 13px; border-bottom: 2px solid transparent; white-space: nowrap; }
  .tab.active { color: #fff; border-bottom-color: #f78166; }
  .tab:hover:not(.active) { color: #c9d1d9; }
  .modal-body { flex: 1; overflow-y: auto; background: #0d1117; position: relative; }
  .console-wrap { display: flex; flex-direction: column; height: 100%; padding: 16px; gap: 12px; }
  .terminal { flex: 1; background: #010409; border-radius: 6px; padding: 14px; font-family: 'Consolas', 'Courier New', monospace; font-size: 13px; color: #e6edf3; overflow-y: auto; white-space: pre-wrap; line-height: 1.5; border: 1px solid #30363d; min-height: 200px; }
  .terminal .t { color: #6e7681; }
  .terminal .o { color: #e6edf3; }
  .terminal .e { color: #f85149; }
  .terminal .s { color: #58a6ff; }
  .console-input { display: flex; background: #010409; border: 1px solid #30363d; border-radius: 6px; }
  .console-input span { padding: 10px 14px; color: #6e7681; font-family: monospace; }
  .console-input input { flex: 1; background: transparent; border: none; color: #fff; padding: 10px; font-family: monospace; font-size: 13px; outline: none; }
  .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
  @media (max-width: 768px) { .stats { grid-template-columns: repeat(2, 1fr); } }
  .stat { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 12px; }
  .stat .lbl { color: #6e7681; font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; }
  .stat .val { color: #fff; font-weight: 600; font-size: 14px; margin-top: 4px; }
  .files-wrap { padding: 16px; display: flex; flex-direction: column; height: 100%; position: relative; }
  .toolbar { display: flex; gap: 8px; margin-bottom: 16px; }
  .toolbar button { flex: 1; padding: 10px; }
  .file-table { width: 100%; border-collapse: collapse; background: #161b22; border: 1px solid #30363d; border-radius: 6px; overflow: hidden; }
  .file-table th, .file-table td { padding: 10px 14px; text-align: left; border-bottom: 1px solid #21262d; font-size: 13px; }
  .file-table th { background: #0d1117; color: #6e7681; font-weight: 500; }
  .file-table tr:last-child td { border-bottom: none; }
  .file-table tr:hover { background: #1c2128; }
  .file-link { color: #c9d1d9; cursor: pointer; }
  .file-link:hover { color: #58a6ff; }
  .file-menu-btn { cursor: pointer; color: #6e7681; font-weight: 700; letter-spacing: 2px; text-align: right; padding: 4px 10px; border-radius: 4px; display: inline-block; }
  .file-menu-btn:hover { color: #fff; background: #30363d; }
  .dropdown { position: fixed; background: #1c2128; border: 1px solid #444c56; border-radius: 6px; box-shadow: 0 8px 24px rgba(0,0,0,0.75); z-index: 9999; display: none; flex-direction: column; min-width: 120px; padding: 4px 0; overflow: hidden; }
  .dropdown.show { display: flex; }
  .dropdown button { background: transparent; color: #c9d1d9; text-align: left; padding: 8px 14px; border-radius: 0; font-weight: 500; font-size: 13px; width: 100%; }
  .dropdown button:hover { background: #30363d; color: #fff; }
  .dropdown button.del { color: #f85149; }
  .dropdown button.del:hover { background: rgba(248,81,73,0.15); }
  .editor-full { position: absolute; inset: 0; background: #0d1117; display: none; flex-direction: column; z-index: 50; }
  .editor-full.show { display: flex; }
  .editor-bar { padding: 12px 16px; background: #161b22; border-bottom: 1px solid #30363d; display: flex; justify-content: space-between; align-items: center; }
  .editor-bar span { color: #fff; font-weight: 600; }
  textarea.code { flex: 1; background: #010409; color: #e6edf3; border: none; padding: 16px; font-family: 'Consolas', monospace; font-size: 14px; resize: none; outline: none; }
  .placeholder { padding: 40px; text-align: center; color: #6e7681; }
  .placeholder h3 { color: #fff; margin-bottom: 8px; }
  .placeholder .box { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 16px; margin: 12px auto; max-width: 500px; text-align: left; }
  .toast { position: fixed; bottom: 24px; right: 24px; background: #161b22; border: 1px solid #30363d; border-left: 4px solid #1f6feb; padding: 12px 18px; border-radius: 6px; display: none; z-index: 2000; color: #fff; box-shadow: 0 8px 24px rgba(0,0,0,0.5); }
  .toast.show { display: block; animation: slideIn 0.25s; }
  .toast.ok { border-left-color: #39d353; }
  .toast.err { border-left-color: #f85149; }
  @keyframes slideIn { from { transform: translateX(100%); opacity: 0; } to { transform: translateX(0); opacity: 1; } }
  .hidden { display: none !important; }
</style>
</head>
<body>

<div id="authScreen" class="auth-wrap">
  <h1 id="authTitle">Chào mừng trở lại</h1>
  <p id="authSub">Đăng nhập để quản lý server của bạn.</p>
  <input id="authUser" placeholder="Username" autocomplete="username">
  <input id="authPass" type="password" placeholder="Password" autocomplete="current-password">
  <button onclick="doAuth()" id="authBtn">Đăng nhập</button>
  <div class="auth-switch">Chưa có tài khoản? <a onclick="toggleAuth()" id="authSwitch">Đăng ký</a></div>
</div>

<div id="app" class="layout hidden">
  <aside class="sidebar">
    <div class="brand"><span class="brand-dot"></span> Wispbyte</div>
    <div class="nav-item active" onclick="showPage('dashboard')">📊 Dashboard</div>
    <div class="nav-item" onclick="showPage('servers')">🖥️ Servers</div>
    <div class="nav-item" onclick="showPage('coins')">💰 Coins</div>
    <div class="nav-item" onclick="logout()">🚪 Logout</div>
  </aside>
  <main class="main">
    <div class="topbar">
      <h1 id="pageTitle">Dashboard</h1>
      <div class="user-chip">
        <div class="coin" id="coinDisplay">0 xu</div>
        <div class="avatar" id="avatar">U</div>
      </div>
    </div>
    <div id="pageContent"></div>
  </main>
</div>

<div class="modal" id="srvModal">
  <div class="modal-box">
    <div class="modal-header">
      <div>
        <h2 id="mTitle">Server</h2>
        <p id="mSub">ID: srv_xxx</p>
      </div>
      <div style="display:flex;gap:8px;">
        <button id="btnStart" class="blue" onclick="startServer()">▶ Start</button>
        <button id="btnStop" class="red" onclick="stopServer()" disabled>⏹ Stop</button>
        <button class="gray" onclick="closeModal()">Đóng</button>
      </div>
    </div>
    <div class="tabs">
      <div class="tab active" data-tab="console" onclick="switchTab('console')">Console</div>
      <div class="tab" data-tab="files" onclick="switchTab('files')">Files</div>
      <div class="tab" data-tab="backups" onclick="switchTab('backups')">Backups</div>
      <div class="tab" data-tab="network" onclick="switchTab('network')">Network</div>
      <div class="tab" data-tab="startup" onclick="switchTab('startup')">Startup</div>
    </div>
    <div class="modal-body">
      <div id="tab-console" class="console-wrap">
        <div class="terminal" id="term">Server offline. Nhấn Start để chạy.</div>
        <div class="console-input">
          <span>»</span>
          <input id="cmdInput" placeholder="Nhập lệnh..." onkeydown="onCmd(event)" disabled>
        </div>
        <div class="stats">
          <div class="stat"><div class="lbl">Address</div><div class="val" id="stAddr" style="font-size:12px;">localhost</div></div>
          <div class="stat"><div class="lbl">Uptime</div><div class="val" id="stUptime">0h 0m 0s</div></div>
          <div class="stat"><div class="lbl">Memory</div><div class="val" id="stMem">0 MiB</div></div>
          <div class="stat"><div class="lbl">Disk</div><div class="val" id="stDisk">0 MiB</div></div>
        </div>
      </div>
      <div id="tab-files" class="files-wrap" style="display:none;">
        <div class="toolbar">
          <button class="gray" onclick="mkDir()">Create Directory</button>
          <button onclick="document.getElementById('fileInput').click()">Upload</button>
          <button class="gray" onclick="newFile()">New File</button>
          <input type="file" id="fileInput" onchange="onUpload(event)" style="display:none;">
        </div>
        <table class="file-table">
          <thead><tr><th>Name</th><th style="width:60px;"></th></tr></thead>
          <tbody id="fileBody"></tbody>
        </table>
        <div class="dropdown" id="fileMenu">
          <button onclick="editSelectedFile()">Edit</button>
          <button onclick="renameSelectedFile()">Rename</button>
          <button id="unzipBtn" style="color:#fbbf24;display:none;" onclick="unzipSelectedFile()">Unzip</button>
          <button class="del" onclick="deleteSelectedFile()">Delete</button>
        </div>
        <div class="editor-full" id="editor">
          <div class="editor-bar">
            <span id="editorName">main.py</span>
            <div style="display:flex;gap:8px;">
              <button onclick="saveFile()">Save</button>
              <button class="gray" onclick="closeEditor()">Close</button>
            </div>
          </div>
          <textarea class="code" id="codeArea"></textarea>
        </div>
      </div>
      <div id="tab-backups" class="placeholder" style="display:none;">
        <h3>Backups</h3>
        <div class="box">
          <button onclick="makeBackup()">Tạo backup</button>
          <div id="backupList" style="margin-top:12px;"></div>
        </div>
      </div>
      <div id="tab-network" class="placeholder" style="display:none;">
        <h3>Network</h3>
        <div class="box">
          <p>Host: <strong id="netHost">-</strong></p>
          <p>Port: <strong id="netPort">-</strong></p>
          <p>Protocol: <strong id="netProto">tcp</strong></p>
        </div>
      </div>
      <div id="tab-startup" class="placeholder" style="display:none;">
        <h3>Startup</h3>
        <div class="box">
          <p>Entry: <strong id="stEntry">main.py</strong></p>
          <p>Language: <strong id="stLang">python</strong></p>
          <p class="muted" style="margin-top:10px;">Mọi file Python đều chạy qua <b>main.py</b> — hãy đổi tên file bạn muốn chạy thành main.py trong tab Files.</p>
        </div>
      </div>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
let token = localStorage.getItem('wb_token') || null;
let authMode = 'login';
let state = { coins: 0, hostings: [] };
let currentIdx = -1;
let selectedLang = 'python';
let ws = null, uptimeTimer = null, wsReconnectTimer = null, wsPingTimer = null;
let selFile = null, editingFileName = null;

function toggleAuth() {
  authMode = authMode === 'login' ? 'register' : 'login';
  document.getElementById('authTitle').textContent = authMode === 'login' ? 'Chào mừng trở lại' : 'Tạo tài khoản';
  document.getElementById('authSub').textContent = authMode === 'login' ? 'Đăng nhập để quản lý server.' : 'Đăng ký miễn phí, bắt đầu ngay.';
  document.getElementById('authBtn').textContent = authMode === 'login' ? 'Đăng nhập' : 'Đăng ký';
  document.getElementById('authSwitch').textContent = authMode === 'login' ? 'Đăng ký' : 'Đăng nhập';
  document.querySelector('.auth-switch').firstChild.textContent = authMode === 'login' ? 'Chưa có tài khoản? ' : 'Đã có tài khoản? ';
}

async function doAuth() {
  const u = document.getElementById('authUser').value.trim();
  const p = document.getElementById('authPass').value;
  if (!u || !p) return toast('Nhập đủ thông tin', 'err');
  try {
    const r = await fetch('/api/auth/' + authMode, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: u, password: p }),
    });
    const j = await r.json();
    if (!r.ok) return toast(j.error || 'Lỗi', 'err');
    token = j.token; localStorage.setItem('wb_token', token);
    await loadMe();
    document.getElementById('authScreen').classList.add('hidden');
    document.getElementById('app').classList.remove('hidden');
    document.getElementById('avatar').textContent = u[0].toUpperCase();
    showPage('dashboard');
    toast('Xin chào ' + u, 'ok');
  } catch (e) {
    toast('Lỗi kết nối server', 'err');
  }
}

async function loadMe() {
  const r = await fetch('/api/auth/me', { headers: { 'x-auth-token': token } });
  if (!r.ok) { logout(); return; }
  const j = await r.json();
  state.coins = j.coins; state.hostings = j.hostings || [];
  document.getElementById('coinDisplay').textContent = state.coins + ' xu';
}

function logout() {
  token = null; localStorage.removeItem('wb_token');
  document.getElementById('app').classList.add('hidden');
  document.getElementById('authScreen').classList.remove('hidden');
}

function showPage(p) {
  document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(el => { if (el.textContent.toLowerCase().includes(p === 'coins' ? 'coin' : p)) el.classList.add('active'); });
  document.getElementById('pageTitle').textContent = p === 'dashboard' ? 'Dashboard' : p === 'servers' ? 'Servers' : 'Coins';
  const c = document.getElementById('pageContent');

  if (p === 'dashboard') {
    c.innerHTML = '<div class="grid-2">' +
      '<div class="card"><h2>Nhận xu miễn phí</h2><p class="muted" style="margin-bottom:12px;">Mỗi ngày nhận tối đa 10 xu. Dùng xu để mua server.</p><button id="claimBtn" style="width:100%;padding:12px;font-size:14px;" onclick="claim()">Nhận 10 xu</button></div>' +
      '<div class="card"><h2>Server của bạn</h2><div id="srvList"></div></div></div>' +
      '<div style="margin-top:20px;" class="card"><h2>Tạo server mới</h2>' +
      '<div style="display:flex;gap:8px;margin-bottom:14px;">' +
      '<div class="lang-opt" data-lang="python" onclick="pickLang(\\'python\\')" style="flex:1;padding:10px;border:1px solid #58a6ff;background:#1f6feb22;border-radius:6px;cursor:pointer;text-align:center;color:#58a6ff;font-weight:600;">🐍 Python</div>' +
      '<div class="lang-opt" data-lang="node" onclick="pickLang(\\'node\\')" style="flex:1;padding:10px;border:1px solid #30363d;background:#0d1117;border-radius:6px;cursor:pointer;text-align:center;color:#8b949e;font-weight:600;">🟩 Node.js</div></div>' +
      '<div class="grid-2">' +
      '<div class="plan-box"><h3>Gói Cơ Bản</h3><div class="muted">CPU 30% · RAM 256MB · Disk 1GB</div><div class="price">10 xu</div><button onclick="buy(10)" id="buy10">Mua ngay</button></div>' +
      '<div class="plan-box"><h3>Gói Nhân Đôi</h3><div class="muted">CPU 60% · RAM 512MB · Disk 2GB</div><div class="price">20 xu</div><button onclick="buy(20)" id="buy20">Mua ngay</button></div>' +
      '</div></div>';
    renderServers();
    refreshBuyButtons();
  } else if (p === 'servers') {
    c.innerHTML = '<div id="srvListFull"></div>';
    renderServersFull();
  } else if (p === 'coins') {
    c.innerHTML = '<div class="card"><h2>Số dư: <span id="coinBig" style="color:#fbbf24;">' + state.coins + ' xu</span></h2><p class="muted" style="margin:12px 0;">Nhận 10 xu mỗi ngày. Xu dùng để mua server.</p><button onclick="claim()" style="padding:12px 24px;">Nhận 10 xu hôm nay</button></div>';
  }
}

function pickLang(lang) {
  selectedLang = lang;
  document.querySelectorAll('.lang-opt').forEach(el => {
    const on = el.dataset.lang === lang;
    el.style.borderColor = on ? '#58a6ff' : '#30363d';
    el.style.background = on ? '#1f6feb22' : '#0d1117';
    el.style.color = on ? '#58a6ff' : '#8b949e';
  });
}

function refreshBuyButtons() {
  const b10 = document.getElementById('buy10'), b20 = document.getElementById('buy20');
  if (b10) b10.disabled = state.coins < 10;
  if (b20) b20.disabled = state.coins < 20;
}

async function claim() {
  const r = await fetch('/api/auth/claim', { method: 'POST', headers: { 'x-auth-token': token } });
  const j = await r.json();
  if (!r.ok) return toast(j.error === 'already' ? 'Đã nhận hôm nay' : 'Lỗi', 'err');
  state.coins = j.coins;
  document.getElementById('coinDisplay').textContent = state.coins + ' xu';
  refreshBuyButtons();
  toast('+10 xu!', 'ok');
}

async function buy(price) {
  if (state.coins < price) return toast('Không đủ xu', 'err');
  const specs = price === 10
    ? { cpu: 30, memory: '256 MiB', storage: '1 GiB', memoryMB: 256 }
    : { cpu: 60, memory: '512 MiB', storage: '2 GiB', memoryMB: 512 };
  const id = 'srv_' + Math.random().toString(36).substr(2, 6);
  const entry = selectedLang === 'python' ? 'main.py' : 'index.js';
  const starter = selectedLang === 'python'
    ? 'import time\\nprint("Bot is starting...")\\nwhile True:\\n    print("Sent message successfully!")\\n    time.sleep(2)\\n'
    : 'console.log("Bot is starting...");\\nsetInterval(()=>console.log("Sent message successfully!"), 2000);\\n';
  const r = await fetch('/api/servers/' + id + '/files/' + entry, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ content: starter }),
  });
  if (!r.ok) return toast('Tạo server fail', 'err');
  state.coins -= price;
  state.hostings.unshift({
    id, language: selectedLang, plan: price, cpu: specs.cpu, memory: specs.memory, storage: specs.storage,
    memoryMB: specs.memoryMB, entry, isRunning: false, name: (selectedLang === 'python' ? 'Python' : 'Node') + ' Server #' + (state.hostings.length + 1),
  });
  await fetch('/api/auth/save', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ coins: state.coins, hostings: state.hostings }),
  });
  document.getElementById('coinDisplay').textContent = state.coins + ' xu';
  renderServers();
  refreshBuyButtons();
  toast('Mua thành công!', 'ok');
}

function renderServers() {
  const el = document.getElementById('srvList');
  if (!el) return;
  if (!state.hostings.length) { el.innerHTML = '<p class="muted">Chưa có server nào. Mua bên dưới.</p>'; return; }
  el.innerHTML = state.hostings.map((h, i) => srvCardHTML(h, i)).join('');
  document.querySelectorAll('.srv-card').forEach((el, i) => el.onclick = () => openModal(i));
}
function renderServersFull() {
  const el = document.getElementById('srvListFull');
  if (!state.hostings.length) { el.innerHTML = '<p class="muted">Chưa có server nào.</p>'; return; }
  el.innerHTML = state.hostings.map((h, i) => srvCardHTML(h, i)).join('');
  document.querySelectorAll('.srv-card').forEach((el, i) => el.onclick = () => openModal(i));
}
function srvCardHTML(h, i) {
  const on = h.isRunning;
  return '<div class="srv-card">' +
    '<div class="srv-top">' +
      '<div class="srv-name"><span class="dot ' + (on?'on':'off') + '"></span>' + (h.name || 'Server') + ' <span class="muted" style="font-weight:400;">(' + h.language + ')</span></div>' +
      '<div class="badge ' + (on?'on':'off') + '">' + (on?'ONLINE':'OFFLINE') + '</div>' +
    '</div>' +
    '<div class="srv-meta">ID: ' + h.id + ' · RAM ' + h.memory + ' · Disk ' + h.storage + ' · Gói ' + h.plan + ' xu</div>' +
  '</div>';
}

function openModal(i) {
  currentIdx = i;
  const h = state.hostings[i];
  document.getElementById('mTitle').textContent = (h.name || 'Server');
  document.getElementById('mSub').textContent = 'ID: ' + h.id + ' · ' + h.language;
  document.getElementById('stAddr').textContent = location.host + '/' + h.id;
  document.getElementById('stEntry').textContent = h.language === 'python' ? 'main.py' : (h.entry || 'index.js');
  document.getElementById('stLang').textContent = h.language;
  document.getElementById('srvModal').classList.add('show');
  switchTab('console');
  document.getElementById('term').innerHTML = '';
  connectWS(h.id);
  refreshFiles();
  pollStatus();
  loadNetwork();
  setRunUI(h.isRunning);
}

function closeModal() {
  document.getElementById('srvModal').classList.remove('show');
  if (wsReconnectTimer) clearTimeout(wsReconnectTimer);
  if (wsPingTimer) clearInterval(wsPingTimer);
  if (ws) { ws.onclose = null; ws.close(); ws = null; }
  if (uptimeTimer) { clearInterval(uptimeTimer); uptimeTimer = null; }
  currentIdx = -1;
}

function switchTab(t) {
  document.querySelectorAll('.tab').forEach(el => el.classList.remove('active'));
  document.querySelector('.tab[data-tab="' + t + '"]').classList.add('active');
  document.querySelectorAll('.modal-body > div').forEach(el => el.style.display = 'none');
  const el = document.getElementById('tab-' + t);
  if (t === 'console') el.style.display = 'flex';
  else if (t === 'files') { el.style.display = 'flex'; closeEditor(); }
  else el.style.display = 'block';
  if (t === 'backups') loadBackups();
  if (t === 'network') loadNetwork();
}

function connectWS(id) {
  if (wsReconnectTimer) clearTimeout(wsReconnectTimer);
  if (wsPingTimer) clearInterval(wsPingTimer);
  if (ws) { ws.onclose = null; ws.close(); }

  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  ws = new WebSocket(proto + '://' + location.host + '/ws?server=' + id);

  ws.onopen = () => {
    wsPingTimer = setInterval(() => {
      if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: 'ping' }));
    }, 20000);
  };

  ws.onmessage = ev => {
    try {
      const m = JSON.parse(ev.data);
      if (m.type === 'log') addLog(m.stream, m.text);
      else if (m.type === 'status') setRunUI(m.running);
      else if (m.type === 'exit') { setRunUI(false); addLog('sys', 'Server stopped (code=' + m.code + ')'); }
    } catch {}
  };

  ws.onclose = () => {
    if (wsPingTimer) clearInterval(wsPingTimer);
    if (currentIdx !== -1) {
      wsReconnectTimer = setTimeout(() => connectWS(id), 2000);
    }
  };
}

function addLog(stream, text) {
  const t = document.getElementById('term');
  const time = new Date().toLocaleTimeString('vi-VN', { hour12: false });
  const cls = stream === 'err' ? 'e' : stream === 'sys' ? 's' : 'o';
  const d = document.createElement('div');
  d.innerHTML = '<span class="t">[' + time + ']</span> <span class="' + cls + '">' + esc(text) + '</span>';
  t.appendChild(d);
  t.scrollTop = t.scrollHeight;
}
function esc(s) { return s.replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

function setRunUI(on) {
  document.getElementById('btnStart').disabled = on;
  document.getElementById('btnStop').disabled = !on;
  document.getElementById('cmdInput').disabled = !on;
  const h = state.hostings[currentIdx];
  if (h) { h.isRunning = on; renderServers(); renderServersFull(); fetch('/api/auth/save', { method:'POST', headers:{'Content-Type':'application/json','x-auth-token':token}, body: JSON.stringify({hostings: state.hostings}) }); }
  if (!on) { if (uptimeTimer) clearInterval(uptimeTimer); document.getElementById('stUptime').textContent = '0h 0m 0s'; document.getElementById('stMem').textContent = '0 MiB'; }
}

async function startServer() {
  const h = state.hostings[currentIdx];
  const r = await fetch('/api/servers/' + h.id + '/start', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ language: h.language, memoryMB: h.memoryMB, cpu: h.cpu / 100 }),
  });
  const j = await r.json();
  if (!r.ok) return toast(j.error || 'Start failed', 'err');
  setRunUI(true);
  addLog('sys', 'Started pid=' + j.pid + ' mode=' + (j.docker ? 'docker' : 'host') + ' file=' + j.entry);
}

async function stopServer() {
  const h = state.hostings[currentIdx];
  if (!h) return;
  try {
    const r = await fetch('/api/servers/' + h.id + '/stop', {
      method: 'POST',
      headers: { 'x-auth-token': token }
    });
    if (!r.ok) {
      const j = await r.json().catch(() => ({}));
      toast(j.error || 'Không dừng được server', 'err');
    }
  } catch (e) {}
  setRunUI(false);
  addLog('sys', 'Đã gửi lệnh Stop');
}

function pollStatus() {
  if (uptimeTimer) clearInterval(uptimeTimer);
  uptimeTimer = setInterval(async () => {
    if (currentIdx === -1) return;
    const h = state.hostings[currentIdx];
    const r = await fetch('/api/servers/' + h.id + '/status', { headers: { 'x-auth-token': token } });
    const j = await r.json();
    const hrs = Math.floor(j.uptime / 3600), mins = Math.floor((j.uptime % 3600) / 60), secs = j.uptime % 60;
    document.getElementById('stUptime').textContent = hrs + 'h ' + mins + 'm ' + secs + 's';
    document.getElementById('stMem').textContent = (j.memoryMB || 0) + ' MiB';
    document.getElementById('stDisk').textContent = (j.diskMB || 0) + ' MiB';
  }, 1000);
}

async function loadNetwork() {
  const h = state.hostings[currentIdx]; if (!h) return;
  const r = await fetch('/api/servers/' + h.id + '/network', { headers: { 'x-auth-token': token } });
  const j = await r.json();
  document.getElementById('netHost').textContent = j.host;
  document.getElementById('netPort').textContent = j.port;
  document.getElementById('netProto').textContent = j.protocol;
}

async function refreshFiles() {
  const h = state.hostings[currentIdx];
  const r = await fetch('/api/servers/' + h.id + '/files', { headers: { 'x-auth-token': token } });
  const files = await r.json();
  const tb = document.getElementById('fileBody');
  if (!files.length) { tb.innerHTML = '<tr><td colspan="2" style="text-align:center;color:#6e7681;padding:20px;">Empty</td></tr>'; return; }
  tb.innerHTML = files.map(f => {
    const icon = f.name.endsWith('.py') ? '🐍' : f.name.endsWith('.js') ? '🟩' : f.name.endsWith('.zip') ? '📦' : f.isDir ? '📁' : '📄';
    return '<tr><td><a class="file-link" onclick="openEdit(\\'' + f.name + '\\')"><span style="margin-right:8px;">' + icon + '</span>' + f.name + '</a></td><td style="text-align:right;"><span class="file-menu-btn" onclick="showMenu(event, \\'' + f.name + '\\', this)">···</span></td></tr>';
  }).join('');
}

function showMenu(e, name, btn) {
  e.stopPropagation();
  selFile = name;
  const m = document.getElementById('fileMenu');
  document.getElementById('unzipBtn').style.display = name.endsWith('.zip') ? 'block' : 'none';

  m.classList.add('show');
  const rect = btn.getBoundingClientRect();
  const menuW = m.offsetWidth || 130;
  const menuH = m.offsetHeight || 130;

  let top = rect.bottom + 4;
  let left = rect.right - menuW;
  if (top + menuH > window.innerHeight - 8) top = rect.top - menuH - 4;
  if (left < 8) left = 8;

  m.style.top = top + 'px';
  m.style.left = left + 'px';
}
document.addEventListener('click', e => {
  const m = document.getElementById('fileMenu');
  if (m && !m.contains(e.target)) m.classList.remove('show');
});
window.addEventListener('resize', () => {
  const m = document.getElementById('fileMenu');
  if (m) m.classList.remove('show');
});
document.getElementById('tab-files').addEventListener('scroll', () => {
  const m = document.getElementById('fileMenu');
  if (m) m.classList.remove('show');
});

function editSelectedFile() {
  const m = document.getElementById('fileMenu');
  if (m) m.classList.remove('show');
  if (selFile) openEdit(selFile);
}
async function renameSelectedFile() {
  const m = document.getElementById('fileMenu');
  if (m) m.classList.remove('show');
  if (!selFile) return;
  const n = prompt('Tên mới:', selFile); if (!n || n === selFile) return;
  const h = state.hostings[currentIdx];
  await fetch('/api/servers/' + h.id + '/rename', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ from: selFile, to: n }),
  });
  refreshFiles(); toast('Đã đổi tên', 'ok');
}
async function deleteSelectedFile() {
  const m = document.getElementById('fileMenu');
  if (m) m.classList.remove('show');
  if (!selFile || !confirm('Xóa ' + selFile + '?')) return;
  const h = state.hostings[currentIdx];
  await fetch('/api/servers/' + h.id + '/files/' + selFile, { method: 'DELETE', headers: { 'x-auth-token': token } });
  refreshFiles(); toast('Đã xóa', 'ok');
}
async function unzipSelectedFile() {
  const m = document.getElementById('fileMenu');
  if (m) m.classList.remove('show');
  if (!selFile) return;
  const h = state.hostings[currentIdx];
  const r = await fetch('/api/servers/' + h.id + '/unzip/' + selFile, { method: 'POST', headers: { 'x-auth-token': token } });
  const j = await r.json();
  if (!r.ok) return toast(j.error, 'err');
  refreshFiles(); toast('Đã giải nén ' + j.count + ' file', 'ok');
}

async function mkDir() {
  const n = prompt('Tên thư mục:'); if (!n) return;
  const h = state.hostings[currentIdx];
  await fetch('/api/servers/' + h.id + '/mkdir', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ name: n }),
  });
  refreshFiles(); toast('Đã tạo thư mục', 'ok');
}
async function newFile() {
  const n = prompt('Tên file (vd: main.py):'); if (!n) return;
  const h = state.hostings[currentIdx];
  await fetch('/api/servers/' + h.id + '/files/' + n, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ content: '' }),
  });
  refreshFiles(); toast('Đã tạo ' + n, 'ok');
}
async function onUpload(e) {
  const f = e.target.files[0]; if (!f) return;
  const h = state.hostings[currentIdx];
  const fd = new FormData(); fd.append('file', f);
  const r = await fetch('/api/servers/' + h.id + '/upload', { method: 'POST', headers: { 'x-auth-token': token }, body: fd });
  if (!r.ok) return toast('Upload fail', 'err');
  refreshFiles(); toast('Uploaded: ' + f.name, 'ok');
  e.target.value = '';
}
async function openEdit(name) {
  const h = state.hostings[currentIdx];
  const r = await fetch('/api/servers/' + h.id + '/files/' + name, { headers: { 'x-auth-token': token } });
  if (!r.ok) return toast('Lỗi đọc file', 'err');
  editingFileName = name;
  document.getElementById('editorName').textContent = name;
  document.getElementById('codeArea').value = await r.text();
  document.getElementById('editor').classList.add('show');
}
function closeEditor() { document.getElementById('editor').classList.remove('show'); editingFileName = null; }
async function saveFile() {
  if (!editingFileName) return;
  const h = state.hostings[currentIdx];
  await fetch('/api/servers/' + h.id + '/files/' + editingFileName, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ content: document.getElementById('codeArea').value }),
  });
  toast('Đã lưu', 'ok');
}

async function loadBackups() {
  const h = state.hostings[currentIdx]; if (!h) return;
  const r = await fetch('/api/servers/' + h.id + '/backups', { headers: { 'x-auth-token': token } });
  const list = await r.json();
  const el = document.getElementById('backupList');
  if (!list.length) { el.innerHTML = '<p class="muted">Chưa có backup.</p>'; return; }
  el.innerHTML = list.map(b => '<div style="display:flex;justify-content:space-between;align-items:center;padding:8px;border:1px solid #30363d;border-radius:6px;margin-bottom:6px;"><div><strong>' + b.name + '</strong> <span class="muted">(' + (b.size/1024).toFixed(1) + ' KB)</span></div><div style="display:flex;gap:6px;"><button onclick="restoreB(\\'' + b.name + '\\')">Restore</button><button class="red" onclick="deleteB(\\'' + b.name + '\\')">Delete</button></div></div>').join('');
}
async function makeBackup() {
  const h = state.hostings[currentIdx];
  const r = await fetch('/api/servers/' + h.id + '/backups', { method: 'POST', headers: { 'x-auth-token': token } });
  const j = await r.json();
  if (!r.ok) return toast(j.error, 'err');
  toast('Backup xong: ' + j.name, 'ok'); loadBackups();
}
async function restoreB(name) {
  const h = state.hostings[currentIdx];
  const r = await fetch('/api/servers/' + h.id + '/backups/' + name + '/restore', { method: 'POST', headers: { 'x-auth-token': token } });
  if (r.ok) toast('Đã restore', 'ok'); else toast('Lỗi restore', 'err');
}
async function deleteB(name) {
  const h = state.hostings[currentIdx];
  await fetch('/api/servers/' + h.id + '/backups/' + name, { method: 'DELETE', headers: { 'x-auth-token': token } });
  loadBackups();
}

function onCmd(e) {
  if (e.key !== 'Enter') return;
  const inp = e.target;
  const cmd = inp.value.trim(); if (!cmd) return;
  inp.value = '';
  if (cmd === 'clear') { document.getElementById('term').innerHTML = ''; return; }
  const h = state.hostings[currentIdx];
  fetch('/api/servers/' + h.id + '/stdin', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ line: cmd }),
  });
  addLog('sys', '➜ ' + cmd);
}

let toastTimer;
function toast(msg, type) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast show ' + (type || 'ok');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 3000);
}

(async function boot() {
  if (token) {
    try {
      const r = await fetch('/api/auth/me', { headers: { 'x-auth-token': token } });
      if (r.ok) {
        const j = await r.json();
        state.coins = j.coins; state.hostings = j.hostings || [];
        document.getElementById('coinDisplay').textContent = state.coins + ' xu';
        document.getElementById('authScreen').classList.add('hidden');
        document.getElementById('app').classList.remove('hidden');
        document.getElementById('avatar').textContent = j.username[0].toUpperCase();
        showPage('dashboard');
        return;
      }
    } catch {}
    logout();
  }
})();
</script>
</body>
</html>`;

server.listen(PORT, () => {
  console.log(`\n✅ WISPBYTE-STYLE HOSTING — http://localhost:${PORT}`);
  console.log(`   Python: ${PY || '❌ NOT FOUND'} | Node: ${NODE_BIN} | Docker: ${DOCKER}`);
  console.log(`   Servers: ${SERVERS_DIR}\n`);
  if (!PY) console.log('⚠️  Không tìm thấy Python. Cài Python 3 rồi chạy lại.\n');
});
