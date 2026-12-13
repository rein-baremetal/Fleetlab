'use strict';
const { spawn, execFile } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const isWin = process.platform === 'win32';

function quoteWin(a) {
  a = String(a);
  if (a === '') return '""';
  if (!/[\s"&|<>^()%!]/.test(a)) return a;
  return '"' + a.replace(/"/g, '""') + '"';
}

// Build spawn args so .bat/.cmd files work on Windows (Node refuses to spawn them directly).
function resolveCmd(cmd, args) {
  if (isWin && /\.(bat|cmd)$/i.test(cmd)) {
    const line = [cmd, ...args].map(quoteWin).join(' ');
    return { file: process.env.ComSpec || 'cmd.exe', args: ['/d', '/s', '/c', '"' + line + '"'], opts: { windowsVerbatimArguments: true } };
  }
  return { file: cmd, args, opts: {} };
}

/** Run a command to completion. Resolves {code, stdout, stderr}; never rejects on non-zero exit. */
function run(cmd, args = [], { timeout = 60000, input, env, cwd, onLine } = {}) {
  return new Promise((resolve) => {
    const r = resolveCmd(cmd, args);
    let child;
    try {
      child = spawn(r.file, r.args, { ...r.opts, env: env ? { ...process.env, ...env } : process.env, cwd, windowsHide: true });
    } catch (e) {
      return resolve({ code: -1, stdout: '', stderr: String(e.message || e) });
    }
    let stdout = '', stderr = '', done = false, buf = '';
    const finish = (code) => { if (done) return; done = true; clearTimeout(timer); resolve({ code, stdout, stderr }); };
    const timer = timeout ? setTimeout(() => { try { killTree(child); } catch (_) {} stderr += '\n[timeout after ' + timeout + ' ms]'; finish(-2); }, timeout) : null;
    child.stdout.on('data', (d) => {
      const s = d.toString('utf8'); stdout += s;
      if (onLine) { buf += s; let i; while ((i = buf.indexOf('\n')) >= 0) { onLine(buf.slice(0, i).replace(/\r$/, '')); buf = buf.slice(i + 1); } }
    });
    child.stderr.on('data', (d) => { const s = d.toString('utf8'); stderr += s; if (onLine) s.split(/\r?\n/).filter(Boolean).forEach(onLine); });
    child.on('error', (e) => { stderr += String(e.message || e); finish(-1); });
    child.on('close', (code) => finish(code));
    if (input !== undefined) { try { child.stdin.write(input); child.stdin.end(); } catch (_) {} }
    else { try { child.stdin.end(); } catch (_) {} }
  });
}

function killTree(child) {
  if (!child || child.killed) return;
  if (isWin) { try { spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], { windowsHide: true }); } catch (_) {} }
  else { try { process.kill(-child.pid); } catch (_) { try { child.kill('SIGKILL'); } catch (_) {} } }
}

/** Spawn a long-lived process (emulator). Returns the child. */
function spawnLong(cmd, args = [], opts = {}) {
  const r = resolveCmd(cmd, args);
  return spawn(r.file, r.args, { ...r.opts, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], ...opts });
}

function exists(p) { try { return !!p && fs.existsSync(p); } catch (_) { return false; } }
function ensureDir(d) { fs.mkdirSync(d, { recursive: true }); return d; }
function tmpDir(prefix) { return fs.mkdtempSync(path.join(os.tmpdir(), prefix)); }
function rmrf(p) { try { fs.rmSync(p, { recursive: true, force: true }); } catch (_) {} }

function median(a) { if (!a.length) return 0; const s = [...a].sort((x, y) => x - y); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; }
function rand(min, max) { return min + Math.random() * (max - min); }
function randInt(min, max) { return Math.floor(rand(min, max + 1)); }
function pick(a) { return a[Math.floor(Math.random() * a.length)]; }
function gauss() { let u = 0, v = 0; while (!u) u = Math.random(); while (!v) v = Math.random(); return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v); }
function shuffle(a) { a = [...a]; for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; }

/** Tiny JSON-file store under a directory. */
class Store {
  constructor(dir) { this.dir = ensureDir(dir); }
  file(name) { return path.join(this.dir, name); }
  read(name, fallback) { try { return JSON.parse(fs.readFileSync(this.file(name), 'utf8')); } catch (_) { return fallback; } }
  write(name, data) { const tmp = this.file(name + '.tmp'); fs.writeFileSync(tmp, JSON.stringify(data)); fs.renameSync(tmp, this.file(name)); }
  remove(name) { try { fs.unlinkSync(this.file(name)); } catch (_) {} }
  list(ext = '.json') { try { return fs.readdirSync(this.dir).filter((f) => f.endsWith(ext)); } catch (_) { return []; } }
}

module.exports = { sleep, run, spawnLong, killTree, exists, ensureDir, tmpDir, rmrf, median, rand, randInt, pick, gauss, shuffle, Store, isWin };
