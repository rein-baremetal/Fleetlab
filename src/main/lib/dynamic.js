'use strict';
// Dynamic checks run against a booted emulator: local storage leak scan and exported-component fuzzing.
const fs = require('fs');
const path = require('path');
const { run, tmpDir, rmrf, sleep } = require('./util');
const { parseLogcat } = require('./logcat');

const STORAGE_PATTERNS = [
  { id: 'jwt', re: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}/g, label: 'JWT access token' },
  { id: 'bearer', re: /Bearer\s+[A-Za-z0-9._~+\/-]{20,}/g, label: 'Bearer token' },
  { id: 'password', re: /["'>]?(?:password|passwd|pwd)["']?\s*[:=>]\s*["']?[^"'\s<]{4,}/gi, label: 'Password' },
  { id: 'token', re: /["'>]?(?:access_token|refresh_token|auth_token|api_key|apikey|secret|session_id)["']?\s*[:=>]\s*["']?[A-Za-z0-9._~+\/=-]{16,}/gi, label: 'Token or secret' },
  { id: 'aws', re: /AKIA[0-9A-Z]{16}/g, label: 'AWS key' },
];

function walkFiles(dir, out = [], depth = 0) {
  if (depth > 8) return out;
  let ents = [];
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch (_) { return out; }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { if (!/^(cache|code_cache|lib|no_backup)$/.test(e.name)) walkFiles(p, out, depth + 1); }
    else if (e.isFile()) out.push(p);
  }
  return out;
}

function redact(s) { const t = s.replace(/\s+/g, ' '); return t.length > 22 ? t.slice(0, 14) + '…' + t.slice(-4) : t.slice(0, 6) + '…'; }

/** Pull the app's private data (needs a rootable emulator image) and scan it for secrets stored in plain text. */
async function scanStorage(dev, pkg, { isDebuggable } = {}) {
  const findings = [];
  const dir = tmpDir('fleetlab-data-');
  try {
    let pulled = false;
    if (dev.rooted) {
      const r = await dev.adb(['pull', '/data/data/' + pkg, path.join(dir, 'data')], { timeout: 120000 });
      pulled = r.code === 0 || fs.existsSync(path.join(dir, 'data'));
      const world = (await dev.sh(`find /data/data/${pkg} -type f -perm -004 2>/dev/null | head -20`)).split('\n').filter(Boolean).filter((f) => !/\/(cache|code_cache|lib)\//.test(f));
      if (world.length) findings.push({ source: 'dynamic', id: 'world-readable', severity: 'high', category: 'insecure-storage', owasp: 'M9', title: 'Private files are readable by other apps', detail: world.slice(0, 6).join('\n') });
    }
    if (!pulled && isDebuggable) {
      // run-as only works for debuggable apps
      const files = (await dev.sh(`run-as ${pkg} find . -type f 2>/dev/null | head -200`)).split('\n').filter(Boolean);
      for (const f of files.filter((x) => !/\/(cache|code_cache|lib)\//.test(x)).slice(0, 80)) {
        const txt = await dev.sh(`run-as ${pkg} cat ${f} 2>/dev/null | head -c 200000`);
        scanText(findings, f, txt);
      }
    } else if (pulled) {
      for (const f of walkFiles(path.join(dir, 'data'))) {
        let st; try { st = fs.statSync(f); } catch (_) { continue; }
        if (st.size > 8 * 1048576 || st.size === 0) continue;
        scanText(findings, path.relative(path.join(dir, 'data'), f), fs.readFileSync(f).toString('latin1'));
      }
    } else {
      findings.push({ source: 'dynamic', id: 'storage-skipped', severity: 'info', category: 'insecure-storage', owasp: null, title: 'Local storage scan skipped', detail: 'This emulator image is not rootable and the app is not debuggable, so private files could not be read. Use a "Google APIs" (not Play Store) image.' });
    }
    // shared storage
    const ext = await dev.sh(`ls /sdcard/Android/data/${pkg}/files 2>/dev/null | head -1`);
    if (ext.trim()) {
      const d2 = path.join(dir, 'ext'); await dev.adb(['pull', `/sdcard/Android/data/${pkg}`, d2], { timeout: 60000 });
      for (const f of walkFiles(d2)) { try { if (fs.statSync(f).size < 4 * 1048576) scanText(findings, 'external/' + path.basename(f), fs.readFileSync(f).toString('latin1')); } catch (_) {} }
    }
  } finally { rmrf(dir); }
  return findings;
}

function scanText(findings, file, text) {
  for (const p of STORAGE_PATTERNS) {
    p.re.lastIndex = 0; const m = p.re.exec(text);
    if (m && !findings.some((f) => f.id === 'plain:' + p.id + ':' + file)) {
      findings.push({ source: 'dynamic', id: 'plain:' + p.id + ':' + file, severity: p.id === 'password' || p.id === 'aws' ? 'high' : 'high', category: 'insecure-storage', owasp: 'M9',
        title: p.label + ' saved in plain text', detail: file + ': ' + redact(m[0]) });
    }
  }
}

async function crashAfter(dev, pkg, fn, waitMs = 1300) {
  await dev.sh('logcat -c');
  await fn();
  await sleep(waitMs);
  const log = await dev.sh('logcat -d -v threadtime -t 4000');
  return { events: parseLogcat(log, pkg), log };
}

const STR_EXTRAS = ['url', 'uri', 'id', 'data', 'token', 'user', 'path', 'query', 'message', 'redirect'];
const PAYLOADS = ['http://evil.example/x', 'file:///data/data/{pkg}/shared_prefs/x.xml', 'javascript:alert(1)', '../../../etc/hosts', "' OR 1=1 --", 'A'.repeat(400)];

/** Fire crafted intents at exported components and see what breaks. */
async function fuzzComponents(dev, pkg, components, { onLog = () => {}, isStopped = () => false } = {}) {
  const findings = [];
  const targets = components.filter((c) => c.exported && !c.permission && !c.launcher);
  for (const c of targets) {
    if (isStopped()) break;
    onLog('Fuzzing ' + c.kind + ' ' + c.name.split('.').pop());
    const comp = `${pkg}/${c.name}`;
    const hits = new Map();
    const record = (what, events) => { for (const e of events) if (!hits.has(e.signature)) hits.set(e.signature, { e, what }); };
    if (c.kind === 'activity') {
      const variants = [`am start -W -n ${comp}`, ...PAYLOADS.slice(0, 4).map((p) => `am start -W -n ${comp} -d '${p.replace('{pkg}', pkg).replace(/'/g, '')}'`),
        `am start -W -n ${comp} ` + STR_EXTRAS.map((k) => `--es ${k} '${PAYLOADS[Math.floor(Math.random() * 4)].replace('{pkg}', pkg).replace(/'/g, '')}'`).join(' '),
        `am start -W -n ${comp} ` + STR_EXTRAS.slice(0, 4).map((k) => `--ei ${k} -1`).join(' ')];
      for (const v of variants) { const { events } = await crashAfter(dev, pkg, () => dev.sh(v)); record(v.length > 80 ? v.slice(0, 80) + '…' : v, events); await dev.sh(`am force-stop ${pkg}`); }
    } else if (c.kind === 'service') {
      for (const v of [`am startservice -n ${comp}`, `am startservice -n ${comp} --es ${STR_EXTRAS[0]} '${PAYLOADS[3]}' --ei id -1`]) { const { events } = await crashAfter(dev, pkg, () => dev.sh(v)); record(v, events); await dev.sh(`am force-stop ${pkg}`); }
    } else if (c.kind === 'receiver') {
      const actions = c.actions && c.actions.length ? c.actions : [null];
      for (const a of actions.slice(0, 3)) for (const v of [`am broadcast -n ${comp}` + (a ? ` -a ${a}` : ''), `am broadcast -n ${comp}` + (a ? ` -a ${a}` : '') + ` --es ${STR_EXTRAS[0]} '${PAYLOADS[3]}' --ei id -1`]) { const { events } = await crashAfter(dev, pkg, () => dev.sh(v), 1000); record(v, events); }
    } else if (c.kind === 'provider' && c.authorities) {
      for (const auth of c.authorities.split(';')) {
        const base = `content://${auth}`;
        const q = await dev.sh(`content query --uri ${base}`, { stderr: true });
        const rows = (q.match(/^Row: /gm) || []).length;
        if (rows > 0) findings.push({ source: 'dynamic', id: 'provider-leak:' + auth, severity: 'high', category: 'exported-provider', owasp: 'M8', title: 'Content provider returns data to any caller: ' + base, detail: rows + ' row(s) returned by `content query` from an unprivileged shell.\n' + q.split('\n').slice(0, 3).join('\n') });
        for (const sub of ['', '/users', '/items', '/files/../../']) {
          const { events, log } = await crashAfter(dev, pkg, () => dev.sh(`content query --uri '${base}${sub}' --projection "'" --where "1=1) OR (1=1"`), 900);
          record('content query ' + base + sub, events);
          if (/SQLiteException|unrecognized token|syntax error/i.test(log) && log.includes(pkg)) findings.push({ source: 'dynamic', id: 'provider-sqli:' + auth + sub, severity: 'high', category: 'exported-provider', owasp: 'M4', title: 'Possible SQL injection in provider ' + auth, detail: 'A crafted projection/where clause reached SQLite and raised an error.' });
        }
      }
    }
    for (const { e, what } of hits.values()) {
      findings.push({ source: 'dynamic', id: 'fuzz:' + c.kind + ':' + c.name + ':' + e.signature, severity: e.type === 'crash' ? 'medium' : 'low', category: 'exported-component', owasp: 'M4',
        title: 'Exported ' + c.kind + ' ' + c.name.split('.').pop() + ' crashes on crafted input', detail: e.cls + (e.message ? ': ' + e.message : '') + '\nTriggered by: ' + what + '\n' + e.frames.join('\n') });
    }
  }
  return findings;
}

module.exports = { scanStorage, fuzzComponents, scanText };
