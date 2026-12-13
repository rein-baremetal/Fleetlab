'use strict';
const { median } = require('./util');

const SEV_ORDER = { high: 0, medium: 1, low: 2, info: 3 };
const esc = (t) => String(t == null ? '' : t).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const pct = (a, b) => (b ? +(a / b * 100).toFixed(1) : 0);

function p90(a) { if (!a.length) return 0; const s = [...a].sort((x, y) => x - y); return s[Math.min(s.length - 1, Math.floor(s.length * 0.9))]; }

function trafficFindings(summary) {
  const byHost = new Map();
  for (const c of summary.cleartext) { const h = byHost.get(c.host) || { n: 0, sens: false, paths: [] }; h.n++; h.sens = h.sens || c.sensitive; if (h.paths.length < 4) h.paths.push(c.method + ' ' + c.path + (c.query ? c.query : '')); byHost.set(c.host, h); }
  return [...byHost.entries()].map(([host, h]) => ({ source: 'dynamic', id: 'cleartext-host:' + host, severity: h.sens ? 'high' : 'medium', category: 'cleartext', owasp: 'M5',
    title: 'Cleartext HTTP request to ' + host, detail: h.n + ' request(s) observed over plain HTTP' + (h.sens ? ', including a token or credential in the URL or headers' : '') + '.\n' + h.paths.join('\n') }));
}

/** Build the final report object from a finished Scan. */
function build(scan, { previous = [], ranking = null } = {}) {
  const { results, app, cfg } = scan;
  const executed = results.length;
  const failed = results.filter((r) => r.status === 'install-failed' || r.status === 'launch-failed');
  const launched = results.filter((r) => !['install-failed', 'launch-failed'].includes(r.status));
  const bad = launched.filter((r) => r.status === 'crash' || r.status === 'anr');
  const starts = launched.map((r) => r.coldStartMs).filter((x) => x > 0);

  const byClass = {};
  results.forEach((r) => { const c = byClass[r.cls] || (byClass[r.cls] = { cls: r.cls, runs: 0, passed: 0 }); c.runs++; if (r.status === 'ok') c.passed++; });
  const classRows = Object.values(byClass).map((c) => ({ ...c, passRate: pct(c.passed, c.runs) }));
  const byDev = {};
  results.forEach((r) => { const d = byDev[r.deviceLabel] || (byDev[r.deviceLabel] = { device: r.deviceLabel, api: r.api, runs: 0, passed: 0, starts: [] }); d.runs++; if (r.status === 'ok') d.passed++; if (r.coldStartMs) d.starts.push(r.coldStartMs); });
  const deviceRows = Object.values(byDev).map((d) => ({ device: d.device, api: d.api, runs: d.runs, passed: d.passed, passRate: pct(d.passed, d.runs), coldStartMs: Math.round(median(d.starts)) }));

  const failureReasons = {};
  failed.forEach((r) => { const k = (r.note || r.status).slice(0, 140); failureReasons[k] = (failureReasons[k] || 0) + 1; });

  const crashGroups = [...scan.crashGroups.values()].map((g) => ({ signature: g.signature, type: g.type, cls: g.cls, message: g.message, frames: g.frames, count: g.count, devices: [...g.devices], chaos: [...g.chaos.entries()].sort((a, b) => b[1] - a[1]).map(([k, v]) => k + ' ×' + v), raw: g.raw })).sort((a, b) => b.count - a.count);

  const proxyTraffic = { hosts: [], cleartext: [], total: 0 };
  if (scan.trafficEvents.length) {
    const { LoggingProxy } = require('./proxy'); const tmp = new LoggingProxy(); tmp.events = scan.trafficEvents; Object.assign(proxyTraffic, tmp.summary());
  }
  const stability = crashGroups.map((g) => ({ source: 'dynamic', id: 'crash:' + g.signature, severity: g.type === 'anr' ? 'low' : 'medium', category: 'stability', owasp: null, title: (g.type === 'anr' ? 'ANR: ' : 'Crash: ') + g.signature.slice(0, 110), detail: g.count + ' run(s) on ' + g.devices.join(', ') + (g.chaos.length ? '. Conditions: ' + g.chaos.slice(0, 4).join(', ') : '') }));
  const findings = [].concat(app.findings || [], scan.cfg.sec.traffic ? trafficFindings(proxyTraffic) : [], scan.dynFindings, scan.mobsfFindings || [], stability)
    .sort((a, b) => (SEV_ORDER[a.severity] - SEV_ORDER[b.severity]));
  const sev = { high: 0, medium: 0, low: 0, info: 0 }; findings.forEach((f) => { sev[f.severity]++; });
  const securityIssues = sev.high + sev.medium;

  const crashRate = pct(bad.length, launched.length);
  const trend = previous.slice(-4).map((p) => ({ at: p.finishedAt, crashRate: p.totals.crashRate })).concat([{ at: Date.now(), crashRate }]);

  return {
    id: scan.id, createdAt: scan.startedAt, finishedAt: Date.now(), durationMs: Date.now() - scan.startedAt, stopped: scan.stopped,
    halted: scan.halted, notes: scan.notes, skippedDevices: scan.skipped,
    app: { name: app.name, package: app.package, versionName: app.versionName, versionCode: app.versionCode, kind: app.kind, fileName: app.fileName, sizeBytes: app.sizeBytes, minSdk: app.minSdk, targetSdk: app.targetSdk,
      permissions: app.permissions.length, signing: app.signing.certs[0] ? { sha256: app.signing.certs[0].sha256, subject: app.signing.certs[0].subject, schemes: app.signing.schemes } : null },
    config: { runs: cfg.runs, runsExecuted: executed, parallel: scan.slotCount, persona: cfg.persona, human: cfg.human, testBuild: cfg.testBuild, sessionSec: cfg.sessionSec, chaos: Object.keys(cfg.chaos).filter((k) => cfg.chaos[k]), sec: cfg.sec, classes: cfg.deviceClasses, proxies: (cfg.proxies || []).length },
    totals: { planned: scan.total, executed, ok: results.filter((r) => r.status === 'ok').length, failed: failed.length, crashRuns: results.filter((r) => r.status === 'crash').length, anrRuns: results.filter((r) => r.status === 'anr').length,
      crashRate, launchedRate: pct(launched.length, executed), coldStartMedianMs: Math.round(median(starts)), coldStartP90Ms: Math.round(p90(starts)), securityIssues, severity: sev },
    byClass: classRows, byDevice: deviceRows, failureReasons: Object.entries(failureReasons).map(([reason, n]) => ({ reason, n })).sort((a, b) => b.n - a.n),
    crashGroups, findings, traffic: proxyTraffic, trend, ranking, runs: results.map(({ crash, ...r }) => ({ ...r, crash: crash ? crash.signature : null })),
  };
}

function toHtml(r) {
  const row = (a, b) => `<tr><td>${a}</td><td>${b}</td></tr>`;
  const sev = (s) => `<span class="p ${s}">${s}</span>`;
  const t = r.totals;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>FleetLab report – ${esc(r.app.name)}</title><style>
body{font:15px/1.5 system-ui,Segoe UI,sans-serif;margin:0;background:#f4f4f7;color:#1c1c1e}main{max-width:980px;margin:0 auto;padding:28px 20px}
h1{margin:0 0 4px;font-size:28px}h2{margin:28px 0 8px;font-size:17px}.sub{color:#6b6b72;margin:0 0 20px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.stat{background:#fff;border-radius:12px;padding:14px 16px}.stat b{display:block;font-size:24px}.stat span{color:#6b6b72;font-size:12.5px}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:12px;overflow:hidden}td,th{padding:9px 14px;border-top:1px solid #eee;text-align:left;vertical-align:top;font-size:14px}th{background:#fafafa;font-size:12.5px;color:#6b6b72;border-top:0}
.p{color:#fff;border-radius:9px;padding:2px 9px;font-size:11.5px;font-weight:600;text-transform:capitalize}.high{background:#ff453a}.medium{background:#ff9f0a}.low{background:#8a8a90}.info{background:#5ac8fa}
pre{white-space:pre-wrap;margin:4px 0 0;font:12px/1.5 ui-monospace,Consolas,monospace;color:#555}.warn{background:#fff3cd;border-radius:10px;padding:10px 14px;margin:10px 0}
</style></head><body><main><h1>${esc(r.app.name)}</h1><p class="sub">${esc(r.app.package)} · v${esc(r.app.versionName)} (${esc(r.app.versionCode)}) · ${esc(r.app.kind.toUpperCase())} · scanned ${new Date(r.createdAt).toLocaleString()}</p>
${r.halted ? `<div class="warn">${esc(r.halted)}</div>` : ''}${r.stopped ? '<div class="warn">This scan was stopped early.</div>' : ''}${(r.notes || []).map((n) => `<div class="warn">${esc(n)}</div>`).join('')}
<div class="stats"><div class="stat"><b>${t.executed}</b><span>runs executed (of ${t.planned})</span></div><div class="stat"><b>${t.ok}</b><span>ran clean</span></div><div class="stat"><b>${t.failed}</b><span>failed to install or launch</span></div><div class="stat"><b>${t.crashRate}%</b><span>crash / ANR rate</span></div><div class="stat"><b>${t.coldStartMedianMs ? (t.coldStartMedianMs / 1000).toFixed(1) + ' s' : 'n/a'}</b><span>cold start, median</span></div><div class="stat"><b>${t.securityIssues}</b><span>high + medium findings</span></div></div>
<h2>Pass rate by device class</h2><table><tr><th>Class</th><th>Runs</th><th>Clean</th><th>Rate</th></tr>${r.byClass.map((c) => `<tr><td>${esc(c.cls)}</td><td>${c.runs}</td><td>${c.passed}</td><td>${c.passRate}%</td></tr>`).join('')}</table>
<h2>Crash groups</h2>${r.crashGroups.length ? `<table><tr><th>Signature</th><th>Count</th><th>Devices</th></tr>${r.crashGroups.map((g) => `<tr><td>${esc(g.signature)}<pre>${esc(g.message)}</pre></td><td>${g.count}</td><td>${esc(g.devices.join(', '))}</td></tr>`).join('')}</table>` : '<p>No crashes or ANRs observed.</p>'}
<h2>Findings</h2><table><tr><th>Severity</th><th>Finding</th></tr>${r.findings.map((f) => row(sev(f.severity), `<b>${esc(f.title)}</b>${f.owasp ? ' <small>' + f.owasp + '</small>' : ''}<pre>${esc(f.detail || '')}</pre><small>${esc(f.source)}</small>`)).join('')}</table>
${r.traffic && r.traffic.hosts.length ? `<h2>Hosts contacted</h2><table><tr><th>Host</th><th>HTTPS</th><th>HTTP</th></tr>${r.traffic.hosts.slice(0, 40).map((h) => `<tr><td>${esc(h.host)}</td><td>${h.https}</td><td>${h.http}</td></tr>`).join('')}</table>` : ''}
${r.failureReasons.length ? `<h2>Install / launch failures</h2><table>${r.failureReasons.map((f) => `<tr><td>${esc(f.reason)}</td><td>${f.n}</td></tr>`).join('')}</table>` : ''}
<p class="sub" style="margin-top:28px">Generated by FleetLab. Static findings are pattern based; review each in context.</p></main></body></html>`;
}

module.exports = { build, toHtml };
