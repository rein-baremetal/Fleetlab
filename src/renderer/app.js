'use strict';
/* FleetLab renderer. Talks to the main process through window.fleet (see preload.js). */
var F = window.fleet;
var CLASS_KEYS = ['Flagship', 'Mid-range', 'Budget and Android Go', 'Older phones', 'Tablets and foldables'];
var CHAOS_HELP = {
  'Network drops to 2G': 'Throttles the emulator to GPRS speeds and cuts Wi-Fi and data for a few seconds mid-session.',
  'Low memory': 'Sends memory-trim signals, then sends the app to the background, kills it and brings it back (state restore).',
  'Permission denied': 'Revokes runtime permissions and taps Deny on every permission prompt.',
  'Call interrupts the flow': 'Simulates an incoming phone call part-way through.',
  'Large text and right-to-left': 'Sets font scale to 130% and forces right-to-left layout.',
  'Airplane mode mid-download': 'Turns airplane mode on for a few seconds while the app is working.'
};
var SEC_LABELS = { traffic: ['Traffic inspection', 'Routes the emulator through a local proxy. Lists every host contacted and flags plain-HTTP requests (HTTPS content is not decrypted).'],
  storage: ['Local storage leak scan', 'Reads the app\'s private files after a run and looks for tokens and passwords saved in plain text. Needs a "Google APIs" image.'],
  fuzz: ['Exported component fuzzing', 'Sends crafted intents to exported screens, services, receivers and content providers and watches for crashes.'],
  mobsf: ['Also run MobSF', 'Uploads the app to your own MobSF server (set the address in Settings) and merges its findings.'] };

var S = {
  page: 'scan', step: 0, app: null, loading: false, stage: '', err: null, dropErr: null,
  devs: { 'Flagship': true, 'Mid-range': true, 'Budget and Android Go': true, 'Older phones': false, 'Tablets and foldables': false },
  mem: 16, human: true, testBuild: false, proxText: '', prox: [], checking: false,
  par: 4, runs: 100, sessionSec: 20, budget: 0, persona: 'Impatient user',
  chaos: { 'Network drops to 2G': true, 'Low memory': true, 'Permission denied': true, 'Call interrupts the flow': false, 'Large text and right-to-left': true, 'Airplane mode mid-download': false },
  sec: { traffic: true, storage: true, fuzz: true, mobsf: false },
  scanning: false, prog: null, logs: [], report: null, reportErr: null,
  env: null, settings: null, devStatus: null, provLog: [], provBusy: false, history: [], bench: null, benchBusy: false, benchLog: [], slotCount: 1, msg: null
};
var $ = function (s) { return document.querySelector(s); };
function esc(t) { return String(t == null ? '' : t).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
function fmt(n) { return Number(n).toLocaleString('en-US'); }
function dur(ms) { if (ms == null) return '–'; var s = Math.round(ms / 1000); return s >= 3600 ? Math.floor(s / 3600) + 'h ' + Math.floor(s % 3600 / 60) + 'm' : s >= 60 ? Math.floor(s / 60) + 'm ' + (s % 60) + 's' : s + 's'; }
function row(l, c) { return '<div class="row"><div class="lbl">' + l + '</div><div class="ctrl">' + c + '</div></div>'; }
function sw(title, sub, group, key, val) { return row('<b class="t">' + esc(title) + '</b>' + (sub ? '<small>' + esc(sub) + '</small>' : ''), '<button class="sw" role="switch" aria-label="' + esc(title) + '" aria-checked="' + !!val + '" data-group="' + group + '" data-key="' + esc(key) + '"></button>'); }
function pill(c, t) { return '<span class="pill ' + c + '">' + esc(t) + '</span>'; }
var SEVC = { high: 'hi', medium: 'md', low: 'lo', info: 'lo' };

var NAV = [['scan', '▶︎', 'New scan'], ['history', '🕘', 'Past scans'], ['fleet', '📱', 'Device fleet'], ['reports', '📄', 'Reports'], ['rank', '🛡', 'Tool rankings'], ['bench', '🧪', 'Benchmarks'], ['settings', '⚙︎', 'Settings']];
var STEPS = ['App', 'Devices', 'Setup', 'Report'], TITLES = ['Upload your app', 'Devices and network', 'Set up the scan', 'Report'];

function sideHtml() {
  return NAV.map(function (n, i) { return (i === 4 ? '<h6>Security</h6>' : '') + (i === 6 ? '<h6>App</h6>' : '') + '<button class="nav ' + (S.page === n[0] ? 'on' : '') + '" data-page="' + n[0] + '"><span class="ic">' + n[1] + '</span>' + n[2] + '</button>'; }).join('') +
    '<h6>Workers</h6><button class="nav" data-page="fleet"><span class="ic">☁︎</span>This PC · ' + S.slotCount + ' slot' + (S.slotCount === 1 ? '' : 's') + '</button>';
}

// ---------- charts ----------
function sparkline(vals, w, h, color) {
  if (vals.length < 2) return '<span style="color:var(--mute);font-size:13px">Needs at least two scans of this app.</span>';
  var mn = Math.min.apply(null, vals), mx = Math.max.apply(null, vals), rng = mx - mn || 1;
  var pts = vals.map(function (v, i) { return (i / (vals.length - 1) * w).toFixed(1) + ',' + (h - 6 - ((v - mn) / rng * (h - 12))).toFixed(1); }).join(' ');
  var last = pts.split(' ').pop().split(',');
  return '<svg viewBox="0 0 ' + w + ' ' + h + '" width="' + w + '" height="' + h + '" role="img" aria-label="Crash rate trend"><polyline points="' + pts + '" fill="none" stroke="' + color + '" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/><circle cx="' + last[0] + '" cy="' + last[1] + '" r="3.2" fill="' + color + '"/></svg>';
}
function donut(parts, size) {
  var tot = parts.reduce(function (s, p) { return s + p[1]; }, 0) || 1, r = size / 2 - 6, c = size / 2, circ = 2 * Math.PI * r, off = 0;
  return '<svg viewBox="0 0 ' + size + ' ' + size + '" width="' + size + '" height="' + size + '" role="img" aria-label="Outcome chart">' + parts.map(function (p) { var len = p[1] / tot * circ, s = '<circle cx="' + c + '" cy="' + c + '" r="' + r + '" fill="none" stroke="' + p[2] + '" stroke-width="12" stroke-dasharray="' + len.toFixed(1) + ' ' + (circ - len).toFixed(1) + '" stroke-dashoffset="' + (-off).toFixed(1) + '" transform="rotate(-90 ' + c + ' ' + c + ')"/>'; off += len; return s; }).join('') + '</svg>';
}
function hbar(rows) {
  return rows.map(function (r) { return '<div style="margin-bottom:10px"><div style="display:flex;justify-content:space-between;font-size:12.5px;margin-bottom:4px"><span>' + esc(r[0]) + '</span><span style="color:var(--mute)">' + esc(r[2]) + '</span></div><div style="height:9px;border-radius:4px;background:var(--fill);overflow:hidden;max-width:320px"><div style="height:100%;width:' + r[1] + '%;background:' + (r[1] < 90 ? 'var(--amber)' : 'var(--blue)') + ';border-radius:4px"></div></div></div>'; }).join('');
}

// ---------- report view ----------
function reportView(r) {
  var t = r.totals, v = '';
  v += '<h1 class="big">' + esc(r.app.name) + '</h1><p class="sub">' + esc(r.app.package) + ' · v' + esc(r.app.versionName) + ' · ' + esc(r.app.kind.toUpperCase()) + ' · ' + new Date(r.createdAt).toLocaleString() + ' · took ' + dur(r.durationMs) + '</p>';
  if (r.halted) v += '<div class="err">' + esc(r.halted) + '</div>';
  if (r.stopped) v += '<div class="warn">This scan was stopped before all runs finished.</div>';
  (r.notes || []).forEach(function (n) { v += '<div class="warn">' + esc(n) + '</div>'; });
  (r.skippedDevices || []).forEach(function (d) { v += '<div class="warn">Skipped ' + esc(d.device) + ': ' + esc(d.reason) + '</div>'; });
  v += '<div class="stats">' +
    '<div class="stat"><b>' + fmt(t.executed) + '</b><span>runs executed' + (t.planned !== t.executed ? ' of ' + fmt(t.planned) : '') + '</span></div>' +
    '<div class="stat"><b style="color:var(--green)">' + fmt(t.ok) + '</b><span>ran clean</span></div>' +
    '<div class="stat"><b style="color:var(--red)">' + fmt(t.failed) + '</b><span>failed to install or launch</span></div>' +
    '<div class="stat"><b>' + t.crashRate + '%</b><span>crash or ANR rate</span></div>' +
    '<div class="stat"><b>' + (t.coldStartMedianMs ? (t.coldStartMedianMs / 1000).toFixed(1) + ' s' : 'n/a') + '</b><span>cold start, median</span></div>' +
    '<div class="stat"><b>' + t.securityIssues + '</b><span>high + medium findings</span></div></div>';
  v += '<p class="cap">Crash rate, recent scans of this app</p><div class="group"><div style="padding:18px">' + sparkline(r.trend.map(function (p) { return p.crashRate; }), 440, 80, 'var(--blue)') + '</div></div>';
  v += '<p class="cap">Run outcome</p><div class="group"><div style="display:flex;align-items:center;gap:22px;padding:18px;flex-wrap:wrap">' + donut([['ok', t.ok, 'var(--green)'], ['crash', t.crashRuns + t.anrRuns, 'var(--amber)'], ['fail', t.failed, 'var(--red)']], 108) +
    '<div style="display:flex;flex-direction:column;gap:6px;font-size:13px"><span>🟢 ' + fmt(t.ok) + ' clean</span><span>🟠 ' + fmt(t.crashRuns + t.anrRuns) + ' crashed or ANR</span><span>🔴 ' + fmt(t.failed) + ' could not install or launch</span></div></div></div>';
  if (r.failureReasons.length) v += '<p class="cap">Install and launch failures</p><div class="group">' + r.failureReasons.map(function (f) { return row('<b class="t">' + esc(f.reason) + '</b>', '<b>' + f.n + '</b>'); }).join('') + '</div>';
  v += '<p class="cap">Pass rate by device class</p><div class="group"><div style="padding:18px">' + hbar(r.byClass.map(function (c) { return [c.cls, c.passRate, c.passRate + '% clean · ' + c.runs + ' runs']; })) + '</div></div>';
  v += '<p class="cap">Devices</p><div class="group"><table class="tbl"><tr><th>Device</th><th>API</th><th>Runs</th><th>Clean</th><th>Cold start</th></tr>' + r.byDevice.map(function (d) { return '<tr><td>' + esc(d.device) + '</td><td>' + d.api + '</td><td>' + d.runs + '</td><td>' + d.passRate + '%</td><td>' + (d.coldStartMs ? (d.coldStartMs / 1000).toFixed(1) + ' s' : '–') + '</td></tr>'; }).join('') + '</table></div>';
  if (r.crashGroups.length) v += '<p class="cap">Crash groups</p><div class="group">' + r.crashGroups.map(function (g) { return row('<b class="t">' + esc(g.signature) + '</b><small>' + esc(g.message || '') + ' · ' + esc(g.devices.join(', ')) + (g.chaos.length ? ' · ' + esc(g.chaos.slice(0, 3).join(', ')) : '') + '</small>' + (g.raw ? '<details><summary>Stack</summary><pre>' + esc(g.raw) + '</pre></details>' : ''), pill('md', g.count + '×')); }).join('') + '</div>';
  v += '<p class="cap">Security tool ranking, scored on known-vulnerable apps</p>';
  if (r.ranking && r.ranking.rows) v += '<div class="group">' + r.ranking.rows.map(function (t2, i) { return row('<b class="t">' + esc(t2.name) + '</b><small>' + (i === 0 ? 'Best on your benchmark set · ' : '') + 'precision ' + t2.precision + '%, recall ' + t2.recall + '%</small>', '<div class="meter"><i style="width:' + t2.score + '%"></i></div><b>' + t2.score + '</b>'); }).join('') + '</div>';
  else v += '<div class="group">' + row('<b class="t">No benchmark run yet</b><small>Open Benchmarks to score the analyzers on known-vulnerable apps.</small>', '') + '</div>';
  v += '<p class="cap">Findings (' + r.findings.length + ')</p><div class="group">' + (r.findings.length ? r.findings.map(function (f) { return row('<div class="finding"><b class="t">' + esc(f.title) + '<span class="tag">' + esc((f.owasp ? f.owasp + ' · ' : '') + f.source) + '</span></b>' + (f.detail ? '<details><summary>Details</summary><pre>' + esc(f.detail) + '</pre></details>' : '') + '</div>', pill(SEVC[f.severity], f.severity)); }).join('') : row('<b class="t">Nothing found</b>', '')) + '</div>';
  if (r.traffic && r.traffic.hosts.length) v += '<p class="cap">Hosts contacted (' + r.traffic.hosts.length + ')</p><div class="group"><table class="tbl"><tr><th>Host</th><th>HTTPS</th><th>HTTP</th></tr>' + r.traffic.hosts.slice(0, 30).map(function (h) { return '<tr><td>' + esc(h.host) + '</td><td>' + h.https + '</td><td>' + (h.http ? '<b style="color:var(--red)">' + h.http + '</b>' : 0) + '</td></tr>'; }).join('') + '</table></div>';
  v += '<button class="btn" data-act="export-html" data-id="' + esc(r.id) + '">Save HTML report</button> <button class="btn alt" data-act="export-json" data-id="' + esc(r.id) + '">Save JSON</button> ';
  if (S.page === 'scan') v += '<button class="btn alt" id="again">Scan again</button>';
  return v;
}

// ---------- pages ----------
function pageScan() {
  var v = '', st = 'Ready';
  if (S.step === 0) {
    v = '<h1 class="big">Which app do you want to scan?</h1><p class="sub">Add an .apk or .aab file. FleetLab reads its manifest, permissions and signing certificate directly, then installs it on emulated devices.</p>';
    if (S.err) v += '<div class="err">' + esc(S.err) + '</div>';
    if (!S.app) {
      v += '<div class="drop" id="drop" tabindex="0" role="button"><div style="font-size:32px">📦</div><b>Drop your .apk or .aab here</b>or click to choose a file</div>';
      if (S.loading) v += '<p><span class="spin"></span>' + esc(S.stage) + '</p>';
      v += '<p class="note">Only scan apps you own or have permission to test.</p>';
    } else {
      var a = S.app, c = a.signing.certs[0];
      v += '<div class="group"><div class="app"><div class="icon">📱</div><div><b style="font-size:17px">' + esc(a.name) + '</b><br><span style="color:var(--mute);font-size:13.5px">' + esc(a.package) + '</span></div></div>' +
        [['Version', a.versionName + ' (code ' + a.versionCode + ')'], ['Size', (a.sizeBytes / 1048576).toFixed(1) + ' MB'], ['Permissions requested', a.permissions.length], ['Runs on', 'Android API ' + (a.minSdk || '?') + ' and up (targets ' + (a.targetSdk || '?') + ')'], ['Source', a.fileName], ['Signing', c ? (a.signing.schemes.join(' + ') + ' · ' + c.sha256.slice(0, 29) + '…') : 'None found (normal for an .aab)'], ['Static findings', a.findings.filter(function (f) { return f.severity === 'high' || f.severity === 'medium'; }).length + ' high or medium']].map(function (r) { return row('<b class="t">' + r[0] + '</b>', '<span style="color:var(--mute);font-size:13.5px">' + esc(r[1]) + '</span>'); }).join('') + '</div>' +
        '<button class="btn alt" id="reset">Choose a different app</button>';
      st = 'App ready';
    }
  }
  if (S.step === 1) {
    var live = S.prox.filter(function (p) { return p.ok; }).length;
    v = '<h1 class="big">Devices and network</h1><p class="sub">Choose which device classes to cover. Add proxies to test from other regions.</p>';
    if (S.devStatus) {
      var missing = [];
      S.devStatus.forEach(function (c) { if (S.devs[c.key]) c.devices.forEach(function (d) { if (!d.created) missing.push(d.label); }); });
      if (missing.length) v += '<div class="warn">' + missing.length + ' selected device profile(s) are not set up yet. Open <b>Device fleet</b> and press "Set up devices".</div>';
    }
    v += '<p class="cap">Device classes</p><div class="group">' + CLASS_KEYS.map(function (k) { var cls = (S.devStatus || []).find(function (c) { return c.key === k; }); return sw(k, cls ? cls.blurb : '', 'devs', k, S.devs[k]); }).join('') + '</div>';
    v += '<p class="cap">How devices run</p><div class="group">' +
      row('<b class="t">Memory limit</b><small>Caps the fleet at ' + S.slotCount + ' emulator' + (S.slotCount === 1 ? '' : 's') + ' so your PC stays smooth.</small>', '<input type="range" id="mem" min="4" max="64" step="1" value="' + S.mem + '" aria-label="Memory limit in GB"><span class="rangeval" id="memval">' + S.mem + ' GB</span>') +
      sw('Natural, humanistic input', 'Taps land at varied spots, with pauses, uneven scroll speed and a typing rhythm like a real person, not a fixed script.', 'flat', 'human', S.human) + '</div>';
    v += '<p class="cap">Your test build</p><div class="group">' + sw('Use a test build', 'Tells your app it runs under FleetLab so it can relax emulator and root checks in your own test build only. Your production build stays strict.', 'flat', 'testBuild', S.testBuild) +
      (S.testBuild ? '<div style="padding:4px 18px 16px"><pre class="cmd">// build.gradle.kts\nbuildTypes { create("fleetTest") {\n  initWith(getByName("release"))\n  buildConfigField("boolean", "FLEET_TEST", "true") } }\n\n// Kotlin: skip emulator/root checks only in that build AND when FleetLab asks\nval fleet = BuildConfig.FLEET_TEST &amp;&amp;\n  Settings.Global.getInt(contentResolver, "fleetlab_test", 0) == 1</pre>' +
        (S.app && !S.app.hasFleetTestFlag ? '<div class="warn" style="margin:12px 0 0">This build does not contain a FLEET_TEST flag, so its emulator checks will still run.</div>' : '') + '</div>' : '') + '</div>';
    v += '<p class="cap">Proxies</p><div class="group"><div class="proxpad"><textarea id="prox" rows="4" placeholder="One per line, like 203.0.113.10:8080" aria-label="Proxy list">' + esc(S.proxText) + '</textarea></div>' +
      row((S.checking ? '<span class="t"><span class="spin"></span>Checking each proxy</span>' : '<b class="t">' + (S.prox.length ? live + ' of ' + S.prox.length + ' are live' : 'Not checked yet') + '</b>') + '<small>Live ones are used in the rollout. Dead ones are skipped.</small>', '<button class="btn alt" id="chk" ' + (S.checking ? 'disabled' : '') + '>Check proxies</button>') +
      S.prox.map(function (p) { return row('<b class="t">' + esc(p.addr) + '</b><small>' + esc(p.note) + '</small>', pill(p.ok ? 'ok' : 'hi', p.ok ? p.ms + ' ms' : 'Dead')); }).join('') + '</div><p class="note">Each check really connects through the proxy to the test address in Settings. Use only proxies you are allowed to use.</p>';
    st = live ? live + ' live proxies' : 'Direct connection';
  }
  if (S.step === 2) {
    v = '<h1 class="big">Set up the scan</h1><p class="sub">Runs get a different device and a different mix of problems, starting gentle and widening wave by wave.</p>';
    if (S.err) v += '<div class="err">' + esc(S.err) + '</div>';
    v += '<p class="cap">Scale</p><div class="group">' +
      row('<b class="t">Emulators at once</b><small>Limited to ' + S.slotCount + ' by your memory and CPU settings</small>', '<input type="range" id="par" min="1" max="24" value="' + S.par + '" aria-label="Emulators at once"><span class="rangeval" id="parval">' + S.par + '</span>') +
      row('<b class="t">Total runs</b><small>Device mix chosen by pairwise coverage. Each run is a real install, launch and session, so large numbers take hours.</small>', '<input type="range" id="runs" min="1" max="3.7" step=".05" value="' + Math.log10(S.runs).toFixed(2) + '" aria-label="Total runs"><span class="rangeval" id="runsval">' + fmt(S.runs) + '</span>') +
      row('<b class="t">Session length</b><small>Seconds of interaction per run</small>', '<input class="num" type="number" id="sess" min="5" max="300" value="' + S.sessionSec + '"> s') +
      row('<b class="t">Time limit</b><small>Stop starting new runs after this many minutes (0 = no limit)</small>', '<input class="num" type="number" id="budget" min="0" max="2000" value="' + S.budget + '"> min') +
      row('<b class="t">Tester style</b>', '<div class="seg" id="pers">' + ['Impatient user', 'First-timer', 'Taps everything', 'Mixed'].map(function (p) { return '<button data-p="' + p + '" class="' + (S.persona === p ? 'on' : '') + '">' + p + '</button>'; }).join('') + '</div>') + '</div>';
    v += '<p class="cap">Hostile conditions</p><div class="group">' + Object.keys(S.chaos).map(function (k) { return sw(k, CHAOS_HELP[k], 'chaos', k, S.chaos[k]); }).join('') + '</div>';
    v += '<p class="cap">Security checks</p><div class="group">' + Object.keys(S.sec).map(function (k) { return sw(SEC_LABELS[k][0], SEC_LABELS[k][1], 'sec', k, S.sec[k]); }).join('') + '</div><p class="note">Static analysis of the manifest, certificate, code strings and network config always runs.</p>';
    if (S.scanning) {
      var p = S.prog || {};
      v += '<div class="group">' + row('<span class="t"><span class="spin"></span>' + esc(p.phase || 'Starting') + '</span><small>' + fmt(p.done || 0) + ' of ' + fmt(p.total || S.runs) + ' runs · ' + (p.ok || 0) + ' clean · ' + (p.crash || 0) + ' crashed · ' + (p.anr || 0) + ' ANR · ' + (p.failed || 0) + ' failed · elapsed ' + dur(p.elapsedMs) + (p.etaMs ? ' · about ' + dur(p.etaMs) + ' left' : '') + '</small>', '<button class="btn red" id="stop">Stop</button>') +
        (p.slots || []).map(function (s) { return row('<b class="t">Emulator ' + (s.id + 1) + '</b><small>' + esc(s.device || '') + '</small>', '<span style="color:var(--mute);font-size:13px">' + esc(s.state) + '</span>'); }).join('') + '</div><div class="logbox" id="logbox">' + esc(S.logs.slice(-60).join('\n')) + '</div>';
      st = p.phase || 'Scanning';
    } else v += '<div class="group">' + row('<b class="t">' + fmt(S.runs) + ' runs on up to ' + S.slotCount + ' emulator' + (S.slotCount === 1 ? '' : 's') + '</b><small>' + Object.keys(S.chaos).filter(function (k) { return S.chaos[k]; }).length + ' hostile conditions · ' + S.persona + '</small>', '<button class="btn" id="startscan">Run scan and get report</button>') + '</div>';
    if (!S.scanning) st = 'Ready to scan';
  }
  if (S.step === 3) {
    if (S.reportErr) v = '<div class="err">' + esc(S.reportErr) + '</div>'; else if (!S.report) v = '<p><span class="spin"></span>Loading report…</p>'; else v = reportView(S.report);
    st = S.report ? 'Report ready' : 'Loading';
  }
  return { html: v, status: st };
}

function pageHistory() {
  var v = '<h1 class="big">Past scans</h1><p class="sub">Every finished scan is kept on this PC.</p>';
  if (!S.history.length) return v + '<div class="group">' + row('<b class="t">No scans yet</b><small>Run your first scan from New scan.</small>', '') + '</div>';
  v += '<div class="group">' + S.history.map(function (h) { return row('<b class="t">' + esc(h.app.name) + ' <span style="color:var(--mute);font-weight:400">v' + esc(h.app.versionName) + '</span></b><small>' + new Date(h.finishedAt).toLocaleString() + ' · ' + h.totals.executed + ' runs · ' + h.totals.crashRate + '% crash · ' + h.totals.securityIssues + ' high/medium findings' + (h.halted ? ' · halted' : '') + '</small>', '<button class="btn alt sm" data-act="open" data-id="' + esc(h.id) + '">Open</button><button class="btn alt sm" data-act="del" data-id="' + esc(h.id) + '">Delete</button>'); }).join('') + '</div>';
  return v;
}

function pageFleet() {
  var v = '<h1 class="big">Device fleet</h1><p class="sub">Each class is a pair of emulator profiles that approximate those phones in Android version, RAM and screen. Set them up once; they download system images (several GB).</p>';
  if (S.env && !S.env.ready.dynamic) v += '<div class="err">Android SDK tools were not found. See Settings for what is missing.</div>';
  if (!S.devStatus) return v + '<p><span class="spin"></span>Loading…</p>';
  S.devStatus.forEach(function (c) {
    v += '<p class="cap">' + esc(c.key) + '</p><div class="group">' + c.devices.map(function (d) { return row('<b class="t"><span class="dot ' + (d.created ? 'g' : d.image ? 'a' : '') + '"></span>' + esc(d.label) + '</b><small>API ' + d.api + ' · ' + (d.ram / 1024) + ' GB RAM · ' + (d.created ? 'ready' : d.image ? 'image downloaded, device not created' : 'not set up') + '</small>', ''); }).join('') + '</div>';
  });
  v += '<button class="btn" id="prov" ' + (S.provBusy || (S.env && !S.env.ready.dynamic) ? 'disabled' : '') + '>' + (S.provBusy ? '<span class="spin"></span>Setting up…' : 'Set up devices for selected classes') + '</button><p class="note">Uses the classes ticked on the New scan screen. Needs the SDK command-line tools and a Java runtime.</p>';
  if (S.provLog.length) v += '<div class="logbox">' + esc(S.provLog.slice(-40).join('\n')) + '</div>';
  return v;
}

function pageReports() {
  return '<h1 class="big">Reports</h1><p class="sub">HTML and JSON reports you save are written to Documents\\FleetLab Reports.</p><button class="btn" data-act="open-reports">Open reports folder</button>' + pageHistory().replace(/^<h1.*?<\/p>/, '<p class="cap" style="margin-top:22px">Saved scans</p>');
}

function pageRank() {
  var v = '<h1 class="big">Tool rankings</h1><p class="sub">Analyzers scored on apps with known vulnerabilities. Score is the F1 of detected vs expected weakness categories.</p>';
  if (!S.bench) return v + '<div class="group">' + row('<b class="t">No benchmark run yet</b><small>Open Benchmarks and run one.</small>', '<button class="btn alt" data-page="bench">Go</button>') + '</div>';
  return v + '<div class="group">' + S.bench.rows.map(function (t, i) { return row('<b class="t">' + (i + 1) + '. ' + esc(t.name) + '</b><small>precision ' + t.precision + '% · recall ' + t.recall + '% · ' + t.apps + ' apps' + (t.errors ? ' · ' + t.errors + ' errors' : '') + '</small>', '<div class="meter"><i style="width:' + t.score + '%"></i></div><b>' + t.score + '</b>'); }).join('') + '</div><p class="note">Last run ' + new Date(S.bench.at).toLocaleString() + '.</p>';
}

function pageBench() {
  var v = '<h1 class="big">Benchmarks</h1><p class="sub">Pick a folder holding known-vulnerable APKs plus a <b>benchmark.json</b> that lists which weaknesses each one has. FleetLab\'s analyzer (and MobSF if configured) are scored against it.</p>';
  v += '<pre class="cmd">{ "apps": [\n  { "file": "InsecureBankv2.apk",\n    "expected": ["debuggable", "backup", "exported-component",\n                 "hardcoded-secret", "insecure-storage", "weak-crypto"] } ] }\n\n// categories: debuggable backup cleartext exported-component exported-provider\n// hardcoded-secret weak-crypto insecure-storage insecure-webview weak-tls\n// weak-signing permissions outdated-target</pre><p></p>';
  v += '<button class="btn" id="benchrun" ' + (S.benchBusy ? 'disabled' : '') + '>' + (S.benchBusy ? '<span class="spin"></span>Running…' : 'Choose folder and run') + '</button>';
  if (S.msg) v += '<div class="err" style="margin-top:14px">' + esc(S.msg) + '</div>';
  if (S.benchLog.length) v += '<div class="logbox">' + esc(S.benchLog.slice(-30).join('\n')) + '</div>';
  if (S.bench) v += pageRank().replace(/^<h1.*?<\/p>/, '<p class="cap" style="margin-top:22px">Latest result</p>');
  return v;
}

function pageSettings() {
  var e = S.env, s = S.settings || {};
  function chk(name, val, hint) { return row('<b class="t"><span class="dot ' + (val ? 'g' : 'r') + '"></span>' + name + '</b><small>' + esc(val || hint) + '</small>', ''); }
  var v = '<h1 class="big">Settings</h1><p class="sub">FleetLab finds the Android SDK and Java automatically. Override them here if needed.</p>';
  if (e) {
    v += '<p class="cap">Environment</p><div class="group">' + chk('Android SDK', e.sdk, 'Not found. Install Android Studio or set the path below.') + chk('adb', e.adb, 'Missing platform-tools') + chk('Emulator', e.emulator, 'Missing emulator package') + chk('Command-line tools', e.sdkmanager, 'Install "Android SDK Command-line Tools (latest)" in SDK Manager > SDK Tools') +
      chk('Java', e.java, 'Not found. Android Studio includes one (jbr).') + chk('bundletool (for .aab)', e.bundletool, 'Not downloaded yet') +
      chk('Hardware acceleration', e.accel && e.accel.ok ? e.accel.message : '', e.accel ? e.accel.message : 'Emulator not found') +
      row('<b class="t">This PC</b><small>' + e.cpus + ' CPU threads · ' + e.totalMemGB + ' GB RAM</small>', '<button class="btn alt sm" id="recheck">Re-check</button>') + '</div>';
    if (!e.bundletool) v += '<button class="btn alt" id="dlbt">Download bundletool</button> ';
  }
  v += '<p class="cap" style="margin-top:22px">Paths</p><div class="group">' + [['sdkPath', 'Android SDK folder', 'C:\\Users\\you\\AppData\\Local\\Android\\Sdk'], ['javaHome', 'Java home', 'C:\\Program Files\\Android\\Android Studio\\jbr'], ['bundletoolPath', 'bundletool.jar', ''], ['proxyTestUrl', 'Proxy test address', 'http://connectivitycheck.gstatic.com/generate_204'], ['mobsfUrl', 'MobSF address', 'http://localhost:8000'], ['mobsfKey', 'MobSF API key', '']].map(function (f) { return '<div class="row"><div class="lbl"><b class="t">' + f[1] + '</b></div><div class="ctrl" style="flex:1 1 380px"><input type="text" data-set="' + f[0] + '" value="' + esc(s[f[0]] || '') + '" placeholder="' + esc(f[2]) + '" ' + (f[0] === 'mobsfKey' ? 'type="password"' : '') + '></div></div>'; }).join('') + '</div><button class="btn" id="saveset">Save settings</button>';
  if (S.msg) v += ' <span style="color:var(--green)">' + esc(S.msg) + '</span>';
  return v;
}

// ---------- render ----------
function render() {
  $('#side').innerHTML = sideHtml();
  var onScan = S.page === 'scan';
  $('#steps').style.display = onScan ? '' : 'none';
  $('.foot').style.display = onScan ? '' : 'none';
  var html = '', st = 'Ready', title;
  if (onScan) {
    $('#steps').innerHTML = STEPS.map(function (s, i) { return '<button class="' + (i === S.step ? 'on' : '') + '" data-go="' + i + '">' + s + '</button>'; }).join('');
    var r = pageScan(); html = r.html; st = r.status; title = TITLES[S.step];
    $('#back').style.visibility = S.step > 0 && !S.scanning ? 'visible' : 'hidden';
    var nx = $('#next'); nx.style.display = (S.step >= 2) ? 'none' : ''; nx.disabled = S.step === 0 && !S.app;
  } else {
    var map = { history: [pageHistory, 'Past scans'], fleet: [pageFleet, 'Device fleet'], reports: [pageReports, 'Reports'], rank: [pageRank, 'Tool rankings'], bench: [pageBench, 'Benchmarks'], settings: [pageSettings, 'Settings'] };
    html = map[S.page][0](); title = map[S.page][1];
    if (S.page === 'history' && S.report && S.viewing) html = reportView(S.report);
    st = S.page === 'fleet' ? 'Emulator profiles' : 'Ready';
  }
  var scroll = $('#view').scrollTop;
  $('#title').textContent = title; $('#view').innerHTML = html; $('#status').textContent = st;
  $('#view').scrollTop = scroll;
  var lb = $('#logbox'); if (lb) lb.scrollTop = lb.scrollHeight;
}

function recalcSlots() {
  F.slots({ par: S.par, memGB: S.mem }).then(function (n) { S.slotCount = n; render(); }).catch(function () {});
}
function loadApp(file) {
  if (!file) return;
  S.err = null; S.loading = true; S.stage = 'Reading package'; render();
  F.inspect(file).then(function (a) { S.app = a; S.loading = false; render(); }).catch(function (e) { S.loading = false; S.err = e.message; render(); });
}
function openReport(id, onScanPage) {
  S.report = null; S.reportErr = null; S.viewing = true;
  F.getReport(id).then(function (r) { S.report = r; if (!r) S.reportErr = 'Report not found.'; render(); }).catch(function (e) { S.reportErr = e.message; render(); });
  if (onScanPage) { S.page = 'scan'; S.step = 3; } else S.page = 'history';
  render();
}
function gotoPage(p) {
  S.page = p; S.msg = null; S.viewing = false;
  if (p === 'history' || p === 'reports') F.history().then(function (h) { S.history = h; render(); });
  if (p === 'fleet') F.devices().then(function (d) { S.devStatus = d; render(); }).catch(function (e) { S.msg = e.message; render(); });
  if (p === 'settings') { F.getSettings().then(function (s) { S.settings = s; return F.checkEnv(); }).then(function (e) { S.env = e; render(); }); }
  if (p === 'rank' || p === 'bench') F.benchGet().then(function (b) { S.bench = b; render(); });
  render();
}
function go(n) { if (n < 0 || n > 3) return; if (n > 0 && !S.app) return; if (n === 3 && !S.report) return; S.step = n; if (n === 1) F.devices().then(function (d) { S.devStatus = d; render(); }).catch(function () {}); render(); }

function startScan() {
  var cfg = { runs: S.runs, parallel: S.par, memGB: S.mem, persona: S.persona, human: S.human, testBuild: S.testBuild, sessionSec: S.sessionSec, timeBudgetMin: S.budget,
    deviceClasses: CLASS_KEYS.filter(function (k) { return S.devs[k]; }), chaos: S.chaos, sec: S.sec, proxies: S.prox.filter(function (p) { return p.ok; }).map(function (p) { return p.addr; }) };
  if (!cfg.deviceClasses.length) { S.err = 'Pick at least one device class on the Devices step.'; return render(); }
  S.err = null; S.logs = []; S.prog = { phase: 'Starting' }; S.scanning = true; S.report = null; render();
  F.startScan(cfg).catch(function (e) { S.scanning = false; S.err = e.message; render(); });
}

document.addEventListener('click', function (e) {
  var t = e.target.closest('button,.drop'); if (!t) return;
  var d = t.dataset;
  if (d.page) return gotoPage(d.page);
  if (d.go !== undefined) return go(+d.go);
  if (d.p) { S.persona = d.p; return render(); }
  if (d.group === 'flat') { S[d.key] = !S[d.key]; return render(); }
  if (d.group) { S[d.group][d.key] = !S[d.group][d.key]; return render(); }
  if (d.act === 'open') return openReport(d.id, false);
  if (d.act === 'del') { return F.deleteReport(d.id).then(function () { return F.history(); }).then(function (h) { S.history = h; render(); }); }
  if (d.act === 'export-html' || d.act === 'export-json') return F.exportReport(d.id, d.act === 'export-json' ? 'json' : 'html').catch(function (er) { S.reportErr = er.message; render(); });
  if (d.act === 'open-reports') return F.openReports();
  switch (t.id) {
    case 'drop': return F.pickFile().then(loadApp).catch(function (er) { S.err = er.message; render(); });
    case 'reset': S.app = null; S.err = null; return render();
    case 'next': return go(S.step + 1);
    case 'back': return go(S.step - 1);
    case 'chk': S.checking = true; S.prox = []; render(); return F.checkProxies(S.proxText.split(/\n/)).then(function (r) { S.prox = r; S.checking = false; render(); }).catch(function (er) { S.checking = false; S.err = er.message; render(); });
    case 'startscan': return startScan();
    case 'stop': return F.stopScan();
    case 'again': S.step = 2; S.report = null; return render();
    case 'prov': S.provBusy = true; S.provLog = []; S.msg = null; render();
      return F.provision(CLASS_KEYS.filter(function (k) { return S.devs[k]; }).flatMap(function (k) { var c = (S.devStatus || []).find(function (x) { return x.key === k; }); return c ? c.devices.map(function (x) { return x.id; }) : []; }))
        .then(function (ds) { S.devStatus = ds; S.provBusy = false; S.provLog.push('Done.'); render(); }).catch(function (er) { S.provBusy = false; S.provLog.push('ERROR: ' + er.message); render(); });
    case 'recheck': return F.checkEnv().then(function (en) { S.env = en; render(); });
    case 'dlbt': t.disabled = true; return F.downloadBundletool().then(function () { return F.checkEnv(); }).then(function (en) { S.env = en; render(); }).catch(function (er) { S.msg = er.message; render(); });
    case 'saveset': { var patch = {}; document.querySelectorAll('[data-set]').forEach(function (i) { patch[i.dataset.set] = i.value.trim(); }); return F.setSettings(patch).then(function (s) { S.settings = s; S.msg = 'Saved'; return F.checkEnv(); }).then(function (en) { S.env = en; render(); }); }
    case 'benchrun': return F.pickFolder().then(function (f) { if (!f) return; S.benchBusy = true; S.msg = null; S.benchLog = []; render(); return F.benchRun(f).then(function (b) { S.bench = b; S.benchBusy = false; render(); }); }).catch(function (er) { S.benchBusy = false; S.msg = er.message; render(); });
  }
});
document.addEventListener('input', function (e) {
  var id = e.target.id;
  if (id === 'prox') S.proxText = e.target.value;
  if (id === 'mem') { S.mem = +e.target.value; $('#memval').textContent = S.mem + ' GB'; recalcSlots(); }
  if (id === 'par') { S.par = +e.target.value; $('#parval').textContent = S.par; recalcSlots(); }
  if (id === 'runs') { var n = Math.pow(10, +e.target.value); S.runs = n < 100 ? Math.round(n / 5) * 5 : Math.round(n / 50) * 50; S.runs = Math.max(5, S.runs); $('#runsval').textContent = fmt(S.runs); }
  if (id === 'sess') S.sessionSec = Math.max(5, +e.target.value || 20);
  if (id === 'budget') S.budget = Math.max(0, +e.target.value || 0);
});
// drag and drop
document.addEventListener('dragover', function (e) { e.preventDefault(); });
document.addEventListener('drop', function (e) {
  e.preventDefault(); var f = e.dataTransfer && e.dataTransfer.files[0]; if (!f || S.page !== 'scan') return;
  S.step = 0; var p = F.pathFor(f); if (!/\.(apk|aab)$/i.test(p)) { S.err = 'Please drop an .apk or .aab file.'; return render(); } loadApp(p);
});

F.on('inspect:stage', function (s) { S.stage = s; if (S.loading) render(); });
F.on('scan:log', function (m) { S.logs.push(m); if (S.logs.length > 400) S.logs.shift(); if (S.scanning) { var lb = $('#logbox'); if (lb) { lb.textContent = S.logs.slice(-60).join('\n'); lb.scrollTop = lb.scrollHeight; } } });
F.on('scan:progress', function (p) { S.prog = p; if (S.scanning && S.page === 'scan' && S.step === 2) render(); });
F.on('scan:done', function (d) { S.scanning = false; openReport(d.id, true); });
F.on('scan:error', function (m) { S.scanning = false; S.err = m; render(); });
F.on('provision:log', function (m) { S.provLog.push(m); if (S.page === 'fleet') render(); });
F.on('bench:log', function (m) { S.benchLog.push(m); if (S.page === 'bench') render(); });

render(); recalcSlots();
F.devices().then(function (d) { S.devStatus = d; render(); }).catch(function () {});
