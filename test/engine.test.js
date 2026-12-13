'use strict';
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const { pairwise, planRuns } = require('../src/main/lib/pairwise');
const { parseLogcat, parseInstallFailure, parseStartTime } = require('../src/main/lib/logcat');
const { parseNodes } = require('../src/main/lib/driver');
const { LoggingProxy, checkProxy, parseAddr } = require('../src/main/lib/proxy');
const { parseProtoXml } = require('../src/main/lib/pbxml');
const { effectiveSlots } = require('../src/main/lib/devices');
const { toFindings } = require('../src/main/lib/mobsf');
const { mobsfCategories } = require('../src/main/lib/bench');
const { scanText } = require('../src/main/lib/dynamic');
const rules = require('../src/main/lib/rules');
const report = require('../src/main/lib/report');

test('pairwise covers every value pair', () => {
  const f = [{ name: 'a', values: [1, 2, 3, 4, 5] }, { name: 'b', values: ['x', 'y', 'z'] }, { name: 'c', values: [true, false] }, { name: 'd', values: [true, false] }];
  const cases = pairwise(f);
  assert.ok(cases.length < 5 * 3 * 2 * 2, 'fewer cases than full product');
  for (let i = 0; i < f.length; i++) for (let j = i + 1; j < f.length; j++)
    for (const x of f[i].values) for (const y of f[j].values)
      assert.ok(cases.some((c) => c[f[i].name] === x && c[f[j].name] === y), `missing ${f[i].name}=${x} ${f[j].name}=${y}`);
});

test('planRuns returns requested count and widens gradually', () => {
  const plan = planRuns({ devices: ['d1', 'd2', 'd3'], chaosKeys: ['A', 'B', 'C'], personas: ['p'], proxies: null, total: 60 });
  assert.strictEqual(plan.length, 60);
  const counts = plan.map((p) => p.chaos.length);
  for (let i = 1; i < counts.length; i++) assert.ok(counts[i] >= counts[i - 1]);
});

test('logcat: java crash, ANR, native crash', () => {
  const log = [
    '12-01 10:00:00.100  1234  1234 E AndroidRuntime: FATAL EXCEPTION: main',
    '12-01 10:00:00.100  1234  1234 E AndroidRuntime: Process: com.acme.shop, PID: 1234',
    '12-01 10:00:00.100  1234  1234 E AndroidRuntime: java.lang.NullPointerException: Attempt to invoke virtual method',
    '12-01 10:00:00.100  1234  1234 E AndroidRuntime: \tat com.acme.shop.Cart.total(Cart.java:42)',
    '12-01 10:00:00.100  1234  1234 E AndroidRuntime: \tat android.os.Handler.dispatchMessage(Handler.java:106)',
    '12-01 10:00:05.000   500   520 E ActivityManager: ANR in com.acme.shop (com.acme.shop/.Main)',
    '12-01 10:00:05.000   500   520 E ActivityManager: Reason: Input dispatching timed out',
    '12-01 10:00:09.000  9999  9999 F libc    : Fatal signal 11 (SIGSEGV), code 1 >>> com.acme.shop <<<',
    '12-01 10:00:10.000  1234  1234 E AndroidRuntime: FATAL EXCEPTION: main',
    '12-01 10:00:10.000  1234  1234 E AndroidRuntime: Process: com.other.app, PID: 7',
    '12-01 10:00:10.000  1234  1234 E AndroidRuntime: java.lang.IllegalStateException: nope',
  ].join('\n');
  const ev = parseLogcat(log, 'com.acme.shop');
  assert.deepStrictEqual(ev.map((e) => e.type), ['crash', 'anr', 'native']);
  assert.match(ev[0].signature, /NullPointerException @ at com\.acme\.shop\.Cart\.total/);
});

test('install failure and start time parsing', () => {
  assert.strictEqual(parseInstallFailure('Performing Streamed Install\nSuccess'), null);
  assert.strictEqual(parseInstallFailure('adb: failed to install x.apk: Failure [INSTALL_FAILED_NO_MATCHING_ABIS: Failed to extract native libraries, res=-113]'), 'INSTALL_FAILED_NO_MATCHING_ABIS');
  assert.strictEqual(parseStartTime('Status: ok\nTotalTime: 523\nWaitTime: 530').ms, 523);
  assert.ok(parseStartTime('Error type 3\nError: Activity class {x/y} does not exist.').error);
});

test('uiautomator parsing', () => {
  const n = parseNodes('<hierarchy><node text="Login" resource-id="a:id/b" class="android.widget.Button" package="com.x" clickable="true" enabled="true" bounds="[10,20][110,60]" /></hierarchy>');
  assert.strictEqual(n.length, 1); assert.strictEqual(n[0].w, 100); assert.strictEqual(n[0].h, 40); assert.ok(n[0].clickable);
});

test('logging proxy records plain HTTP and CONNECT, and checkProxy works', async () => {
  const origin = http.createServer((req, res) => { res.end('hello'); });
  await new Promise((r) => origin.listen(0, '127.0.0.1', r));
  const op = origin.address().port;
  const proxy = new LoggingProxy(); const pp = await proxy.start(0);
  proxy.setRun(7);
  const body = await new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port: pp, path: `http://127.0.0.1:${op}/login?token=abcdef123456` }, (res) => { let b = ''; res.on('data', (d) => b += d); res.on('end', () => resolve(b)); }).on('error', reject);
  });
  assert.strictEqual(body, 'hello');
  assert.strictEqual(proxy.events[0].kind, 'http'); assert.strictEqual(proxy.events[0].run, 7); assert.ok(proxy.events[0].sensitive);
  const ok = await checkProxy(`127.0.0.1:${pp}`, `http://127.0.0.1:${op}/`);
  assert.ok(ok.ok, ok.note);
  const bad = await checkProxy('127.0.0.1:1', 'http://127.0.0.1/', 1500);
  assert.ok(!bad.ok);
  assert.ok(!(await checkProxy('not a proxy', 'http://x/')).ok);
  assert.deepStrictEqual(parseAddr('u:p@1.2.3.4:8080'), { auth: 'u:p', host: '1.2.3.4', port: 8080 });
  await proxy.stop(); origin.close();
});

test('proxy chaining through an upstream proxy', async () => {
  const origin = http.createServer((req, res) => res.end('via-upstream')); await new Promise((r) => origin.listen(0, '127.0.0.1', r));
  const upstream = new LoggingProxy(); const up = await upstream.start(0);
  const front = new LoggingProxy(); const fp = await front.start(0); front.setUpstream(`127.0.0.1:${up}`);
  const body = await new Promise((resolve, reject) => http.get({ host: '127.0.0.1', port: fp, path: `http://127.0.0.1:${origin.address().port}/x` }, (res) => { let b = ''; res.on('data', (d) => b += d); res.on('end', () => resolve(b)); }).on('error', reject));
  assert.strictEqual(body, 'via-upstream'); assert.strictEqual(upstream.events.length, 1);
  await front.stop(); await upstream.stop(); origin.close();
});

test('proto xml (aab manifest) decoding', () => {
  const varint = (n) => { const o = []; while (n > 127) { o.push((n & 127) | 128); n >>>= 7; } o.push(n); return Buffer.from(o); };
  const ld = (field, buf) => Buffer.concat([varint(field << 3 | 2), varint(buf.length), buf]);
  const attr = (name, value) => ld(4, Buffer.concat([ld(2, Buffer.from(name)), ld(3, Buffer.from(value))]));
  const el = (name, attrs, children) => ld(1, Buffer.concat([ld(3, Buffer.from(name)), ...attrs.map(([k, v]) => attr(k, v)), ...children.map((c) => ld(5, c))]));
  const xml = el('manifest', [['package', 'a.b']], [el('application', [['debuggable', 'true']], [])]);
  const t = parseProtoXml(xml);
  assert.strictEqual(t.tag, 'manifest'); assert.strictEqual(t.attrs.package, 'a.b'); assert.strictEqual(t.children[0].attrs.debuggable, 'true');
});

test('memory based slot limit', () => {
  assert.strictEqual(effectiveSlots({ par: 24, memGB: 8, cpus: 16, avgRamMB: 3000 }), 1);
  assert.ok(effectiveSlots({ par: 24, memGB: 64, cpus: 32, avgRamMB: 3000 }) >= 10);
  assert.strictEqual(effectiveSlots({ par: 2, memGB: 64, cpus: 32 }), 2);
});

test('storage scan flags plain text secrets', () => {
  const f = [];
  scanText(f, 'shared_prefs/auth.xml', '<string name="access_token">abcdefghijklmnopqrstuvwxyz0123</string>');
  scanText(f, 'databases/x.db', 'junk password=hunter2hunter2 junk');
  assert.ok(f.length >= 2); assert.ok(f.every((x) => x.severity === 'high'));
});

test('static rules: secrets and manifest', () => {
  const s = rules.analyzeStrings([{ where: 'classes.dex', text: 'x AKIAIOSFODNN7EXAMPLE y' }]);
  assert.strictEqual(s[0].category, 'hardcoded-secret'); assert.ok(!s[0].detail.includes('AKIAIOSFODNN7EXAMPLE'));
  const m = { debuggable: true, allowBackup: false, usesCleartextTraffic: null, minSdk: 21, targetSdk: 34, permissions: [], components: [{ kind: 'provider', name: 'a.P', exported: true, permission: null, authorities: 'a.p', grantUriPermissions: false }] };
  const out = rules.analyzeManifest(m, null);
  assert.ok(out.some((f) => f.category === 'debuggable')); assert.ok(out.some((f) => f.category === 'exported-provider'));
});

test('mobsf import and category mapping', () => {
  const f = toFindings({ manifest_analysis: { manifest_findings: [{ title: 'App is Debuggable', severity: 'high', description: 'debug' }, { title: 'Fine', severity: 'good' }] } });
  assert.strictEqual(f.length, 1);
  assert.ok(mobsfCategories(f).has('debuggable'));
});

test('report build + html', () => {
  const scan = { id: 'x', startedAt: Date.now() - 5000, stopped: false, halted: null, notes: [], skipped: [], total: 3, slotCount: 1,
    cfg: { runs: 3, persona: 'Mixed', human: true, testBuild: false, sessionSec: 20, chaos: { A: true }, sec: { traffic: true }, deviceClasses: ['Flagship'], proxies: [] },
    app: { name: 'Acme <b>', package: 'a.b', versionName: '1', versionCode: 1, kind: 'apk', fileName: 'a.apk', sizeBytes: 1, minSdk: 21, targetSdk: 34, permissions: [], signing: { certs: [], schemes: [] }, findings: [{ source: 'static', id: 'f', severity: 'high', category: 'debuggable', title: 'App is debuggable', detail: '' }] },
    results: [
      { index: 0, deviceLabel: 'Flagship · Android 14', cls: 'Flagship', api: 34, status: 'ok', coldStartMs: 900, chaos: [], note: '' },
      { index: 1, deviceLabel: 'Flagship · Android 14', cls: 'Flagship', api: 34, status: 'crash', coldStartMs: 1100, chaos: ['A'], crash: { signature: 'NPE @ x', type: 'crash' }, note: '' },
      { index: 2, deviceLabel: 'Budget', cls: 'Budget', api: 29, status: 'install-failed', coldStartMs: null, chaos: [], note: 'INSTALL_FAILED_NO_MATCHING_ABIS' }],
    crashGroups: new Map([['NPE @ x', { signature: 'NPE @ x', type: 'crash', cls: 'NPE', message: 'm', frames: [], raw: '', count: 1, devices: new Set(['Flagship · Android 14']), chaos: new Map([['A', 1]]) }]]),
    dynFindings: [], trafficEvents: [], mobsfFindings: null };
  const r = report.build(scan);
  assert.strictEqual(r.totals.executed, 3); assert.strictEqual(r.totals.failed, 1); assert.strictEqual(r.totals.crashRate, 50);
  const html = report.toHtml(r);
  assert.ok(html.includes('Acme &lt;b&gt;'));
});
