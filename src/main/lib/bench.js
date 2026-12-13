'use strict';
// Scores analysis engines against known-vulnerable apps with a ground-truth file.
// benchmark.json: { "apps": [ { "file": "InsecureBankv2.apk", "expected": ["debuggable","backup","cleartext", ...] } ] }
const fs = require('fs');
const path = require('path');
const { inspectPackage } = require('./apk');
const mobsf = require('./mobsf');

const CATEGORIES = ['debuggable', 'backup', 'cleartext', 'exported-component', 'exported-provider', 'hardcoded-secret', 'weak-crypto', 'insecure-storage', 'insecure-webview', 'weak-tls', 'weak-signing', 'permissions', 'outdated-target'];

const MOBSF_MAP = [
  [/debuggable/i, 'debuggable'], [/backup/i, 'backup'], [/clear ?text|http:\/\/|usesCleartext/i, 'cleartext'], [/content ?provider|provider/i, 'exported-provider'],
  [/exported|activity.*\(.*exported|service.*exported|receiver.*exported/i, 'exported-component'], [/hard-?coded|secret|api key|password/i, 'hardcoded-secret'],
  [/ecb|md5|sha-?1|weak crypto|\bdes\b|insecure random/i, 'weak-crypto'], [/world (readable|writ)|external storage|insecure.*(storage|file)|sensitive.*log/i, 'insecure-storage'],
  [/webview|javascript ?interface/i, 'insecure-webview'], [/ssl|tls|certificate|hostname|trust/i, 'weak-tls'], [/signature|janus|debug certificate|signed with/i, 'weak-signing'],
  [/permission/i, 'permissions'], [/target ?sdk|min ?sdk|old android|android version/i, 'outdated-target'],
];

function mobsfCategories(findings) {
  const set = new Set();
  for (const f of findings) { if (f.severity === 'info') continue; const txt = f.title + ' ' + f.detail; for (const [re, cat] of MOBSF_MAP) if (re.test(txt)) { set.add(cat); break; } }
  return set;
}

async function run(folder, settings, log = () => {}) {
  const spec = JSON.parse(fs.readFileSync(path.join(folder, 'benchmark.json'), 'utf8'));
  const engines = [{ id: 'fleetlab-static', name: 'FleetLab static analyzer', predict: async (file) => { const r = inspectPackage(file); return new Set(r.findings.filter((f) => f.severity !== 'info' && CATEGORIES.includes(f.category)).map((f) => f.category)); } }];
  if (settings.mobsfUrl && settings.mobsfKey) engines.push({ id: 'mobsf', name: 'MobSF', predict: async (file) => mobsfCategories(await mobsf.scan(settings, file, () => {})) });
  const tally = Object.fromEntries(engines.map((e) => [e.id, { tp: 0, fp: 0, fn: 0, perApp: [], errors: 0 }]));
  for (const app of spec.apps) {
    const file = path.join(folder, app.file); const expected = new Set(app.expected.filter((c) => CATEGORIES.includes(c)));
    for (const e of engines) {
      const t = tally[e.id];
      try {
        log(`${e.name}: ${app.file}`);
        const got = await e.predict(file);
        const tp = [...got].filter((c) => expected.has(c)).length, fp = got.size - tp, fn = expected.size - tp;
        t.tp += tp; t.fp += fp; t.fn += fn; t.perApp.push({ app: app.file, tp, fp, fn });
      } catch (err) { t.errors++; log(`${e.name} failed on ${app.file}: ${err.message}`); t.fn += expected.size; }
    }
  }
  const rows = engines.map((e) => {
    const { tp, fp, fn, perApp, errors } = tally[e.id];
    const precision = tp + fp ? tp / (tp + fp) : 0, recall = tp + fn ? tp / (tp + fn) : 0, f1 = precision + recall ? 2 * precision * recall / (precision + recall) : 0;
    return { id: e.id, name: e.name, score: Math.round(f1 * 100), precision: Math.round(precision * 100), recall: Math.round(recall * 100), apps: spec.apps.length, errors, perApp };
  }).sort((a, b) => b.score - a.score);
  return { at: Date.now(), folder, apps: spec.apps.length, rows };
}

module.exports = { run, mobsfCategories, CATEGORIES };
