'use strict';
const fs = require('fs');
const path = require('path');
const AdmZip = require('adm-zip');
const { parseAxml } = require('./axml');
const { parseProtoXml } = require('./pbxml');
const { readSigning } = require('./signing');
const rules = require('./rules');

const COMPONENT_TAGS = { activity: 'activity', 'activity-alias': 'activity', service: 'service', receiver: 'receiver', provider: 'provider' };

function walk(node, fn) { fn(node); for (const c of node.children) walk(c, fn); }
const toInt = (v) => { const n = parseInt(v, v && /^0x/i.test(v) ? 16 : 10); return Number.isFinite(n) ? n : null; };
const toBool = (v) => (v === undefined ? undefined : v === 'true' || v === '0xffffffff' || v === '-1');

/** Normalize a parsed manifest tree into the model used by rules and the scanner. */
function buildManifestModel(root) {
  if (root.tag !== 'manifest') throw new Error('AndroidManifest.xml root element is "' + root.tag + '"');
  const pkg = root.attrs.package || '';
  const m = {
    package: pkg, versionName: root.attrs.versionName || '', versionCode: toInt(root.attrs.versionCode),
    minSdk: null, targetSdk: null, permissions: [], components: [], launcher: null,
  };
  for (const c of root.children) {
    if (c.tag === 'uses-sdk') { m.minSdk = toInt(c.attrs.minSdkVersion); m.targetSdk = toInt(c.attrs.targetSdkVersion); }
    else if (c.tag === 'uses-permission' || c.tag === 'uses-permission-sdk-23') { if (c.attrs.name) m.permissions.push(c.attrs.name); }
  }
  if (m.targetSdk == null) m.targetSdk = m.minSdk;
  m.permissions = [...new Set(m.permissions)];
  const app = root.children.find((c) => c.tag === 'application');
  if (app) {
    m.debuggable = toBool(app.attrs.debuggable) === true;
    m.testOnly = toBool(app.attrs.testOnly) === true;
    m.allowBackup = toBool(app.attrs.allowBackup);              // undefined => default (true)
    m.usesCleartextTraffic = toBool(app.attrs.usesCleartextTraffic) ?? null;
    m.networkSecurityConfig = app.attrs.networkSecurityConfig || null;
    m.hasBackupRules = !!(app.attrs.fullBackupContent || app.attrs.dataExtractionRules);
    m.label = app.attrs.label && !app.attrs.label.startsWith('@') ? app.attrs.label : null;
    for (const c of app.children) {
      const kind = COMPONENT_TAGS[c.tag];
      if (!kind) continue;
      let name = c.attrs.name || c.attrs.targetActivity || '';
      if (name.startsWith('.')) name = pkg + name; else if (name && !name.includes('.')) name = pkg + '.' + name;
      const filters = c.children.filter((x) => x.tag === 'intent-filter');
      let launcher = false, browsable = false;
      for (const f of filters) {
        const acts = f.children.filter((x) => x.tag === 'action').map((x) => x.attrs.name);
        const cats = f.children.filter((x) => x.tag === 'category').map((x) => x.attrs.name);
        if (acts.includes('android.intent.action.MAIN') && cats.includes('android.intent.category.LAUNCHER')) launcher = true;
        if (cats.includes('android.intent.category.BROWSABLE')) browsable = true;
      }
      const explicit = toBool(c.attrs.exported);
      let exported = explicit;
      if (exported === undefined) exported = kind === 'provider' ? (m.targetSdk || 99) < 17 : filters.length > 0 && (m.targetSdk || 99) < 31;
      const perm = c.attrs.permission || (c.attrs.readPermission && c.attrs.writePermission ? c.attrs.readPermission : null);
      const comp = { kind, name, exported: !!exported, permission: perm, launcher, browsable, authorities: c.attrs.authorities || null, grantUriPermissions: toBool(c.attrs.grantUriPermissions) === true,
        actions: filters.flatMap((f) => f.children.filter((x) => x.tag === 'action').map((x) => x.attrs.name)) };
      m.components.push(comp);
      if (launcher && kind === 'activity' && !m.launcher) m.launcher = name;
    }
  } else { m.debuggable = false; m.testOnly = false; m.allowBackup = undefined; m.usesCleartextTraffic = null; m.hasBackupRules = false; }
  return m;
}

function analyzeNsc(trees) {
  let present = false, cleartextPermitted = false, userCerts = false; const cleartextDomains = [];
  for (const t of trees) {
    if (t.tag !== 'network-security-config') continue;
    present = true;
    walk(t, (n) => {
      if (n.tag === 'base-config' && n.attrs.cleartextTrafficPermitted === 'true') cleartextPermitted = true;
      if (n.tag === 'domain-config' && n.attrs.cleartextTrafficPermitted === 'true') {
        cleartextPermitted = true;
        n.children.filter((c) => c.tag === 'domain').forEach((d) => d.children && d.attrs && cleartextDomains.push(d.attrs.text || '')); // text nodes not tracked
      }
      if (n.tag === 'certificates' && n.attrs.src === 'user') userCerts = true;
    });
  }
  return present ? { present, cleartextPermitted, cleartextDomains: cleartextDomains.filter(Boolean), userCerts } : null;
}

const TEXT_EXT = /\.(json|xml|txt|properties|js|html|cfg|yml|yaml|ini|conf|plist|gradle|env)$/i;

function inspectPackage(file, { onStage } = {}) {
  const stage = (s) => onStage && onStage(s);
  const ext = path.extname(file).toLowerCase();
  if (ext !== '.apk' && ext !== '.aab') throw new Error('Choose an .apk or .aab file.');
  stage('Unpacking ' + ext.slice(1).toUpperCase());
  const buf = fs.readFileSync(file);
  const zip = new AdmZip(buf);
  const entries = zip.getEntries().filter((e) => !e.isDirectory);
  const byName = new Map(entries.map((e) => [e.entryName, e]));
  const isAab = ext === '.aab';

  stage('Reading manifest');
  const manifestEntry = isAab ? byName.get('base/manifest/AndroidManifest.xml') : byName.get('AndroidManifest.xml');
  if (!manifestEntry) throw new Error('No AndroidManifest.xml found. Is this a valid ' + ext.slice(1) + '?');
  const tree = isAab ? parseProtoXml(manifestEntry.getData()) : parseAxml(manifestEntry.getData());
  const manifest = buildManifestModel(tree);

  stage('Checking network security config');
  const xmlRe = isAab ? /(^|\/)res\/xml\/[^/]+\.xml$/ : /^res\/xml\/[^/]+\.xml$/;
  const nscTrees = [];
  for (const e of entries) {
    if (!xmlRe.test(e.entryName)) continue;
    try { nscTrees.push(isAab ? parseProtoXml(e.getData()) : parseAxml(e.getData())); } catch (_) {}
  }
  const nsc = analyzeNsc(nscTrees);

  stage('Reading signing certificate');
  const signing = isAab ? { schemes: [], certs: [] } : readSigning(buf, entries);

  stage('Scanning code and resources');
  const dexRe = isAab ? /(^|\/)dex\/classes\d*\.dex$/ : /^classes\d*\.dex$/;
  const dexBlobs = [], textBlobs = [];
  let dexCount = 0;
  for (const e of entries) {
    const n = e.entryName;
    if (dexRe.test(n)) { dexCount++; dexBlobs.push({ where: n, text: e.getData().toString('latin1') }); }
    else if (/resources\.arsc$/.test(n)) { const d = e.getData(); textBlobs.push({ where: n, text: d.toString('latin1').replace(/\0/g, '') }); }
    else if (/(^|\/)(assets|res\/raw)\//.test(n) && TEXT_EXT.test(n) && e.header.size < 2 * 1048576) { textBlobs.push({ where: n, text: e.getData().toString('utf8') }); }
  }
  const allBlobs = dexBlobs.concat(textBlobs);
  const abis = new Set();
  for (const e of entries) { const m = e.entryName.match(/(^|\/)lib\/([^/]+)\/[^/]+\.so$/); if (m) abis.add(m[2]); }

  const findings = [].concat(
    rules.analyzeManifest(manifest, nsc),
    rules.analyzeSigning(signing, manifest),
    rules.analyzeStrings(allBlobs),
    rules.analyzeCode(dexBlobs),
    rules.analyzeUrls(allBlobs),
  );
  if (abis.size && !abis.has('x86_64') && !abis.has('x86')) {
    findings.push({ source: 'static', id: 'abi', severity: 'info', category: 'compat', owasp: null, title: 'No x86 native libraries (' + [...abis].join(', ') + ')', detail: 'Emulators run x86_64. This app relies on ARM translation, which exists only on newer system images (Android 11+); older images may fail with INSTALL_FAILED_NO_MATCHING_ABIS.' });
  }
  const hasFleetTestFlag = dexBlobs.some((b) => b.text.includes('FLEET_TEST'));

  return {
    path: file, fileName: path.basename(file), kind: isAab ? 'aab' : 'apk', sizeBytes: buf.length,
    name: manifest.label || manifest.package.split('.').pop(), package: manifest.package,
    versionName: manifest.versionName, versionCode: manifest.versionCode, minSdk: manifest.minSdk, targetSdk: manifest.targetSdk,
    permissions: manifest.permissions, launcher: manifest.launcher, debuggable: manifest.debuggable,
    components: manifest.components.map(({ kind, name, exported, permission, authorities, actions, launcher, browsable }) => ({ kind, name, exported, permission, authorities, actions, launcher, browsable })),
    signing, abis: [...abis], dexCount, hasFleetTestFlag, nsc, findings,
  };
}

module.exports = { inspectPackage, buildManifestModel, analyzeNsc };
