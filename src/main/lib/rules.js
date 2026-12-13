'use strict';
// Static rules over a normalized manifest + file contents. Every finding has a stable `category`
// (used by the benchmark scorer) and an OWASP Mobile Top 10 (2024) tag.
const DANGEROUS = {
  'android.permission.READ_SMS': 'Reads SMS', 'android.permission.SEND_SMS': 'Sends SMS', 'android.permission.RECEIVE_SMS': 'Receives SMS',
  'android.permission.RECORD_AUDIO': 'Records audio', 'android.permission.CAMERA': 'Camera', 'android.permission.READ_CONTACTS': 'Reads contacts',
  'android.permission.READ_CALL_LOG': 'Reads call log', 'android.permission.ACCESS_FINE_LOCATION': 'Precise location', 'android.permission.ACCESS_BACKGROUND_LOCATION': 'Background location',
  'android.permission.SYSTEM_ALERT_WINDOW': 'Draw over other apps', 'android.permission.REQUEST_INSTALL_PACKAGES': 'Install other apps',
  'android.permission.MANAGE_EXTERNAL_STORAGE': 'All-files access', 'android.permission.READ_PHONE_STATE': 'Phone identity', 'android.permission.QUERY_ALL_PACKAGES': 'Lists all installed apps',
  'android.permission.WRITE_EXTERNAL_STORAGE': 'Shared storage write', 'android.permission.BIND_ACCESSIBILITY_SERVICE': 'Accessibility service',
};
const HIGH_RISK_PERMS = new Set(['android.permission.READ_SMS', 'android.permission.SEND_SMS', 'android.permission.RECEIVE_SMS', 'android.permission.SYSTEM_ALERT_WINDOW', 'android.permission.REQUEST_INSTALL_PACKAGES', 'android.permission.MANAGE_EXTERNAL_STORAGE', 'android.permission.BIND_ACCESSIBILITY_SERVICE', 'android.permission.READ_CALL_LOG']);

const SECRET_PATTERNS = [
  { id: 'aws-key', re: /AKIA[0-9A-Z]{16}/g, sev: 'high', title: 'AWS access key ID embedded in the app' },
  { id: 'private-key', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g, sev: 'high', title: 'Private key embedded in the app' },
  { id: 'stripe-live', re: /sk_live_[0-9a-zA-Z]{20,}/g, sev: 'high', title: 'Stripe live secret key embedded in the app' },
  { id: 'github-token', re: /gh[pousr]_[A-Za-z0-9]{36,}/g, sev: 'high', title: 'GitHub token embedded in the app' },
  { id: 'slack-token', re: /xox[baprs]-[0-9A-Za-z-]{10,}/g, sev: 'high', title: 'Slack token embedded in the app' },
  { id: 'google-api-key', re: /AIza[0-9A-Za-z_-]{35}/g, sev: 'medium', title: 'Google API key embedded (check it is restricted)' },
  { id: 'jwt', re: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, sev: 'medium', title: 'Hard-coded JSON Web Token' },
];

const CODE_PATTERNS = [
  { id: 'trust-all-hostname', re: /ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier/, sev: 'high', cat: 'weak-tls', owasp: 'M5', title: 'Accepts any TLS hostname (AllowAll hostname verifier)' },
  { id: 'ecb', re: /AES\/ECB|DES\/ECB|"DES"|DESede\//, sev: 'medium', cat: 'weak-crypto', owasp: 'M10', title: 'Weak cipher mode or algorithm referenced (ECB / DES)' },
  { id: 'md5', re: /MessageDigest|"MD5"/, sev: 'low', cat: 'weak-crypto', owasp: 'M10', title: 'MD5 / SHA-1 hashing referenced', also: /\bMD5\b|SHA-?1\b/ },
  { id: 'webview-js-iface', re: /addJavascriptInterface/, sev: 'medium', cat: 'insecure-webview', owasp: 'M4', title: 'WebView exposes a JavaScript interface' },
  { id: 'webview-file-access', re: /setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs/, sev: 'medium', cat: 'insecure-webview', owasp: 'M4', title: 'WebView allows file-URL cross-origin access' },
  { id: 'ssl-proceed', re: /onReceivedSslError/, sev: 'low', cat: 'weak-tls', owasp: 'M5', title: 'WebView SSL error handler present (check it never calls proceed())' },
  { id: 'world-rw', re: /MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE/, sev: 'high', cat: 'insecure-storage', owasp: 'M9', title: 'World-readable/writable file mode referenced' },
  { id: 'logging-secret', re: /Log;->d.*(password|token|secret)/i, sev: 'low', cat: 'insecure-storage', owasp: 'M9', title: 'Sensitive terms near log calls' },
];

const finding = (o) => Object.assign({ source: 'static' }, o);

function boolAttr(v) { return v === 'true' || v === '-1' || v === '0xffffffff'; }
function isTrue(v) { return v === 'true' || v === '0xffffffff' || v === '-1'; }

function analyzeManifest(mf, nsc) {
  const out = [];
  const t = mf.targetSdk || mf.minSdk || 1;
  if (mf.debuggable) out.push(finding({ id: 'debuggable', severity: 'high', category: 'debuggable', owasp: 'M8', title: 'App is debuggable', detail: 'android:debuggable="true" lets anyone attach a debugger and read app data. Ship release builds with debuggable off.' }));
  if (mf.testOnly) out.push(finding({ id: 'testonly', severity: 'medium', category: 'debuggable', owasp: 'M8', title: 'App is marked testOnly', detail: 'testOnly apps cannot be published and are installed only with the -t flag.' }));
  if (mf.allowBackup !== false) {
    const hasRules = mf.hasBackupRules;
    out.push(finding({ id: 'backup', severity: hasRules ? 'low' : 'medium', category: 'backup', owasp: 'M9', title: 'App data can be backed up via adb / cloud backup', detail: 'allowBackup is ' + (mf.allowBackup === true ? 'true' : 'not set (defaults to true)') + (hasRules ? ', with backup rules defined.' : ' and no backup rules limit what is saved.') }));
  }
  // cleartext
  let clear = null;
  if (mf.usesCleartextTraffic === true) clear = 'android:usesCleartextTraffic="true"';
  else if (mf.usesCleartextTraffic == null && t < 28 && !mf.networkSecurityConfig) clear = 'targetSdk ' + t + ' allows cleartext HTTP by default';
  if (nsc && nsc.cleartextPermitted) clear = 'network security config permits cleartext' + (nsc.cleartextDomains.length ? ' for ' + nsc.cleartextDomains.slice(0, 5).join(', ') : ' (base config)');
  if (clear) out.push(finding({ id: 'cleartext', severity: 'high', category: 'cleartext', owasp: 'M5', title: 'Cleartext HTTP traffic is allowed', detail: clear + '. Network attackers can read and change this traffic.' }));
  if (nsc && nsc.userCerts) out.push(finding({ id: 'user-ca', severity: 'low', category: 'weak-tls', owasp: 'M5', title: 'App trusts user-installed CA certificates', detail: 'The network security config trusts user CAs, which allows interception on devices with a user-installed certificate.' }));
  if (nsc && nsc.pins === false && nsc.present && false) { /* reserved */ }
  // components
  for (const c of mf.components) {
    if (!c.exported || c.permission) continue;
    const isLauncher = c.launcher;
    if (isLauncher) continue;
    if (c.kind === 'provider') {
      out.push(finding({ id: 'exported-provider:' + c.name, severity: 'high', category: 'exported-provider', owasp: 'M8', title: 'Exported content provider without permission: ' + short(c.name), detail: 'Any app can query this provider' + (c.authorities ? ' (content://' + c.authorities + ')' : '') + (c.grantUriPermissions ? ', and grantUriPermissions is on' : '') + '.', component: c }));
    } else {
      const browsable = c.browsable;
      out.push(finding({ id: 'exported:' + c.kind + ':' + c.name, severity: browsable ? 'low' : 'medium', category: 'exported-component', owasp: 'M8', title: 'Exported ' + c.kind + ' without permission: ' + short(c.name), detail: browsable ? 'Reachable by deep links; validate every incoming intent extra and URI.' : 'Any app can start this ' + c.kind + '. Set exported="false" or require a permission.', component: c }));
    }
  }
  // permissions
  const risky = mf.permissions.filter((p) => DANGEROUS[p]);
  const high = risky.filter((p) => HIGH_RISK_PERMS.has(p));
  if (high.length) out.push(finding({ id: 'perm-high', severity: 'medium', category: 'permissions', owasp: 'M6', title: 'High-risk permissions requested', detail: high.map((p) => p.replace('android.permission.', '') + ' (' + DANGEROUS[p] + ')').join(', ') }));
  else if (risky.length) out.push(finding({ id: 'perm-sens', severity: 'info', category: 'permissions', owasp: 'M6', title: 'Sensitive permissions requested (' + risky.length + ')', detail: risky.map((p) => p.replace('android.permission.', '')).join(', ') }));
  // SDK levels
  if (mf.targetSdk && mf.targetSdk < 34) out.push(finding({ id: 'target-sdk', severity: mf.targetSdk < 30 ? 'medium' : 'low', category: 'outdated-target', owasp: 'M8', title: 'Targets an old Android version (API ' + mf.targetSdk + ')', detail: 'Apps targeting older APIs skip newer platform security protections. Google Play currently requires a recent target API for updates.' }));
  if (mf.minSdk && mf.minSdk < 24) out.push(finding({ id: 'min-sdk', severity: 'low', category: 'outdated-target', owasp: 'M8', title: 'Supports very old Android (minSdk ' + mf.minSdk + ')', detail: 'Devices below Android 7 lack many security fixes, including modern TLS defaults.' }));
  return out;
}

function analyzeSigning(sg, mf) {
  const out = [];
  if (!sg.certs.length) { out.push(finding({ id: 'unsigned', severity: 'info', category: 'weak-signing', owasp: 'M7', title: 'No signing certificate found', detail: 'The package carries no v1/v2/v3 signature (normal for an .aab; an .apk must be signed to install).' })); return out; }
  const c = sg.certs[0];
  if (c.isDebug) out.push(finding({ id: 'debug-cert', severity: 'high', category: 'weak-signing', owasp: 'M7', title: 'Signed with the Android debug certificate', detail: 'Debug-signed builds must never be distributed. Subject: ' + c.subject }));
  if (c.keyType === 'rsa' && c.keyBits && c.keyBits < 2048) out.push(finding({ id: 'weak-key', severity: 'medium', category: 'weak-signing', owasp: 'M7', title: 'Signing key is only ' + c.keyBits + '-bit RSA', detail: 'Use 2048-bit RSA or stronger.' }));
  if (/SHA1|MD5/.test(c.sigAlg)) out.push(finding({ id: 'weak-sig-alg', severity: 'medium', category: 'weak-signing', owasp: 'M7', title: 'Certificate signed with ' + c.sigAlg, detail: 'SHA-1 / MD5 certificate signatures are considered broken.' }));
  if (sg.schemes.length === 1 && sg.schemes[0] === 'v1' && (mf.minSdk || 1) < 24) out.push(finding({ id: 'v1-only', severity: 'medium', category: 'weak-signing', owasp: 'M7', title: 'Only the v1 (JAR) signature scheme is used', detail: 'v1-only APKs are exposed to the Janus-style tampering on Android 5–7. Add v2/v3 signing.' }));
  if (new Date(c.validTo) < new Date()) out.push(finding({ id: 'cert-expired', severity: 'medium', category: 'weak-signing', owasp: 'M7', title: 'Signing certificate has expired', detail: 'Valid to ' + c.validTo }));
  return out;
}

function analyzeStrings(textBlobs /* [{where, text}] */) {
  const out = [];
  const seen = new Set();
  for (const { where, text } of textBlobs) {
    for (const p of SECRET_PATTERNS) {
      p.re.lastIndex = 0;
      let m, n = 0;
      while ((m = p.re.exec(text)) && n < 3) {
        n++;
        const key = p.id + m[0];
        if (seen.has(key)) continue; seen.add(key);
        out.push(finding({ id: 'secret:' + p.id + ':' + out.length, severity: p.sev, category: 'hardcoded-secret', owasp: 'M1', title: p.title, detail: 'Found in ' + where + ': ' + redact(m[0]) }));
      }
    }
  }
  return out;
}

function analyzeCode(dexTexts /* [{where,text}] */) {
  const out = [];
  const hit = new Map();
  for (const { where, text } of dexTexts) {
    for (const p of CODE_PATTERNS) {
      if (hit.has(p.id)) continue;
      if (p.id === 'md5' && !(p.also.test(text) && /MD5|SHA-1|SHA1/.test(text))) continue;
      if (p.re.test(text)) hit.set(p.id, where);
    }
  }
  for (const p of CODE_PATTERNS) if (hit.has(p.id)) out.push(finding({ id: 'code:' + p.id, severity: p.sev, category: p.cat, owasp: p.owasp, title: p.title, detail: 'Referenced in ' + hit.get(p.id) + '. Static string match: review in context.' }));
  return out;
}

function analyzeUrls(textBlobs) {
  const urls = new Set();
  for (const { text } of textBlobs) {
    const re = /http:\/\/[A-Za-z0-9._~:\/?#\[\]@!$&'()*+,;=%-]{4,120}/g; let m;
    while ((m = re.exec(text)) && urls.size < 200) {
      const u = m[0];
      if (/^http:\/\/(schemas\.android\.com|www\.w3\.org|schemas\.xmlsoap\.org|xmlpull\.org|ns\.adobe\.com|apache\.org|www\.apache\.org|localhost|127\.0\.0\.1|10\.0\.2\.2|www\.google\.com\/schemas|java\.sun\.com|xml\.org|www\.opengis|purl\.org|relaxng|docs\.oasis)/i.test(u)) continue;
      urls.add(u);
    }
  }
  const list = [...urls];
  if (!list.length) return [];
  return [finding({ id: 'http-urls', severity: 'low', category: 'cleartext', owasp: 'M5', title: list.length + ' hard-coded http:// URL' + (list.length > 1 ? 's' : ''), detail: list.slice(0, 8).join('\n') + (list.length > 8 ? '\n…' : '') })];
}

function redact(s) { return s.length <= 12 ? s.slice(0, 3) + '…' : s.slice(0, 6) + '…' + s.slice(-2); }
function short(n) { return n.split('.').slice(-2).join('.'); }

module.exports = { analyzeManifest, analyzeSigning, analyzeStrings, analyzeCode, analyzeUrls, DANGEROUS, isTrue };
