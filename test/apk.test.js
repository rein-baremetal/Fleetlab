'use strict';
// Builds a real APK/AAB with aapt2 when it is installed (skipped otherwise, e.g. on Windows CI).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { inspectPackage } = require('../src/main/lib/apk');

const FW = '/usr/share/android-framework-res/framework-res.apk';
const have = spawnSync('aapt2', ['version']).status === 0 && fs.existsSync(FW) && spawnSync('zip', ['-v']).status === 0;

test('inspect a real aapt2-built APK', { skip: !have }, () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'fl-apk-'));
  fs.mkdirSync(path.join(d, 'res', 'xml'), { recursive: true });
  fs.writeFileSync(path.join(d, 'AndroidManifest.xml'), `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.shop" android:versionCode="7" android:versionName="1.2">
 <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="30"/>
 <uses-permission android:name="android.permission.READ_SMS"/>
 <application android:label="Acme" android:debuggable="true">
  <activity android:name=".Main" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>
  <activity android:name=".Pay" android:exported="true"/>
  <provider android:name=".P" android:authorities="com.acme.p" android:exported="true"/>
 </application></manifest>`);
  fs.writeFileSync(path.join(d, 'res', 'xml', 'nsc.xml'), '<?xml version="1.0" encoding="utf-8"?><network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>');
  fs.writeFileSync(path.join(d, 'classes.dex'), Buffer.from('dex\n035\0AKIAIOSFODNN7EXAMPLE\0AES/ECB/PKCS5Padding\0FLEET_TEST\0', 'latin1'));
  assert.strictEqual(spawnSync('aapt2', ['compile', '--dir', path.join(d, 'res'), '-o', path.join(d, 'res.zip')]).status, 0);
  assert.strictEqual(spawnSync('aapt2', ['link', '-I', FW, '--manifest', path.join(d, 'AndroidManifest.xml'), '-o', path.join(d, 'a.apk'), path.join(d, 'res.zip')]).status, 0);
  assert.strictEqual(spawnSync('zip', ['-q', path.join(d, 'a.apk'), 'classes.dex'], { cwd: d }).status, 0);
  const r = inspectPackage(path.join(d, 'a.apk'));
  assert.strictEqual(r.package, 'com.acme.shop'); assert.strictEqual(r.minSdk, 21); assert.strictEqual(r.launcher, 'com.acme.shop.Main'); assert.ok(r.hasFleetTestFlag);
  const cats = new Set(r.findings.map((f) => f.category));
  for (const c of ['debuggable', 'cleartext', 'exported-component', 'exported-provider', 'hardcoded-secret', 'weak-crypto']) assert.ok(cats.has(c), 'missing ' + c);
  fs.rmSync(d, { recursive: true, force: true });
});
