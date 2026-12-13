'use strict';
const fs = require('fs');
const path = require('path');
const https = require('https');
const AdmZip = require('adm-zip');
const { run, ensureDir, exists } = require('./util');

const VERSION = '1.18.1';
const URL = `https://github.com/google/bundletool/releases/download/${VERSION}/bundletool-all-${VERSION}.jar`;

function download(url, dest, redirects = 0) {
  return new Promise((resolve, reject) => {
    https.get(url, { headers: { 'User-Agent': 'fleetlab' } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirects < 8) { res.resume(); return resolve(download(res.headers.location, dest, redirects + 1)); }
      if (res.statusCode !== 200) return reject(new Error('Download failed: HTTP ' + res.statusCode));
      const f = fs.createWriteStream(dest); res.pipe(f); f.on('finish', () => f.close(resolve)); f.on('error', reject);
    }).on('error', reject);
  });
}

async function downloadBundletool(userDataDir) {
  ensureDir(userDataDir);
  const dest = path.join(userDataDir, 'bundletool.jar');
  await download(URL, dest);
  if (fs.statSync(dest).size < 1000000) throw new Error('bundletool download looks incomplete');
  return dest;
}

async function ensureDebugKeystore(env, userDataDir) {
  const home = path.join(require('os').homedir(), '.android', 'debug.keystore');
  if (exists(home)) return { ks: home, pass: 'android', alias: 'androiddebugkey', keyPass: 'android' };
  ensureDir(userDataDir);
  const ks = path.join(userDataDir, 'fleetlab-debug.keystore');
  if (!exists(ks)) {
    if (!env.keytool) throw new Error('keytool not found (needs a JDK) to create a debug signing key.');
    const r = await run(env.keytool, ['-genkeypair', '-keystore', ks, '-storepass', 'android', '-alias', 'androiddebugkey', '-keypass', 'android', '-keyalg', 'RSA', '-keysize', '2048', '-validity', '10000', '-dname', 'CN=Android Debug,O=Android,C=US'], { timeout: 60000 });
    if (r.code !== 0) throw new Error('keytool failed: ' + r.stderr.slice(-200));
  }
  return { ks, pass: 'android', alias: 'androiddebugkey', keyPass: 'android' };
}

/** Convert an .aab to a single universal APK signed with a debug key (for emulator testing only). */
async function aabToUniversalApk(env, aab, outDir, userDataDir) {
  if (!env.java) throw new Error('Java is required to convert an .aab. Install Android Studio or a JDK.');
  if (!env.bundletool) throw new Error('bundletool.jar not found. Use Settings > Download bundletool.');
  ensureDir(outDir);
  const out = path.join(outDir, 'universal.apks');
  const k = await ensureDebugKeystore(env, userDataDir);
  const r = await run(env.java, ['-jar', env.bundletool, 'build-apks', '--bundle=' + aab, '--output=' + out, '--mode=universal', '--overwrite', '--ks=' + k.ks, '--ks-pass=pass:' + k.pass, '--ks-key-alias=' + k.alias, '--key-pass=pass:' + k.keyPass], { timeout: 600000 });
  if (r.code !== 0) throw new Error('bundletool failed: ' + (r.stderr || r.stdout).trim().slice(-400));
  const zip = new AdmZip(out);
  const e = zip.getEntry('universal.apk');
  if (!e) throw new Error('bundletool output has no universal.apk');
  const apk = path.join(outDir, 'universal.apk');
  fs.writeFileSync(apk, e.getData());
  return apk;
}

module.exports = { aabToUniversalApk, downloadBundletool, VERSION };
