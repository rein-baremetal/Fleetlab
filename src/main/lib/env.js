'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { run, exists, isWin } = require('./util');

const exe = (n) => (isWin ? n + '.exe' : n);
const bat = (n) => (isWin ? n + '.bat' : n);

function sdkCandidates(settings) {
  const c = [];
  if (settings && settings.sdkPath) c.push(settings.sdkPath);
  if (process.env.ANDROID_SDK_ROOT) c.push(process.env.ANDROID_SDK_ROOT);
  if (process.env.ANDROID_HOME) c.push(process.env.ANDROID_HOME);
  if (isWin) c.push(path.join(process.env.LOCALAPPDATA || '', 'Android', 'Sdk'));
  else if (process.platform === 'darwin') c.push(path.join(os.homedir(), 'Library', 'Android', 'sdk'));
  else c.push(path.join(os.homedir(), 'Android', 'Sdk'));
  return c.filter(Boolean);
}

function findCmdlineTool(sdk, tool) {
  const base = path.join(sdk, 'cmdline-tools');
  const dirs = ['latest'];
  try { fs.readdirSync(base).forEach((d) => { if (!dirs.includes(d)) dirs.push(d); }); } catch (_) {}
  for (const d of dirs) { const p = path.join(base, d, 'bin', bat(tool)); if (exists(p)) return p; }
  const legacy = path.join(sdk, 'tools', 'bin', bat(tool));
  return exists(legacy) ? legacy : null;
}

function javaCandidates(settings) {
  const c = [];
  if (settings && settings.javaHome) c.push(settings.javaHome);
  if (process.env.JAVA_HOME) c.push(process.env.JAVA_HOME);
  if (isWin) {
    for (const base of [process.env.ProgramFiles, process.env['ProgramFiles(x86)'], process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Programs')]) {
      if (!base) continue;
      c.push(path.join(base, 'Android', 'Android Studio', 'jbr'));
      for (const vendor of ['Eclipse Adoptium', 'Java', 'Microsoft', 'Zulu', 'Amazon Corretto']) {
        try { fs.readdirSync(path.join(base, vendor)).forEach((d) => c.push(path.join(base, vendor, d))); } catch (_) {}
      }
    }
  }
  return c;
}

async function detect(settings = {}, resourcesDir, userDataDir) {
  const env = { platform: process.platform, cpus: os.cpus().length, totalMemGB: +(os.totalmem() / 1073741824).toFixed(1), freeMemGB: +(os.freemem() / 1073741824).toFixed(1) };
  env.sdk = sdkCandidates(settings).find((p) => exists(path.join(p, 'platform-tools'))) || null;
  env.adb = env.sdk && exists(path.join(env.sdk, 'platform-tools', exe('adb'))) ? path.join(env.sdk, 'platform-tools', exe('adb')) : null;
  env.emulator = env.sdk && exists(path.join(env.sdk, 'emulator', exe('emulator'))) ? path.join(env.sdk, 'emulator', exe('emulator')) : null;
  env.avdmanager = env.sdk ? findCmdlineTool(env.sdk, 'avdmanager') : null;
  env.sdkmanager = env.sdk ? findCmdlineTool(env.sdk, 'sdkmanager') : null;

  // Java
  let javaHome = javaCandidates(settings).find((h) => exists(path.join(h, 'bin', exe('java'))));
  env.java = javaHome ? path.join(javaHome, 'bin', exe('java')) : null;
  env.keytool = javaHome && exists(path.join(javaHome, 'bin', exe('keytool'))) ? path.join(javaHome, 'bin', exe('keytool')) : null;
  env.javaHome = javaHome || null;
  if (!env.java) {
    const r = await run(exe('java'), ['-version'], { timeout: 8000 });
    if (r.code === 0 || /version/i.test(r.stderr)) { env.java = exe('java'); env.keytool = exe('keytool'); }
  }
  // bundletool: user setting > userData download > bundled resource
  const bt = [settings.bundletoolPath, userDataDir && path.join(userDataDir, 'bundletool.jar'), resourcesDir && path.join(resourcesDir, 'bundletool.jar')].filter(Boolean).find(exists);
  env.bundletool = bt || null;
  // Acceleration
  env.accel = null;
  if (env.emulator) {
    const r = await run(env.emulator, ['-accel-check'], { timeout: 15000 });
    const out = (r.stdout + r.stderr).trim().split(/\r?\n/).filter(Boolean).slice(-2).join(' ');
    env.accel = { ok: /is installed and usable|accel(eration)? is available|can be used/i.test(out) || /usable/i.test(out), message: out || 'unknown' };
  }
  env.ready = { static: true, dynamic: !!(env.adb && env.emulator && env.avdmanager && env.sdkmanager) };
  return env;
}

module.exports = { detect, exe, bat };
