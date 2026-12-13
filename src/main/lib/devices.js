'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { run, exists, sleep } = require('./util');

// Emulator profiles that approximate each class. RAM/API/screen come from the AVD, so these are
// "closest available" stand-ins for real phones, not the exact hardware.
const CLASSES = [
  { key: 'Flagship', blurb: 'Pixel 8, Galaxy S23, OnePlus 11 class: Android 13 to 14, 4 GB+ RAM', devices: [
    { id: 'flagship-a14', label: 'Flagship · Android 14', api: 34, ram: 4096, profiles: ['pixel_8', 'pixel_7', 'pixel_6', 'pixel_5', 'pixel'] },
    { id: 'flagship-a13', label: 'Flagship · Android 13', api: 33, ram: 4096, profiles: ['pixel_7', 'pixel_6', 'pixel_5', 'pixel'] } ] },
  { key: 'Mid-range', blurb: 'Galaxy A54, Redmi Note 12, Pixel 6a class: Android 12 to 14, 3 GB RAM', devices: [
    { id: 'mid-a14', label: 'Mid-range · Android 14', api: 34, ram: 3072, profiles: ['pixel_6a', 'pixel_5', 'pixel_4', 'pixel'] },
    { id: 'mid-a12', label: 'Mid-range · Android 12', api: 31, ram: 3072, profiles: ['pixel_5', 'pixel_4', 'pixel'] } ] },
  { key: 'Budget and Android Go', blurb: 'Tecno Spark, Infinix Hot, Galaxy A14 class: 2 GB RAM, Android 10 to 12', devices: [
    { id: 'budget-a12', label: 'Budget · Android 12 · 2 GB', api: 31, ram: 2048, profiles: ['small_phone', 'Nexus 5X', 'pixel_3a', 'pixel'] },
    { id: 'budget-a10', label: 'Budget · Android 10 · 2 GB', api: 29, ram: 2048, profiles: ['small_phone', 'Nexus 5X', 'pixel_3a', 'pixel'] } ] },
  { key: 'Older phones', blurb: 'Pixel 4a, Galaxy S10 class: Android 8 to 10', devices: [
    { id: 'older-a9', label: 'Older · Android 9', api: 28, ram: 2048, profiles: ['pixel_3a', 'pixel', 'Nexus 5X'] },
    { id: 'older-a8', label: 'Older · Android 8', api: 26, ram: 2048, profiles: ['pixel', 'Nexus 5X'] } ] },
  { key: 'Tablets and foldables', blurb: 'Galaxy Tab S9, Pixel Fold, Galaxy Z Flip class', devices: [
    { id: 'tablet-a14', label: 'Tablet · Android 14', api: 34, ram: 4096, profiles: ['pixel_tablet', 'pixel_c', '10.1in WXGA (Tablet)'] },
    { id: 'fold-a14', label: 'Foldable · Android 14', api: 34, ram: 4096, profiles: ['pixel_fold', '7.6in Foldable', 'pixel_c'] } ] },
];

const avdName = (d) => 'fleetlab_' + d.id;
const imagePkg = (d, abi = 'x86_64') => `system-images;android-${d.api};google_apis;${abi}`;
const allDevices = () => CLASSES.flatMap((c) => c.devices.map((d) => ({ ...d, cls: c.key })));
const avdHome = () => process.env.ANDROID_AVD_HOME || path.join(process.env.ANDROID_USER_HOME || path.join(os.homedir(), '.android'), 'avd');

function imageInstalled(env, d, abi) { return !!env.sdk && exists(path.join(env.sdk, 'system-images', 'android-' + d.api, 'google_apis', abi || 'x86_64', 'system.img')) || (!!env.sdk && exists(path.join(env.sdk, 'system-images', 'android-' + d.api, 'google_apis', abi || 'x86_64', 'build.prop'))); }
function avdExists(d) { return exists(path.join(avdHome(), avdName(d) + '.ini')); }

function status(env, abi = 'x86_64') {
  return CLASSES.map((c) => ({ key: c.key, blurb: c.blurb, devices: c.devices.map((d) => ({ ...d, avd: avdName(d), image: imageInstalled(env, d, abi), created: avdExists(d) })) }));
}

/** Memory-based slot limit (mirrors the prototype's slider logic, using real per-emulator RAM). */
function effectiveSlots({ par, memGB, cpus, avgRamMB = 3000 }) {
  const byMem = Math.floor((memGB * 1024 - 1536) / (avgRamMB + 700));
  return Math.max(1, Math.min(par, byMem, Math.max(1, cpus - 1)));
}

function patchConfig(file, kv) {
  let txt = ''; try { txt = fs.readFileSync(file, 'utf8'); } catch (_) {}
  const lines = txt.split(/\r?\n/).filter(Boolean);
  for (const [k, v] of Object.entries(kv)) {
    const i = lines.findIndex((l) => l.startsWith(k + '='));
    if (i >= 0) lines[i] = k + '=' + v; else lines.push(k + '=' + v);
  }
  fs.writeFileSync(file, lines.join('\n') + '\n');
}

/** Install system images and create AVDs for the selected devices. Streams progress through log(). */
async function provision(env, devices, { abi = 'x86_64', log = () => {}, isCancelled = () => false } = {}) {
  if (!env.sdkmanager || !env.avdmanager) throw new Error('Android command-line tools not found. Install "Android SDK Command-line Tools" in Android Studio (SDK Manager > SDK Tools).');
  if (!env.java) throw new Error('Java not found. Install Android Studio (it bundles Java) or set JAVA_HOME / Java path in Settings.');
  const jenv = env.javaHome ? { JAVA_HOME: env.javaHome } : undefined;
  log('Accepting SDK licenses…');
  await run(env.sdkmanager, ['--licenses', '--sdk_root=' + env.sdk], { input: 'y\n'.repeat(60), timeout: 120000, env: jenv });
  const pkgs = ['platform-tools', 'emulator', ...new Set(devices.map((d) => imagePkg(d, abi)))];
  log('Installing: ' + pkgs.join(', ') + ' (this downloads several GB the first time)');
  const r = await run(env.sdkmanager, ['--sdk_root=' + env.sdk, ...pkgs], { timeout: 3 * 3600 * 1000, env: jenv, input: 'y\n'.repeat(20), onLine: (l) => { if (/\d+%|Installing|Downloading|done|Warning|Error/i.test(l)) log(l.trim().slice(0, 140)); } });
  if (r.code !== 0) throw new Error('sdkmanager failed: ' + (r.stderr || r.stdout).trim().slice(-300));
  const list = await run(env.avdmanager, ['list', 'device', '-c'], { timeout: 60000, env: jenv });
  const ids = list.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  for (const d of devices) {
    if (isCancelled()) return;
    const profile = d.profiles.find((p) => ids.includes(p)) || ids.find((i) => /^pixel$/.test(i)) || ids[0];
    log('Creating ' + avdName(d) + ' (' + profile + ', API ' + d.api + ')');
    const c = await run(env.avdmanager, ['create', 'avd', '-n', avdName(d), '-k', imagePkg(d, abi), '-d', profile, '--force'], { input: 'no\n', timeout: 120000, env: jenv });
    if (c.code !== 0) throw new Error('avdmanager failed for ' + avdName(d) + ': ' + (c.stderr || c.stdout).trim().slice(-300));
    const cfg = path.join(avdHome(), avdName(d) + '.avd', 'config.ini');
    patchConfig(cfg, { 'hw.ramSize': d.ram, 'disk.dataPartition.size': '6G', 'PlayStore.enabled': 'false', 'hw.keyboard': 'yes', 'showDeviceFrame': 'no' });
  }
  log('Devices ready.');
}

async function removeAvds(env, devices) {
  for (const d of devices) await run(env.avdmanager, ['delete', 'avd', '-n', avdName(d)], { timeout: 60000, env: env.javaHome ? { JAVA_HOME: env.javaHome } : undefined });
}

module.exports = { CLASSES, allDevices, avdName, imagePkg, status, provision, removeAvds, effectiveSlots, avdHome, imageInstalled, avdExists, patchConfig, sleep };
