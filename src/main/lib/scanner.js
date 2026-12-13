'use strict';
const EventEmitter = require('events');
const path = require('path');
const crypto = require('crypto');
const { sleep, median, ensureDir, rmrf, tmpDir } = require('./util');
const { planRuns } = require('./pairwise');
const { LoggingProxy } = require('./proxy');
const { EmulatorProcess, allocatePorts } = require('./adb');
const { parseLogcat, parseInstallFailure, parseStartTime } = require('./logcat');
const devicesLib = require('./devices');
const chaos = require('./chaos');
const { drive } = require('./driver');
const dyn = require('./dynamic');
const { aabToUniversalApk } = require('./bundletool');
const { DANGEROUS } = require('./rules');
const reportLib = require('./report');
const mobsf = require('./mobsf');

const RUNTIME_PERM_RE = /READ_MEDIA|POST_NOTIFICATIONS|COARSE_LOCATION|READ_EXTERNAL|CALL_PHONE|WRITE_CONTACTS|CALENDAR|BODY_SENSORS|ACTIVITY_RECOGNITION|BLUETOOTH_(CONNECT|SCAN)|NEARBY_WIFI/;
const WAVE_CUTS = [0.1, 0.35, 0.7, 1];

class Scan extends EventEmitter {
  /** cfg: {runs, parallel, memGB, persona, human, testBuild, sessionSec, timeBudgetMin, deviceClasses[], chaos{}, sec{}, proxies[]} */
  constructor({ env, settings, userDataDir, cfg, app, previous = [], ranking = null }) {
    super();
    this.previous = previous; this.ranking = ranking;
    this.env = env; this.settings = settings || {}; this.userDataDir = userDataDir; this.cfg = cfg; this.app = app;
    this.id = new Date().toISOString().replace(/[-:T.Z]/g, '').slice(0, 14) + '-' + crypto.randomBytes(2).toString('hex');
    this.startedAt = Date.now(); this.stopped = false; this.halted = null;
    this.results = []; this.crashGroups = new Map(); this.dynFindings = []; this.seenDyn = new Set(); this.trafficEvents = [];
    this.slots = []; this.broken = new Map(); this.bootFails = new Map(); this.notes = [];
    this.counters = { done: 0, ok: 0, failed: 0, crash: 0, anr: 0 };
    this.lastEmit = 0; this.fuzzStarted = false; this.skipped = [];
  }

  log(msg) { this.emit('log', msg); }
  progress(phase, force) {
    const now = Date.now(); if (!force && now - this.lastEmit < 300) return; this.lastEmit = now;
    const elapsed = now - this.startedAt; const done = this.counters.done;
    this.emit('progress', { phase, ...this.counters, total: this.total || 0, elapsedMs: elapsed, etaMs: done > 2 && this.total ? Math.round(elapsed / done * (this.total - done)) : null,
      slots: this.slots.map((s) => ({ id: s.id, state: s.state, device: s.deviceLabel || '' })) });
  }
  stop() { this.stopped = true; this.slots.forEach((s) => s.emu && s.emu.stop().catch(() => {})); }

  async prepare() {
    const { env, cfg, app } = this;
    if (!env.ready.dynamic) throw new Error('Android SDK tools are missing. Open Settings to see what is missing (adb, emulator, cmdline-tools).');
    if (!env.accel || !env.accel.ok) this.notes.push('Hardware acceleration check did not pass (' + (env.accel ? env.accel.message : 'unknown') + '). Emulators may be extremely slow or fail to start.');
    // package -> apk
    this.work = ensureDir(path.join(tmpDir('fleetlab-scan-')));
    this.progress('Preparing package', true);
    if (app.kind === 'aab') {
      this.log('Converting .aab to a universal APK with bundletool (debug-signed, for testing only)');
      this.apk = await aabToUniversalApk(env, app.path, this.work, this.userDataDir);
    } else this.apk = app.path;
    // devices
    const all = devicesLib.allDevices().filter((d) => cfg.deviceClasses.includes(d.cls));
    const usable = [];
    for (const d of all) {
      if (app.minSdk && d.api < app.minSdk) { this.skipped.push({ device: d.label, reason: 'App needs Android API ' + app.minSdk + ' or newer' }); continue; }
      usable.push(d);
    }
    if (!usable.length) throw new Error('No selected device can run this app (minSdk ' + app.minSdk + '). Select newer device classes.');
    const missing = usable.filter((d) => !devicesLib.avdExists(d));
    if (missing.length) throw new Error('These devices are not created yet: ' + missing.map((d) => d.label).join(', ') + '. Open Device fleet and press "Set up devices".');
    this.devices = usable;
    // plan
    const personas = cfg.persona === 'Mixed' ? ['Impatient user', 'First-timer', 'Taps everything'] : [cfg.persona];
    const chaosKeys = Object.keys(cfg.chaos).filter((k) => cfg.chaos[k]);
    const proxies = cfg.proxies && cfg.proxies.length ? ['direct', ...cfg.proxies] : null;
    const plan = planRuns({ devices: usable.map((d) => d.id), chaosKeys, personas, proxies, total: cfg.runs });
    const byId = new Map(usable.map((d) => [d.id, d]));
    this.plan = plan.map((p, i) => ({ ...p, index: i, device: byId.get(p.device), proxy: p.proxy === 'direct' ? null : p.proxy }));
    this.total = this.plan.length;
    this.waves = []; let prev = 0;
    WAVE_CUTS.forEach((cut, wi) => {
      const end = Math.round(this.total * cut); const runs = this.plan.slice(prev, end); prev = end;
      if (!runs.length) return;
      const byDevice = new Map();
      runs.forEach((r) => { r.wave = this.waves.length; if (!byDevice.has(r.device.id)) byDevice.set(r.device.id, []); byDevice.get(r.device.id).push(r); });
      this.waves.push({ runs, byDevice, pending: runs.length, failed: 0, evaluated: false });
    });
    this.waveIdx = 0;
    this.runtimePerms = app.permissions.filter((p) => DANGEROUS[p] || RUNTIME_PERM_RE.test(p));
    const avg = usable.reduce((s, d) => s + d.ram, 0) / usable.length;
    this.slotCount = Math.min(this.total, devicesLib.effectiveSlots({ par: cfg.parallel, memGB: cfg.memGB, cpus: env.cpus, avgRamMB: avg }));
    this.ports = await allocatePorts(this.slotCount);
    this.log(`Plan: ${this.total} runs on ${usable.length} device profiles using ${this.slotCount} emulator slot(s), ${this.waves.length} waves.`);
  }

  async start() {
    const sizes = this.cfg;
    try {
      await this.prepare();
      this.slots = Array.from({ length: this.slotCount }, (_, i) => ({ id: i, state: 'idle', port: this.ports[i] }));
      this.deadline = this.cfg.timeBudgetMin ? this.startedAt + this.cfg.timeBudgetMin * 60000 : null;
      await Promise.all(this.slots.map((s) => this.slotLoop(s)));
      if (this.cfg.sec.mobsf && this.settings.mobsfUrl && !this.stopped) {
        this.progress('Running MobSF', true);
        try { this.mobsfFindings = await mobsf.scan(this.settings, this.app.path, (m) => this.log(m)); } catch (e) { this.notes.push('MobSF failed: ' + e.message); }
      } else if (this.cfg.sec.mobsf && !this.settings.mobsfUrl) this.notes.push('MobSF was requested but no MobSF URL is set in Settings.');
      this.progress('Writing report', true);
      const report = reportLib.build(this, { previous: this.previous, ranking: this.ranking });
      return report;
    } finally {
      this.slots.forEach((s) => s.emu && s.emu.stop().catch(() => {}));
      if (this.work) rmrf(this.work);
      void sizes;
    }
  }

  // ---- scheduling ----
  nextRun(currentDeviceId) {
    if (this.stopped || this.halted || (this.deadline && Date.now() > this.deadline)) return null;
    while (this.waveIdx < this.waves.length) {
      const w = this.waves[this.waveIdx];
      const q = w.byDevice.get(currentDeviceId);
      if (q && q.length) return q.shift();
      let best = null, bestN = 0;
      for (const [id, list] of w.byDevice) if (list.length > bestN) { best = id; bestN = list.length; }
      if (best) return w.byDevice.get(best).shift();
      if (w.pending > 0) return 'wait';
      this.evaluateWave(w);
      if (this.halted) return null;
      this.waveIdx++;
    }
    return null;
  }
  evaluateWave(w) {
    if (w.evaluated) return; w.evaluated = true;
    const n = w.runs.length;
    if (n >= 3 && w.failed / n >= 0.9) {
      this.halted = `Rollout halted after wave ${this.waveIdx + 1}: ${w.failed} of ${n} runs could not install or launch the app. Fix that first (see failure reasons below), then scan again.`;
      this.log(this.halted);
    }
  }
  finishRun(run, res) {
    const w = this.waves[run.wave]; w.pending--;
    if (res.status === 'install-failed' || res.status === 'launch-failed') { w.failed++; this.counters.failed++; }
    else if (res.status === 'crash' || res.status === 'anr' || res.status === 'native') { this.counters[res.status === 'anr' ? 'anr' : 'crash']++; }
    else this.counters.ok++;
    this.counters.done++;
    this.results.push(res);
    if (res.crash) {
      const g = this.crashGroups.get(res.crash.signature) || { signature: res.crash.signature, type: res.crash.type, cls: res.crash.cls, message: res.crash.message, frames: res.crash.frames, raw: res.crash.raw, count: 0, devices: new Set(), chaos: new Map() };
      g.count++; g.devices.add(res.deviceLabel); res.chaos.forEach((c) => g.chaos.set(c, (g.chaos.get(c) || 0) + 1)); if (!res.chaos.length) g.chaos.set('(none)', (g.chaos.get('(none)') || 0) + 1);
      this.crashGroups.set(res.crash.signature, g);
    }
    this.progress('Scanning');
  }

  // ---- slot ----
  async slotLoop(slot) {
    let proxy = null, cur = null;
    try {
      proxy = new LoggingProxy(); await proxy.start(0);
      while (!this.stopped) {
        const run = this.nextRun(cur && cur.device.id);
        if (run === null) break;
        if (run === 'wait') { slot.state = 'waiting'; await sleep(400); continue; }
        if (this.broken.has(run.device.id)) { this.finishRun(run, this.failedResult(run, 'install-failed', this.broken.get(run.device.id))); continue; }
        if (!cur || cur.device.id !== run.device.id) {
          if (cur) { slot.state = 'stopping'; await cur.emu.stop(); cur = null; slot.emu = null; }
          try { cur = await this.boot(slot, run.device, proxy); }
          catch (e) {
            const n = (this.bootFails.get(run.device.id) || 0) + 1; this.bootFails.set(run.device.id, n);
            this.log('Boot failed for ' + run.device.label + ': ' + e.message);
            if (n >= 2 || e.fatal) this.broken.set(run.device.id, e.message);
            this.finishRun(run, this.failedResult(run, e.fatal ? 'install-failed' : 'launch-failed', e.message)); continue;
          }
        }
        slot.state = 'run ' + (run.index + 1); slot.deviceLabel = run.device.label;
        const res = await this.executeRun(slot, cur, run, proxy);
        this.finishRun(run, res);
      }
    } catch (e) { this.log('Slot ' + slot.id + ' stopped: ' + e.message); this.notes.push('Slot ' + slot.id + ' error: ' + e.message); }
    finally {
      if (cur) await cur.emu.stop().catch(() => {});
      if (proxy) { this.trafficEvents.push(...proxy.events); await proxy.stop(); }
      slot.state = 'done';
    }
  }

  failedResult(run, status, note) {
    return { index: run.index, wave: run.wave, deviceId: run.device.id, deviceLabel: run.device.label, cls: run.device.cls, api: run.device.api, persona: run.persona, chaos: run.chaos, proxy: run.proxy, status, note: String(note).slice(0, 300), coldStartMs: null, crash: null, durationMs: 0 };
  }

  async boot(slot, device, proxy) {
    slot.state = 'booting'; slot.deviceLabel = device.label; this.progress('Scanning', true);
    this.log(`Slot ${slot.id}: booting ${device.label}`);
    const emu = new EmulatorProcess(this.env, devicesLib.avdName(device), slot.port, { gpu: this.settings.gpu || 'swiftshader_indirect', ramMB: device.ram });
    const dev = emu.start(); slot.emu = emu;
    try {
      await dev.waitBoot(360000, () => emu.exited);
    } catch (e) { const tail = emu.tail.slice(-4).join(' | '); await emu.stop(); throw new Error(e.message + (tail ? ' — ' + tail : '')); }
    await dev.tryRoot();
    await Promise.all(['window_animation_scale', 'transition_animation_scale', 'animator_duration_scale'].map((k) => dev.sh(`settings put global ${k} 0`)));
    await dev.sh('svc power stayon true; input keyevent 82; settings put global package_verifier_enable 0; settings put global verifier_verify_adb_installs 0');
    await dev.sh(`settings put global http_proxy 10.0.2.2:${proxy.port}`);
    if (this.cfg.testBuild) await dev.sh('settings put global fleetlab_test 1');
    slot.state = 'installing';
    const ins = await dev.adb(['install', '-r', '-t', '-d', this.apk], { timeout: 300000 });
    const fail = parseInstallFailure(ins.stdout + ins.stderr);
    if (fail) { await emu.stop(); const err = new Error('Install failed: ' + fail); err.fatal = true; throw err; }
    const cur = { device, emu, dev, rooted: dev.rooted, storageDone: false };
    // exported-component fuzzing happens once, on the first emulator that boots
    if (this.cfg.sec.fuzz && !this.fuzzStarted) {
      this.fuzzStarted = true; slot.state = 'fuzzing';
      try { const f = await dyn.fuzzComponents(dev, this.app.package, this.app.components, { onLog: (m) => this.log(m), isStopped: () => this.stopped }); this.addDyn(f); } catch (e) { this.notes.push('Component fuzzing error: ' + e.message); }
    }
    return cur;
  }

  addDyn(list) { for (const f of list) { if (this.seenDyn.has(f.id)) continue; this.seenDyn.add(f.id); this.dynFindings.push(f); } }

  async executeRun(slot, cur, run, proxy) {
    const { dev } = cur; const pkg = this.app.package; const t0 = Date.now();
    const base = this.failedResult(run, 'ok', '');
    const ctx = { pkg, human: this.cfg.human, personaName: run.persona, denyPermissions: run.chaos.includes('Permission denied'), runtimePerms: this.runtimePerms, expectDeath: false };
    try {
      proxy.setRun(run.index); proxy.setUpstream(run.proxy);
      await dev.sh(`am force-stop ${pkg}`); await dev.sh(`pm clear ${pkg}`);
      await chaos.reset(dev); await chaos.applyStart(dev, run.chaos, ctx);
      await dev.sh('logcat -c');
      const extra = this.cfg.testBuild ? ' --ez fleet_test true' : '';
      const launch = this.app.launcher ? `am start -W -n ${pkg}/${this.app.launcher}${extra}` : `monkey -p ${pkg} -c android.intent.category.LAUNCHER 1`;
      const startOut = await dev.sh(launch, { timeout: 60000, stderr: true });
      const st = parseStartTime(startOut);
      if (this.app.launcher && st.error) { base.status = 'launch-failed'; base.note = st.raw; return { ...base, durationMs: Date.now() - t0 }; }
      base.coldStartMs = st.ms;
      await sleep(1500);
      const sessionMs = Math.max(5, this.cfg.sessionSec || 20) * 1000;
      const events = chaos.midRunEvents(dev, run.chaos, ctx, sessionMs);
      const stats = await drive(dev, ctx, sessionMs, events, () => this.stopped);
      base.actions = stats.actions; base.restarts = stats.restarts;
      const log = await dev.sh('logcat -d -v threadtime -t 6000', { timeout: 30000 });
      const evs = parseLogcat(log, pkg);
      const bad = evs.find((e) => e.type === 'crash' || e.type === 'native') || evs.find((e) => e.type === 'anr');
      if (bad) { base.status = bad.type === 'anr' ? 'anr' : bad.type === 'native' ? 'native' : 'crash'; base.crash = { type: bad.type, cls: bad.cls, message: bad.message, frames: bad.frames, signature: bad.signature, raw: bad.raw }; }
      else if (stats.died) { base.status = 'ok'; base.note = 'App process exited without a crash report'; }
      if (evs.some((e) => e.type === 'lmk')) base.note = (base.note ? base.note + '; ' : '') + 'killed by low-memory killer';
      if (this.cfg.sec.storage && !cur.storageDone && !this.stopped) { cur.storageDone = true; slot.state = 'storage scan'; this.addDyn(await dyn.scanStorage(dev, pkg, { isDebuggable: this.app.debuggable })); }
    } catch (e) { base.status = 'launch-failed'; base.note = 'Run error: ' + e.message; }
    finally { try { await chaos.reset(dev); } catch (_) {} }
    base.durationMs = Date.now() - t0;
    if (base.status === 'crash' || base.status === 'native') base.status = 'crash';
    return base;
  }
}

module.exports = { Scan };
