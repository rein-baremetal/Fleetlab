'use strict';
const net = require('net');
const { run, spawnLong, killTree, sleep } = require('./util');

class Device {
  constructor(env, serial) { this.env = env; this.serial = serial; }
  adb(args, opts = {}) { return run(this.env.adb, ['-s', this.serial, ...args], { timeout: 30000, ...opts }); }
  async sh(cmd, opts = {}) { const r = await this.adb(['shell', cmd], opts); return (r.stdout + (opts.stderr ? r.stderr : '')).replace(/\r/g, ''); }
  emu(cmd) { return this.adb(['emu', ...cmd.split(' ')], { timeout: 10000 }); }
  async prop(name) { return (await this.sh('getprop ' + name)).trim(); }
  async waitBoot(timeoutMs, isDead = () => false) {
    const t0 = Date.now();
    await run(this.env.adb, ['-s', this.serial, 'wait-for-device'], { timeout: Math.min(timeoutMs, 120000) });
    while (Date.now() - t0 < timeoutMs) {
      if (isDead()) throw new Error('Emulator process exited during boot');
      if ((await this.prop('sys.boot_completed')) === '1') {
        const pm = await this.sh('pm path android');
        if (pm.includes('package:')) return;
      }
      await sleep(2000);
    }
    throw new Error('Timed out waiting for ' + this.serial + ' to boot');
  }
  async tryRoot() {
    const r = await run(this.env.adb, ['-s', this.serial, 'root'], { timeout: 20000 });
    const ok = /restarting adbd as root|already running as root/i.test(r.stdout + r.stderr);
    if (ok) { await sleep(1500); await run(this.env.adb, ['-s', this.serial, 'wait-for-device'], { timeout: 30000 }); }
    this.rooted = ok;
    return ok;
  }
  async pid(pkg) { return (await this.sh('pidof ' + pkg)).trim().split(/\s+/)[0] || ''; }
  async screenSize() {
    const m = (await this.sh('wm size')).match(/(\d+)x(\d+)/g);
    const last = m && m[m.length - 1].split('x').map(Number);
    return last ? { w: last[0], h: last[1] } : { w: 1080, h: 2400 };
  }
}

function portFree(port) {
  return new Promise((resolve) => {
    const s = net.createServer(); s.once('error', () => resolve(false));
    s.listen(port, '127.0.0.1', () => s.close(() => resolve(true)));
  });
}
async function allocatePorts(n, start = 5554) {
  const out = [];
  for (let p = start; out.length < n && p < 5680; p += 2) if ((await portFree(p)) && (await portFree(p + 1))) out.push(p);
  if (out.length < n) throw new Error('Not enough free emulator ports (5554-5680). Close other emulators.');
  return out;
}

class EmulatorProcess {
  constructor(env, avd, port, { gpu = 'swiftshader_indirect', ramMB, window = false } = {}) { this.env = env; this.avd = avd; this.port = port; this.serial = 'emulator-' + port; this.opts = { gpu, ramMB, window }; this.child = null; this.tail = []; this.exited = false; }
  start() {
    const args = ['-avd', this.avd, '-port', String(this.port), '-read-only', '-no-snapshot-save', '-no-audio', '-no-boot-anim', '-gpu', this.opts.gpu];
    if (!this.opts.window) args.push('-no-window');
    if (this.opts.ramMB) args.push('-memory', String(this.opts.ramMB));
    this.child = spawnLong(this.env.emulator, args, { env: { ...process.env, ANDROID_SDK_ROOT: this.env.sdk, ANDROID_HOME: this.env.sdk } });
    const keep = (d) => { this.tail.push(...d.toString().split(/\r?\n/).filter(Boolean)); if (this.tail.length > 40) this.tail.splice(0, this.tail.length - 40); };
    this.child.stdout.on('data', keep); this.child.stderr.on('data', keep);
    this.child.on('exit', () => { this.exited = true; });
    this.child.on('error', (e) => { this.tail.push(String(e.message)); this.exited = true; });
    return new Device(this.env, this.serial);
  }
  async stop() {
    if (!this.child) return;
    try { await run(this.env.adb, ['-s', this.serial, 'emu', 'kill'], { timeout: 8000 }); } catch (_) {}
    for (let i = 0; i < 15 && !this.exited; i++) await sleep(300);
    if (!this.exited) killTree(this.child);
    this.child = null;
  }
}

module.exports = { Device, EmulatorProcess, allocatePorts };
