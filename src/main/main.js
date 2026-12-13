'use strict';
const { app, BrowserWindow, ipcMain, dialog, shell } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { Store, ensureDir } = require('./lib/util');
const envLib = require('./lib/env');
const { inspectPackage } = require('./lib/apk');
const devicesLib = require('./lib/devices');
const { checkProxies } = require('./lib/proxy');
const { Scan } = require('./lib/scanner');
const reportLib = require('./lib/report');
const bench = require('./lib/bench');
const { downloadBundletool } = require('./lib/bundletool');

let win = null, store, scansStore, currentScan = null, cachedApp = null, envCache = null;
const DEFAULTS = { sdkPath: '', javaHome: '', bundletoolPath: '', mobsfUrl: '', mobsfKey: '', proxyTestUrl: 'http://connectivitycheck.gstatic.com/generate_204', gpu: 'swiftshader_indirect', abi: 'x86_64' };
const settings = () => ({ ...DEFAULTS, ...store.read('settings.json', {}) });
const resourcesDir = () => (app.isPackaged ? path.join(process.resourcesPath, 'resources') : path.join(__dirname, '..', '..', 'resources'));
const send = (ch, payload) => { if (win && !win.isDestroyed()) win.webContents.send(ch, payload); };

async function getEnv(force) { if (!envCache || force) envCache = await envLib.detect(settings(), resourcesDir(), app.getPath('userData')); return envCache; }

function createWindow() {
  win = new BrowserWindow({ width: 1240, height: 800, minWidth: 900, minHeight: 600, backgroundColor: '#1c1c1e', title: 'FleetLab', autoHideMenuBar: true,
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, nodeIntegration: false, sandbox: false } });
  win.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  win.webContents.setWindowOpenHandler(({ url }) => { if (/^https?:/.test(url)) shell.openExternal(url); return { action: 'deny' }; });
}

function handle(name, fn) { ipcMain.handle(name, async (_e, ...args) => { try { return { ok: true, data: await fn(...args) }; } catch (e) { return { ok: false, error: String(e && e.message || e) }; } }); }

app.whenReady().then(() => {
  store = new Store(path.join(app.getPath('userData'), 'data'));
  scansStore = new Store(path.join(app.getPath('userData'), 'scans'));
  ensureDir(path.join(app.getPath('documents'), 'FleetLab Reports'));

  handle('settings:get', () => settings());
  handle('settings:set', (patch) => { store.write('settings.json', { ...settings(), ...patch }); envCache = null; return settings(); });
  handle('env:check', () => getEnv(true));
  handle('env:downloadBundletool', async () => { const p = await downloadBundletool(app.getPath('userData')); envCache = null; return p; });
  handle('file:pick', async () => {
    const r = await dialog.showOpenDialog(win, { title: 'Choose an app', properties: ['openFile'], filters: [{ name: 'Android app', extensions: ['apk', 'aab'] }] });
    return r.canceled ? null : r.filePaths[0];
  });
  handle('folder:pick', async () => { const r = await dialog.showOpenDialog(win, { properties: ['openDirectory'] }); return r.canceled ? null : r.filePaths[0]; });
  handle('app:inspect', (file) => {
    cachedApp = inspectPackage(file, { onStage: (s) => send('inspect:stage', s) });
    return cachedApp;
  });
  handle('devices:status', async () => devicesLib.status(await getEnv(), settings().abi));
  handle('devices:slots', async (p) => devicesLib.effectiveSlots({ ...p, cpus: os.cpus().length }));
  handle('devices:provision', async (ids) => {
    const env = await getEnv(true);
    const list = devicesLib.allDevices().filter((d) => ids.includes(d.id));
    await devicesLib.provision(env, list, { abi: settings().abi, log: (m) => send('provision:log', m) });
    return devicesLib.status(await getEnv(true), settings().abi);
  });
  handle('proxy:check', (lines) => checkProxies(lines, settings().proxyTestUrl));

  handle('scan:start', async (cfg) => {
    if (currentScan) throw new Error('A scan is already running.');
    if (!cachedApp) throw new Error('Choose an app first.');
    const env = await getEnv(true);
    const prev = loadHistory().filter((h) => h.app.package === cachedApp.package).sort((a, b) => a.finishedAt - b.finishedAt).map((h) => scansStore.read(h.file, null)).filter(Boolean);
    const ranking = store.read('benchmark.json', null);
    const scan = new Scan({ env, settings: settings(), userDataDir: app.getPath('userData'), cfg, app: cachedApp, previous: prev, ranking });
    currentScan = scan;
    scan.on('log', (m) => send('scan:log', m));
    scan.on('progress', (p) => send('scan:progress', p));
    scan.start().then((report) => {
      scansStore.write(report.id + '.json', report);
      send('scan:done', { id: report.id });
    }).catch((e) => send('scan:error', String(e.message || e))).finally(() => { currentScan = null; });
    return { id: scan.id };
  });
  handle('scan:stop', () => { if (currentScan) currentScan.stop(); return true; });

  const loadHistory = () => scansStore.list().map((f) => { const r = scansStore.read(f, null); return r && { file: f, id: r.id, finishedAt: r.finishedAt, app: r.app, totals: r.totals, halted: !!r.halted }; }).filter(Boolean).sort((a, b) => b.finishedAt - a.finishedAt);
  handle('history:list', () => loadHistory());
  handle('history:get', (id) => scansStore.read(id + '.json', null));
  handle('history:delete', (id) => { scansStore.remove(id + '.json'); return true; });
  handle('report:export', async (id, kind) => {
    const r = scansStore.read(id + '.json', null); if (!r) throw new Error('Report not found');
    const dir = path.join(app.getPath('documents'), 'FleetLab Reports');
    const base = `${r.app.package}-${new Date(r.createdAt).toISOString().slice(0, 16).replace(/[:T]/g, '-')}`;
    const file = path.join(dir, base + (kind === 'json' ? '.json' : '.html'));
    fs.writeFileSync(file, kind === 'json' ? JSON.stringify(r, null, 2) : reportLib.toHtml(r));
    shell.showItemInFolder(file);
    return file;
  });
  handle('reports:open', () => shell.openPath(path.join(app.getPath('documents'), 'FleetLab Reports')));
  handle('bench:get', () => store.read('benchmark.json', null));
  handle('bench:run', async (folder) => {
    const res = await bench.run(folder, settings(), (m) => send('bench:log', m));
    store.write('benchmark.json', res); return res;
  });

  createWindow();
  app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
});

app.on('before-quit', () => { if (currentScan) currentScan.stop(); });
app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
