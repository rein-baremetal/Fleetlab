'use strict';
const { contextBridge, ipcRenderer, webUtils } = require('electron');

const call = async (ch, ...a) => { const r = await ipcRenderer.invoke(ch, ...a); if (!r.ok) throw new Error(r.error); return r.data; };
const on = (ch, cb) => { const h = (_e, p) => cb(p); ipcRenderer.on(ch, h); return () => ipcRenderer.removeListener(ch, h); };

contextBridge.exposeInMainWorld('fleet', {
  pathFor: (file) => webUtils.getPathForFile(file),
  getSettings: () => call('settings:get'), setSettings: (p) => call('settings:set', p),
  checkEnv: () => call('env:check'), downloadBundletool: () => call('env:downloadBundletool'),
  pickFile: () => call('file:pick'), pickFolder: () => call('folder:pick'), inspect: (f) => call('app:inspect', f),
  devices: () => call('devices:status'), slots: (p) => call('devices:slots', p), provision: (ids) => call('devices:provision', ids),
  checkProxies: (lines) => call('proxy:check', lines),
  startScan: (cfg) => call('scan:start', cfg), stopScan: () => call('scan:stop'),
  history: () => call('history:list'), getReport: (id) => call('history:get', id), deleteReport: (id) => call('history:delete', id),
  exportReport: (id, kind) => call('report:export', id, kind), openReports: () => call('reports:open'),
  benchGet: () => call('bench:get'), benchRun: (folder) => call('bench:run', folder),
  on,
});
