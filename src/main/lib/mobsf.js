'use strict';
// Optional integration with a MobSF server you run yourself (REST API). Findings are imported as-is.
const fs = require('fs');
const path = require('path');

async function api(base, key, pathPart, init = {}) {
  const r = await fetch(base.replace(/\/+$/, '') + pathPart, { ...init, headers: { Authorization: key, ...(init.headers || {}) } });
  if (!r.ok) throw new Error('MobSF ' + pathPart + ' returned HTTP ' + r.status);
  return r.json();
}

const sev = (s) => { s = String(s || '').toLowerCase(); return s === 'high' || s === 'critical' ? 'high' : s === 'warning' || s === 'medium' ? 'medium' : s === 'good' || s === 'secure' ? null : s === 'info' ? 'info' : 'low'; };

function toFindings(report) {
  const out = [];
  const add = (title, severity, detail, cat) => { const s = sev(severity); if (s) out.push({ source: 'mobsf', id: 'mobsf:' + out.length, severity: s, category: cat || 'other', owasp: null, title: String(title).slice(0, 160), detail: String(detail || '').slice(0, 400) }); };
  const mf = report.manifest_analysis && (report.manifest_analysis.manifest_findings || report.manifest_analysis);
  if (Array.isArray(mf)) mf.forEach((f) => add(f.title || f.name || f.rule, f.severity, f.description));
  const ca = report.code_analysis && (report.code_analysis.findings || report.code_analysis);
  if (ca && typeof ca === 'object') Object.entries(ca).forEach(([rule, f]) => { const md = f.metadata || f; add(md.description || rule, md.severity, (md.cwe || '') + ' ' + (md['owasp-mobile'] || '')); });
  const ns = report.network_security && (report.network_security.network_findings || report.network_security);
  if (Array.isArray(ns)) ns.forEach((f) => add(f.description || f.title, f.severity, (f.scope || []).join(', ')));
  if (Array.isArray(report.secrets)) report.secrets.slice(0, 20).forEach((s) => add('Possible hard-coded secret', 'high', String(s).slice(0, 60) + '…', 'hardcoded-secret'));
  return out;
}

async function scan(settings, file, log = () => {}) {
  const { mobsfUrl: base, mobsfKey: key } = settings;
  if (!base || !key) throw new Error('MobSF URL and API key are required.');
  log('Uploading to MobSF…');
  const form = new FormData(); form.append('file', new Blob([fs.readFileSync(file)]), path.basename(file));
  const up = await api(base, key, '/api/v1/upload', { method: 'POST', body: form });
  log('MobSF is analysing…');
  const body = new URLSearchParams({ hash: up.hash, scan_type: up.scan_type, file_name: up.file_name });
  const rep = await api(base, key, '/api/v1/scan', { method: 'POST', body, headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });
  return toFindings(rep);
}

module.exports = { scan, toFindings };
