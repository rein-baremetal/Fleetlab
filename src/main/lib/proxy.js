'use strict';
// A small HTTP(S) forward proxy that logs what the app talks to, and can chain to an upstream proxy
// (for region testing). Plain HTTP requests are fully visible. HTTPS appears as CONNECT host:port only.
const http = require('http');
const net = require('net');

function parseAddr(s) {
  const m = String(s || '').trim().match(/^(?:([^@\s]+)@)?([A-Za-z0-9.-]+):(\d{2,5})$/);
  return m ? { auth: m[1] || null, host: m[2], port: +m[3] } : null;
}

class LoggingProxy {
  constructor() { this.server = null; this.port = 0; this.upstream = null; this.runId = null; this.events = []; this.maxEvents = 20000; }

  start(port = 0) {
    return new Promise((resolve, reject) => {
      this.server = http.createServer((req, res) => this._http(req, res));
      this.server.on('connect', (req, sock, head) => this._connect(req, sock, head));
      this.server.on('error', reject);
      this.server.listen(port, '0.0.0.0', () => { this.port = this.server.address().port; resolve(this.port); });
    });
  }
  stop() { return new Promise((r) => { if (!this.server) return r(); this.server.close(() => r()); this.server.closeAllConnections && this.server.closeAllConnections(); }); }
  setUpstream(addr) { this.upstream = addr ? parseAddr(addr) : null; }
  setRun(id) { this.runId = id; }

  _log(e) { if (this.events.length < this.maxEvents) this.events.push({ t: Date.now(), run: this.runId, upstream: this.upstream ? this.upstream.host + ':' + this.upstream.port : null, ...e }); }

  _http(req, res) {
    let u;
    try { u = new URL(req.url); } catch (_) { res.writeHead(400); return res.end('bad request'); }
    const sensitive = /([?&])(token|access_token|password|passwd|secret|api_key|apikey|auth|session)=/i.test(u.search) || /^authorization$/im.test(Object.keys(req.headers).join('\n'));
    this._log({ kind: 'http', method: req.method, host: u.hostname, port: +u.port || 80, path: u.pathname, sensitive, query: u.search ? u.search.slice(0, 120) : '' });
    const target = this.upstream ? { host: this.upstream.host, port: this.upstream.port, path: req.url } : { host: u.hostname, port: +u.port || 80, path: u.pathname + u.search };
    const headers = { ...req.headers }; delete headers['proxy-connection'];
    if (this.upstream && this.upstream.auth) headers['proxy-authorization'] = 'Basic ' + Buffer.from(this.upstream.auth).toString('base64');
    const up = http.request({ host: target.host, port: target.port, method: req.method, path: target.path, headers, timeout: 20000 }, (ur) => { res.writeHead(ur.statusCode, ur.headers); ur.pipe(res); });
    up.on('timeout', () => up.destroy(new Error('timeout')));
    up.on('error', () => { if (!res.headersSent) res.writeHead(502); res.end(); });
    req.pipe(up);
  }

  _connect(req, client, head) {
    const [host, portS] = req.url.split(':'); const port = +portS || 443;
    this._log({ kind: 'connect', host, port });
    const done = (srv) => { client.write('HTTP/1.1 200 Connection Established\r\n\r\n'); if (head && head.length) srv.write(head); srv.pipe(client); client.pipe(srv); };
    const fail = () => { try { client.write('HTTP/1.1 502 Bad Gateway\r\n\r\n'); } catch (_) {} client.destroy(); };
    if (!this.upstream) {
      const srv = net.connect(port, host, () => done(srv));
      srv.setTimeout(20000, () => srv.destroy()); srv.on('error', fail); client.on('error', () => srv.destroy());
      return;
    }
    const up = net.connect(this.upstream.port, this.upstream.host, () => {
      let hdr = 'CONNECT ' + host + ':' + port + ' HTTP/1.1\r\nHost: ' + host + ':' + port + '\r\n';
      if (this.upstream.auth) hdr += 'Proxy-Authorization: Basic ' + Buffer.from(this.upstream.auth).toString('base64') + '\r\n';
      up.write(hdr + '\r\n');
    });
    let acc = Buffer.alloc(0);
    const onData = (d) => {
      acc = Buffer.concat([acc, d]);
      const i = acc.indexOf('\r\n\r\n'); if (i < 0) return;
      up.removeListener('data', onData);
      if (/^HTTP\/1\.[01] 200/.test(acc.toString('latin1', 0, 15))) {
        const rest = acc.subarray(i + 4);
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (rest.length) client.write(rest);
        if (head && head.length) up.write(head);
        up.pipe(client); client.pipe(up);
      } else fail();
    };
    up.on('data', onData); up.setTimeout(20000, () => up.destroy()); up.on('error', fail); client.on('error', () => up.destroy());
  }

  summary() {
    const hosts = new Map(); const cleartext = []; const seen = new Set();
    for (const e of this.events) {
      const h = hosts.get(e.host) || { host: e.host, https: 0, http: 0 }; if (e.kind === 'connect') h.https++; else h.http++; hosts.set(e.host, h);
      if (e.kind === 'http' && !/^(localhost|127\.|10\.0\.2\.|192\.168\.)/.test(e.host)) {
        const k = e.method + ' ' + e.host + e.path; if (seen.has(k)) continue; seen.add(k);
        cleartext.push({ method: e.method, host: e.host, path: e.path, sensitive: e.sensitive, query: e.query });
      }
    }
    return { hosts: [...hosts.values()].sort((a, b) => (b.https + b.http) - (a.https + a.http)), cleartext: cleartext.slice(0, 200), total: this.events.length };
  }
}

/** Check one "ip:port" proxy by requesting testUrl through it. */
function checkProxy(addr, testUrl, timeoutMs = 5000) {
  const p = parseAddr(addr);
  if (!p) return Promise.resolve({ addr, ok: false, note: 'Not in host:port format' });
  return new Promise((resolve) => {
    const t0 = Date.now(); let settled = false;
    const finish = (r) => { if (!settled) { settled = true; resolve({ addr, ...r }); } };
    let u; try { u = new URL(testUrl); } catch (_) { return finish({ ok: false, note: 'Test address is not a valid URL' }); }
    const headers = { Host: u.host, Connection: 'close' };
    if (p.auth) headers['Proxy-Authorization'] = 'Basic ' + Buffer.from(p.auth).toString('base64');
    const req = http.request({ host: p.host, port: p.port, method: 'GET', path: testUrl, headers, timeout: timeoutMs }, (res) => {
      res.resume();
      const ok = res.statusCode < 500 && res.statusCode !== 407 && res.statusCode !== 403;
      finish({ ok, ms: Date.now() - t0, note: ok ? 'Answered through the proxy (HTTP ' + res.statusCode + ')' : 'Proxy replied HTTP ' + res.statusCode });
    });
    req.on('timeout', () => { req.destroy(); finish({ ok: false, note: 'No reply within ' + timeoutMs / 1000 + ' s' }); });
    req.on('error', (e) => finish({ ok: false, note: 'Connection failed: ' + (e.code || e.message) }));
    req.end();
  });
}

async function checkProxies(lines, testUrl, concurrency = 8) {
  const list = lines.map((l) => l.trim()).filter(Boolean).slice(0, 50);
  const out = new Array(list.length); let i = 0;
  await Promise.all(Array.from({ length: Math.min(concurrency, list.length) }, async () => { while (i < list.length) { const k = i++; out[k] = await checkProxy(list[k], testUrl); } }));
  return out;
}

module.exports = { LoggingProxy, checkProxy, checkProxies, parseAddr };
