'use strict';
// Parses `adb logcat -d -v threadtime` output for crashes and ANRs of one package.

function parseLogcat(text, pkg) {
  const lines = text.split(/\r?\n/);
  const events = [];
  const esc = pkg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const procRe = new RegExp('Process: ' + esc + '(?::[\\w.]+)?,');
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (/FATAL EXCEPTION/.test(l)) {
      // gather following AndroidRuntime lines
      const body = [];
      for (let j = i + 1; j < lines.length && j < i + 60; j++) {
        const m = lines[j].match(/AndroidRuntime\s*:\s?(.*)$/) || lines[j].match(/E AndroidRuntime: (.*)$/);
        if (!m) break; body.push(m[1]);
      }
      if (body.some((b) => procRe.test(b))) {
        const exLine = body.find((b) => /^[\w.$]+(Exception|Error)(:|$)/.test(b.trim()) || /^Caused by:/.test(b.trim())) || body[1] || 'Unknown crash';
        const frames = body.filter((b) => /^\s*at /.test(b)).map((b) => b.trim().replace(/\(.*\)$/, ''));
        const ex = exLine.trim().replace(/^Caused by:\s*/, '');
        const cls = ex.split(':')[0];
        const appFrames = frames.filter((f) => f.includes(pkg)).slice(0, 2);
        const top = (appFrames.length ? appFrames : frames.slice(0, 2));
        events.push({ type: 'crash', cls, message: ex.slice(cls.length + 1).trim().slice(0, 160), frames: top, signature: cls + ' @ ' + (top[0] || '?') + (top[1] ? ' < ' + top[1] : ''), raw: body.slice(0, 14).join('\n') });
      }
    } else if (new RegExp('ANR in ' + esc + '\\b').test(l)) {
      const reason = (lines.slice(i, i + 6).find((x) => /Reason:/.test(x)) || '').replace(/^.*Reason:\s*/, '').trim();
      events.push({ type: 'anr', cls: 'ANR', message: reason || 'Application not responding', frames: [], signature: 'ANR: ' + (reason || 'not responding').replace(/\d+/g, 'N').slice(0, 80), raw: lines.slice(i, i + 6).join('\n') });
    } else if (/Fatal signal \d+ \((SIG\w+)\).*>>> (\S+) <<</.test(l) && new RegExp('>>> ' + esc).test(l)) {
      const sig = l.match(/Fatal signal \d+ \((SIG\w+)\)/)[1];
      events.push({ type: 'native', cls: 'Native ' + sig, message: l.trim().slice(0, 200), frames: [], signature: 'Native crash ' + sig, raw: l.trim() });
    } else if (/lowmemorykiller|lmkd.*[Kk]illing/.test(l) && l.includes(pkg)) {
      events.push({ type: 'lmk', cls: 'Killed by system', message: 'Process killed under memory pressure', frames: [], signature: 'LMK', raw: l.trim() });
    }
  }
  // de-duplicate identical consecutive crash signatures within one log
  const seen = new Set();
  return events.filter((e) => { const k = e.type + e.signature; if (seen.has(k)) return false; seen.add(k); return true; });
}

function parseInstallFailure(out) {
  const m = out.match(/Failure \[([A-Z_]+)(?::\s*([^\]]*))?\]/);
  if (m) return m[1];
  if (/Success/.test(out)) return null;
  const e = out.match(/(INSTALL_[A-Z_]+)/); if (e) return e[1];
  return out.trim().split(/\r?\n/).pop().slice(0, 120) || 'UNKNOWN';
}

function parseStartTime(out) {
  const m = out.match(/TotalTime:\s*(\d+)/);
  const err = /Error type|Error:|Exception|does not exist|Activity class .* does not exist/i.test(out);
  return { ms: m ? +m[1] : null, error: m ? false : err, raw: out.trim().slice(0, 300) };
}

module.exports = { parseLogcat, parseInstallFailure, parseStartTime };
