'use strict';
// Drives the app like a person: reads the screen with uiautomator, picks things to tap, scrolls,
// types and goes back, with varied timing and landing points when "natural input" is on.
const { sleep, rand, randInt, gauss, pick } = require('./util');

const PERSONAS = {
  'Impatient user': { pause: [70, 420], back: 0.2, swipe: 0.28, type: 0.08, systematic: false, longPress: 0.03 },
  'First-timer': { pause: [700, 2300], back: 0.05, swipe: 0.35, type: 0.55, systematic: false, longPress: 0.02 },
  'Taps everything': { pause: [140, 500], back: 0.07, swipe: 0.08, type: 0.3, systematic: true, longPress: 0.0 },
};

const TEXTS = ['john', 'maria.k', 'test@example.com', 'a.very.long.email.address.for.testing@example.co.ke', '12345', '0', '-1', '99999999999', '254712345678', 'Hello%sWorld', 'x'.repeat(300), 'O\'Neil', 'password123', '000000'];

function parseNodes(xml) {
  const nodes = [];
  const re = /<node\s+([^>]*?)\/?>/g; let m;
  while ((m = re.exec(xml))) {
    const a = {}; const ar = /([\w-]+)="([^"]*)"/g; let x;
    while ((x = ar.exec(m[1]))) a[x[1]] = x[2];
    const b = (a.bounds || '').match(/\[(\d+),(\d+)\]\[(\d+),(\d+)\]/);
    if (!b) continue;
    nodes.push({ pkg: a.package || '', cls: a.class || '', text: a.text || '', desc: a['content-desc'] || '', id: a['resource-id'] || '',
      clickable: a.clickable === 'true', enabled: a.enabled !== 'false', scrollable: a.scrollable === 'true', password: a.password === 'true',
      x1: +b[1], y1: +b[2], x2: +b[3], y2: +b[4], get w() { return this.x2 - this.x1; }, get h() { return this.y2 - this.y1; } });
  }
  return nodes;
}

async function dump(dev) {
  const out = await dev.sh('uiautomator dump /sdcard/fl.xml >/dev/null 2>&1; cat /sdcard/fl.xml', { timeout: 20000 });
  const i = out.indexOf('<?xml');
  return i >= 0 ? parseNodes(out.slice(i)) : [];
}

function findButton(nodes, re) { return nodes.find((n) => n.enabled && (re.test(n.text) || re.test(n.desc)) && n.w > 0 && n.h > 0); }

async function tap(dev, n, human, size) {
  let x = (n.x1 + n.x2) / 2, y = (n.y1 + n.y2) / 2;
  if (human) { x += gauss() * n.w * 0.12; y += gauss() * n.h * 0.12; }
  x = Math.max(n.x1 + 2, Math.min(n.x2 - 2, Math.round(x))); y = Math.max(n.y1 + 2, Math.min(n.y2 - 2, Math.round(y)));
  x = Math.max(1, Math.min(size.w - 1, x)); y = Math.max(1, Math.min(size.h - 1, y));
  return dev.sh(`input tap ${x} ${y}`);
}

async function swipe(dev, size, human) {
  const down = Math.random() < 0.72;                 // finger moves up to scroll down
  const x = Math.round(size.w * (human ? rand(0.3, 0.7) : 0.5));
  const span = size.h * (human ? rand(0.3, 0.6) : 0.45);
  const cy = size.h * (human ? rand(0.45, 0.6) : 0.55);
  const y1 = Math.round(down ? cy + span / 2 : cy - span / 2), y2 = Math.round(down ? cy - span / 2 : cy + span / 2);
  const x2 = human ? Math.round(x + gauss() * size.w * 0.03) : x;
  const dur = human ? randInt(180, 650) : 300;
  return dev.sh(`input swipe ${x} ${y1} ${x2} ${y2} ${dur}`);
}

async function typeInto(dev, node, human, size) {
  await tap(dev, node, human, size); await sleep(human ? randInt(250, 700) : 250);
  const text = pick(TEXTS).replace(/ /g, '%s');
  if (!human) return dev.sh(`input text ${text}`);
  // type in short bursts with an uneven rhythm
  for (let i = 0; i < text.length; ) {
    const n = randInt(1, 4); await dev.sh(`input text ${text.slice(i, i + n)}`); i += n;
    await sleep(Math.max(30, 90 + gauss() * 70));
  }
  if (Math.random() < 0.5) await dev.sh('input keyevent KEYCODE_ENTER');
}

/**
 * Run one session. Returns {actions, dialogs, restarts, died}.
 * ctx: {pkg, denyPermissions, human, personaName, expectDeath}
 */
async function drive(dev, ctx, durationMs, events, isStopped) {
  const P = PERSONAS[ctx.personaName] || PERSONAS['Impatient user'];
  const size = await dev.screenSize();
  const t0 = Date.now(); const taps = new Map();
  const stats = { actions: 0, dialogs: 0, restarts: 0, died: false };
  let nextEv = 0, sinceAlive = 0;
  while (Date.now() - t0 < durationMs && !isStopped()) {
    const elapsed = Date.now() - t0;
    while (nextEv < events.length && events[nextEv].atMs <= elapsed) { const ev = events[nextEv++]; try { await ev.fn(); } catch (_) {} }
    if (++sinceAlive >= 4) {
      sinceAlive = 0;
      if (!(await dev.pid(ctx.pkg))) {
        if (ctx.expectDeath) { ctx.expectDeath = false; stats.restarts++; await dev.sh(`monkey -p ${ctx.pkg} -c android.intent.category.LAUNCHER 1`); await sleep(2500); }
        else { stats.died = true; break; }
      }
    }
    const nodes = await dump(dev);
    stats.actions++;
    if (!nodes.length) { await sleep(500); await dev.sh('input keyevent KEYCODE_BACK'); continue; }
    const fg = nodes[0].pkg;
    if (fg && fg !== ctx.pkg) {
      stats.dialogs++;
      if (/permissioncontroller|packageinstaller/.test(fg)) {
        const btn = ctx.denyPermissions ? findButton(nodes, /^(don.t allow|deny|no)/i) : findButton(nodes, /^(allow|while using|only this time|ok)/i);
        if (btn) await tap(dev, btn, ctx.human, size); else await dev.sh('input keyevent KEYCODE_BACK');
      } else if (fg === 'android' || /systemui|google\.android\.gms/.test(fg)) {
        const btn = findButton(nodes, /^(close app|wait|ok|dismiss|cancel)/i);
        if (btn) await tap(dev, btn, ctx.human, size); else await dev.sh('input keyevent KEYCODE_BACK');
      } else {
        stats.restarts++; await dev.sh(`monkey -p ${ctx.pkg} -c android.intent.category.LAUNCHER 1`); await sleep(1800);
      }
      await sleep(400); continue;
    }
    const inApp = nodes.filter((n) => n.pkg === ctx.pkg && n.enabled && n.w > 4 && n.h > 4 && n.x2 > 0 && n.y2 > 0);
    const edits = inApp.filter((n) => /EditText/.test(n.cls) && !n.password);
    const clickable = inApp.filter((n) => n.clickable && !/EditText/.test(n.cls));
    const r = Math.random();
    if (edits.length && r < P.type) await typeInto(dev, pick(edits), ctx.human, size);
    else if (r < P.type + P.back) await dev.sh('input keyevent KEYCODE_BACK');
    else if (r < P.type + P.back + P.swipe || !clickable.length) await swipe(dev, size, ctx.human);
    else {
      let target;
      if (P.systematic) { clickable.sort((a, b) => (taps.get(a.id + a.text + a.x1 + a.y1) || 0) - (taps.get(b.id + b.text + b.x1 + b.y1) || 0)); target = clickable[0]; }
      else target = pick(clickable);
      const k = target.id + target.text + target.x1 + target.y1; taps.set(k, (taps.get(k) || 0) + 1);
      if (ctx.human && Math.random() < P.longPress) await dev.sh(`input swipe ${Math.round((target.x1 + target.x2) / 2)} ${Math.round((target.y1 + target.y2) / 2)} ${Math.round((target.x1 + target.x2) / 2)} ${Math.round((target.y1 + target.y2) / 2)} ${randInt(500, 1100)}`);
      else await tap(dev, target, ctx.human, size);
      if (ctx.personaName === 'Impatient user' && ctx.human && Math.random() < 0.15) await tap(dev, target, true, size); // double-tap
    }
    const [lo, hi] = P.pause;
    await sleep(ctx.human ? Math.round(Math.exp(Math.log(lo) + Math.random() * (Math.log(hi) - Math.log(lo)))) : 300);
  }
  return stats;
}

module.exports = { drive, parseNodes, PERSONAS };
