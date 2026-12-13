'use strict';
const { sleep, rand, randInt } = require('./util');

const CHAOS_KEYS = ['Network drops to 2G', 'Low memory', 'Permission denied', 'Call interrupts the flow', 'Large text and right-to-left', 'Airplane mode mid-download'];

async function reset(dev) {
  await Promise.all([
    dev.sh('settings put system font_scale 1.0'),
    dev.sh('settings put global debug.force_rtl 0; setprop debug.force_rtl 0'),
    dev.sh('cmd connectivity airplane-mode disable; svc wifi enable; svc data enable'),
    dev.emu('network speed full'), dev.emu('network delay none'), dev.emu('gsm cancel 5551234567'),
  ]);
}

/** Conditions applied before the app launches. */
async function applyStart(dev, chaos, ctx) {
  if (chaos.includes('Network drops to 2G')) { await dev.emu('network speed gsm'); await dev.emu('network delay gprs'); }
  if (chaos.includes('Large text and right-to-left')) {
    await dev.sh('settings put system font_scale 1.3');
    await dev.sh('settings put global debug.force_rtl 1; setprop debug.force_rtl 1');
  }
  if (chaos.includes('Permission denied')) {
    for (const p of ctx.runtimePerms || []) await dev.sh(`pm revoke ${ctx.pkg} ${p}`);
  }
}

/** Events fired while the app is running: [{atMs, name, fn}] */
function midRunEvents(dev, chaos, ctx, durationMs) {
  const ev = [];
  const at = (a, b) => Math.floor(rand(a, b) * durationMs);
  if (chaos.includes('Network drops to 2G')) ev.push({ atMs: at(0.25, 0.6), name: 'network flap', fn: async () => { await dev.sh('svc wifi disable; svc data disable'); await sleep(randInt(2500, 5000)); await dev.sh('svc wifi enable; svc data enable'); } });
  if (chaos.includes('Airplane mode mid-download')) ev.push({ atMs: at(0.3, 0.55), name: 'airplane mode', fn: async () => {
    const r = await dev.sh('cmd connectivity airplane-mode enable', { stderr: true });
    if (/error|exception|unknown/i.test(r)) await dev.sh('svc wifi disable; svc data disable');
    await sleep(randInt(3000, 6000));
    await dev.sh('cmd connectivity airplane-mode disable; svc wifi enable; svc data enable');
  } });
  if (chaos.includes('Call interrupts the flow')) ev.push({ atMs: at(0.35, 0.65), name: 'incoming call', fn: async () => { await dev.emu('gsm call 5551234567'); await sleep(randInt(3000, 7000)); await dev.emu('gsm cancel 5551234567'); } });
  if (chaos.includes('Low memory')) {
    ev.push({ atMs: at(0.2, 0.4), name: 'trim memory', fn: async () => { await dev.sh(`am send-trim-memory ${ctx.pkg} RUNNING_CRITICAL`); } });
    ev.push({ atMs: at(0.55, 0.8), name: 'process death + restore', fn: async () => {
      await dev.sh('input keyevent KEYCODE_HOME'); await sleep(900);
      await dev.sh(`am send-trim-memory ${ctx.pkg} COMPLETE`); await dev.sh(`am kill ${ctx.pkg}`); await sleep(1200);
      ctx.expectDeath = true;
      await dev.sh(`monkey -p ${ctx.pkg} -c android.intent.category.LAUNCHER 1`);
    } });
  }
  return ev.sort((a, b) => a.atMs - b.atMs);
}

module.exports = { CHAOS_KEYS, reset, applyStart, midRunEvents };
