'use strict';
// Greedy all-pairs (pairwise) covering-array generator. Every pair of values across any two
// factors appears in at least one generated case, using far fewer cases than the full product.
const { shuffle } = require('./util');

/** factors: [{name, values:[...]}] -> [{[name]: value}] */
function pairwise(factors) {
  const f = factors.filter((x) => x.values.length > 0);
  if (!f.length) return [];
  if (f.length === 1) return f[0].values.map((v) => ({ [f[0].name]: v }));
  const key = (i, a, j, b) => i + ':' + a + '|' + j + ':' + b;
  const uncovered = new Set();
  for (let i = 0; i < f.length; i++) for (let j = i + 1; j < f.length; j++)
    for (let a = 0; a < f[i].values.length; a++) for (let b = 0; b < f[j].values.length; b++) uncovered.add(key(i, a, j, b));
  const cases = [];
  while (uncovered.size) {
    // seed with a random uncovered pair
    const seed = [...uncovered][Math.floor(Math.random() * uncovered.size)];
    const [l, r] = seed.split('|'); const [i, a] = l.split(':').map(Number); const [j, b] = r.split(':').map(Number);
    const pick = new Array(f.length).fill(-1); pick[i] = a; pick[j] = b;
    const order = shuffle(f.map((_, k) => k).filter((k) => pick[k] < 0));
    for (const k of order) {
      let best = [], bestScore = -1;
      for (let v = 0; v < f[k].values.length; v++) {
        let score = 0;
        for (let m = 0; m < f.length; m++) {
          if (pick[m] < 0 || m === k) continue;
          const kk = m < k ? key(m, pick[m], k, v) : key(k, v, m, pick[m]);
          if (uncovered.has(kk)) score++;
        }
        if (score > bestScore) { bestScore = score; best = [v]; } else if (score === bestScore) best.push(v);
      }
      pick[k] = best[Math.floor(Math.random() * best.length)];
    }
    for (let x = 0; x < f.length; x++) for (let y = x + 1; y < f.length; y++) uncovered.delete(key(x, pick[x], y, pick[y]));
    cases.push(Object.fromEntries(f.map((fa, k) => [fa.name, fa.values[pick[k]]])));
  }
  return cases;
}

/**
 * Build `total` run plans: repeated pairwise suites (fresh randomisation each time), ordered so that
 * early runs are gentle and later runs use more hostile conditions ("widening gradually").
 */
function planRuns({ devices, chaosKeys, personas, proxies, total }) {
  const factors = [{ name: 'device', values: devices }, { name: 'persona', values: personas }];
  if (proxies && proxies.length) factors.push({ name: 'proxy', values: proxies });
  for (const k of chaosKeys) factors.push({ name: 'chaos:' + k, values: [false, true] });
  const runs = [];
  let guard = 0;
  while (runs.length < total && guard++ < 10000) runs.push(...shuffle(pairwise(factors)));
  const plans = runs.slice(0, total).map((c) => {
    const chaos = chaosKeys.filter((k) => c['chaos:' + k]);
    return { device: c.device, persona: c.persona, proxy: c.proxy || null, chaos };
  });
  // widening: sort by number of simultaneous problems (stable within a level)
  const buckets = new Map();
  plans.forEach((p) => { const n = p.chaos.length; if (!buckets.has(n)) buckets.set(n, []); buckets.get(n).push(p); });
  const ordered = [...buckets.keys()].sort((a, b) => a - b).flatMap((n) => buckets.get(n));
  return ordered.map((p, i) => ({ ...p, index: i }));
}

module.exports = { pairwise, planRuns };
