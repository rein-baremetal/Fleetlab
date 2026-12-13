// Downloads bundletool into ./resources so electron-builder packs it into the exe.
const https = require('https');
const fs = require('fs');
const path = require('path');

const VERSION = process.env.BUNDLETOOL_VERSION || '1.18.1';
const URL = `https://github.com/google/bundletool/releases/download/${VERSION}/bundletool-all-${VERSION}.jar`;
const OUT = path.join(__dirname, '..', 'resources', 'bundletool.jar');

function get(url, redirects = 0) {
  return new Promise((resolve, reject) => {
    https.get(url, { headers: { 'User-Agent': 'fleetlab' } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirects < 8) {
        res.resume();
        return resolve(get(res.headers.location, redirects + 1));
      }
      if (res.statusCode !== 200) return reject(new Error('HTTP ' + res.statusCode + ' for ' + url));
      resolve(res);
    }).on('error', reject);
  });
}

(async () => {
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  const res = await get(URL);
  await new Promise((resolve, reject) => {
    const f = fs.createWriteStream(OUT);
    res.pipe(f);
    f.on('finish', resolve);
    f.on('error', reject);
  });
  const size = fs.statSync(OUT).size;
  if (size < 1_000_000) throw new Error('bundletool download looks wrong (' + size + ' bytes)');
  console.log('bundletool ' + VERSION + ' saved to ' + OUT + ' (' + (size / 1048576).toFixed(1) + ' MB)');
})().catch((e) => { console.error(e); process.exit(1); });
