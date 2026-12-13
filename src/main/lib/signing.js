'use strict';
// Extracts signing certificates from an APK without any external tool:
//  - v2/v3 scheme: APK Signing Block before the central directory
//  - v1 scheme: META-INF/*.RSA|DSA|EC (PKCS#7) — minimal DER walk
// NOTE: this identifies certificates; it does not cryptographically verify signatures.
const crypto = require('crypto');

function findEocd(buf) {
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) return i;
  }
  return -1;
}

function readU64(buf, off) { return Number(buf.readBigUInt64LE(off)); }

function signingBlockCerts(buf) {
  const out = { schemes: [], certs: [] };
  const eocd = findEocd(buf);
  if (eocd < 0) return out;
  const cd = buf.readUInt32LE(eocd + 16);
  if (cd < 32 || buf.toString('latin1', cd - 16, cd) !== 'APK Sig Block 42') return out;
  const size = readU64(buf, cd - 24);
  const start = cd - size - 8;
  if (start < 0) return out;
  let p = start + 8;
  const end = cd - 24;
  while (p + 12 <= end) {
    const len = readU64(buf, p); const id = buf.readUInt32LE(p + 8);
    const val = buf.subarray(p + 12, p + 8 + len);
    p += 8 + len;
    const scheme = id === 0x7109871a ? 'v2' : id === 0xf05368c0 ? 'v3' : id === 0x1b93ad61 ? 'v3.1' : null;
    if (!scheme) continue;
    out.schemes.push(scheme);
    try {
      let q = 4; // sequence length
      q += 4;    // first signer length
      q += 4;    // signed data length
      const digestsLen = val.readUInt32LE(q); q += 4 + digestsLen;
      const certsLen = val.readUInt32LE(q); q += 4;
      const certLen = val.readUInt32LE(q); q += 4;
      if (certsLen > 0) out.certs.push(val.subarray(q, q + certLen));
    } catch (_) { /* ignore malformed */ }
  }
  return out;
}

// --- minimal DER ---
function derRead(buf, pos) {
  const tag = buf[pos]; let len = buf[pos + 1]; let hdr = 2;
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + buf[pos + 2 + i]; hdr = 2 + n; }
  return { tag, hdr, len, start: pos + hdr, end: pos + hdr + len };
}

function pkcs7FirstCert(buf) {
  // ContentInfo ::= SEQ { OID, [0] EXPLICIT SignedData }
  const ci = derRead(buf, 0);
  let p = ci.start; const oid = derRead(buf, p); p = oid.end;
  const ex = derRead(buf, p);                 // [0]
  const sd = derRead(buf, ex.start);          // SignedData SEQ
  let q = sd.start;
  const ver = derRead(buf, q); q = ver.end;   // INTEGER
  const algs = derRead(buf, q); q = algs.end; // SET
  const ctInfo = derRead(buf, q); q = ctInfo.end; // SEQ
  const certs = derRead(buf, q);              // [0] IMPLICIT certificates
  if (certs.tag !== 0xa0) return null;
  const cert = derRead(buf, certs.start);
  return buf.subarray(certs.start, cert.end);
}

const OIDS = {
  '2a864886f70d010101': 'RSA', '2a8648ce380401': 'DSA', '2a8648ce3d0201': 'EC',
  '2a864886f70d010105': 'SHA1withRSA', '2a864886f70d01010b': 'SHA256withRSA', '2a864886f70d01010c': 'SHA384withRSA', '2a864886f70d01010d': 'SHA512withRSA',
  '2a8648ce3d040201': 'SHA1withECDSA', '2a8648ce3d040302': 'SHA256withECDSA', '2a8648ce3d040303': 'SHA384withECDSA', '2a864886f70d010104': 'MD5withRSA',
  '2a8648ce380403': 'SHA1withDSA',
};

function sigAlgOf(der) {
  try {
    const cert = derRead(der, 0);
    const tbs = derRead(der, cert.start);
    const alg = derRead(der, tbs.end);
    const oid = derRead(der, alg.start);
    return OIDS[der.subarray(oid.start, oid.end).toString('hex')] || 'unknown';
  } catch (_) { return 'unknown'; }
}

function describeCert(der) {
  const x = new crypto.X509Certificate(der);
  const pk = x.publicKey; const det = pk.asymmetricKeyDetails || {};
  return {
    subject: x.subject.replace(/\n/g, ', '), issuer: x.issuer.replace(/\n/g, ', '),
    validFrom: new Date(x.validFrom).toISOString(), validTo: new Date(x.validTo).toISOString(),
    sha256: x.fingerprint256, sha1: x.fingerprint,
    keyType: pk.asymmetricKeyType, keyBits: det.modulusLength || (det.namedCurve ? det.namedCurve : null),
    sigAlg: sigAlgOf(der),
    selfSigned: x.subject === x.issuer,
    isDebug: /Android Debug/i.test(x.subject),
  };
}

function readSigning(apkBuf, entries /* [{entryName, getData}] */) {
  const info = { schemes: [], certs: [] };
  try {
    const blk = signingBlockCerts(apkBuf);
    info.schemes.push(...blk.schemes);
    for (const der of blk.certs) info.certs.push(describeCert(der));
  } catch (_) {}
  const v1 = entries.filter((e) => /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(e.entryName));
  if (v1.length) {
    info.schemes.unshift('v1');
    if (!info.certs.length) {
      try { const der = pkcs7FirstCert(v1[0].getData()); if (der) info.certs.push(describeCert(der)); } catch (_) {}
    }
  }
  const seen = new Set();
  info.certs = info.certs.filter((c) => (seen.has(c.sha256) ? false : (seen.add(c.sha256), true)));
  return info;
}

module.exports = { readSigning, describeCert, signingBlockCerts, pkcs7FirstCert };
