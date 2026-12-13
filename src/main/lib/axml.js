'use strict';
// Parser for Android binary XML (AXML) as found in APK files (AndroidManifest.xml, res/xml/*.xml).
// Returns a tree: { tag, attrs: {localName: value}, children: [] }

const RES_STRING_POOL = 0x0001, RES_XML = 0x0003, RES_XML_START_ELEMENT = 0x0102, RES_XML_END_ELEMENT = 0x0103, RES_XML_RESOURCE_MAP = 0x0180;

// Fallback names by framework resource id (used when the string pool name is empty).
const RES_NAMES = {
  0x01010001: 'label', 0x01010002: 'icon', 0x01010003: 'name', 0x01010006: 'permission', 0x01010007: 'readPermission', 0x01010008: 'writePermission',
  0x0101000e: 'enabled', 0x0101000f: 'debuggable', 0x01010010: 'exported', 0x01010018: 'authorities', 0x0101001b: 'grantUriPermissions',
  0x0101020c: 'minSdkVersion', 0x0101021b: 'versionCode', 0x0101021c: 'versionName', 0x01010270: 'targetSdkVersion', 0x01010271: 'maxSdkVersion',
  0x01010272: 'testOnly', 0x01010280: 'allowBackup', 0x010104ec: 'usesCleartextTraffic', 0x01010527: 'networkSecurityConfig', 0x010104ee: 'fullBackupContent',
};

function readStringPool(buf, off) {
  const stringCount = buf.readUInt32LE(off + 8);
  const flags = buf.readUInt32LE(off + 16);
  const stringsStart = buf.readUInt32LE(off + 20);
  const utf8 = (flags & 0x100) !== 0;
  const offsetsBase = off + buf.readUInt16LE(off + 2);
  const strings = new Array(stringCount);
  for (let i = 0; i < stringCount; i++) {
    let p = off + stringsStart + buf.readUInt32LE(offsetsBase + i * 4);
    if (utf8) {
      let len = buf[p++]; if (len & 0x80) len = ((len & 0x7f) << 8) | buf[p++];
      let blen = buf[p++]; if (blen & 0x80) blen = ((blen & 0x7f) << 8) | buf[p++];
      strings[i] = buf.toString('utf8', p, p + blen);
    } else {
      let len = buf.readUInt16LE(p); p += 2;
      if (len & 0x8000) { len = ((len & 0x7fff) << 16) | buf.readUInt16LE(p); p += 2; }
      strings[i] = buf.toString('utf16le', p, p + len * 2);
    }
  }
  return strings;
}

function valueOf(strings, rawIdx, dataType, data) {
  switch (dataType) {
    case 0x03: return rawIdx >= 0 ? strings[rawIdx] : strings[data];
    case 0x10: return String(data | 0);
    case 0x11: return '0x' + data.toString(16);
    case 0x12: return data !== 0 ? 'true' : 'false';
    case 0x01: return '@0x' + data.toString(16).padStart(8, '0');
    case 0x02: return '?0x' + data.toString(16).padStart(8, '0');
    case 0x04: { const b = Buffer.alloc(4); b.writeUInt32LE(data >>> 0); return String(b.readFloatLE(0)); }
    default: return rawIdx >= 0 && strings[rawIdx] !== undefined ? strings[rawIdx] : '0x' + (data >>> 0).toString(16);
  }
}

function parseAxml(buf) {
  if (buf.length < 8 || buf.readUInt16LE(0) !== RES_XML) throw new Error('Not a binary XML file');
  let off = buf.readUInt16LE(2);
  const total = Math.min(buf.readUInt32LE(4), buf.length);
  let strings = [], resMap = [];
  const root = { tag: '#root', attrs: {}, children: [] };
  const stack = [root];
  while (off + 8 <= total) {
    const type = buf.readUInt16LE(off), hdr = buf.readUInt16LE(off + 2), size = buf.readUInt32LE(off + 4);
    if (size < 8) break;
    if (type === RES_STRING_POOL) strings = readStringPool(buf, off);
    else if (type === RES_XML_RESOURCE_MAP) { for (let p = off + hdr; p + 4 <= off + size; p += 4) resMap.push(buf.readUInt32LE(p)); }
    else if (type === RES_XML_START_ELEMENT) {
      const b = off + hdr;
      const nameIdx = buf.readInt32LE(b + 4);
      const attrStart = buf.readUInt16LE(b + 8), attrSize = buf.readUInt16LE(b + 10), attrCount = buf.readUInt16LE(b + 12);
      const el = { tag: strings[nameIdx] || '?', attrs: {}, children: [] };
      for (let i = 0; i < attrCount; i++) {
        const a = b + attrStart + i * attrSize;
        const aName = buf.readInt32LE(a + 4), raw = buf.readInt32LE(a + 8), dtype = buf[a + 15], data = buf.readUInt32LE(a + 16);
        let name = strings[aName];
        if (!name && aName >= 0 && resMap[aName]) name = RES_NAMES[resMap[aName]] || 'res_' + resMap[aName].toString(16);
        if (!name) continue;
        el.attrs[name] = valueOf(strings, raw, dtype, data);
      }
      stack[stack.length - 1].children.push(el);
      stack.push(el);
    } else if (type === RES_XML_END_ELEMENT) { if (stack.length > 1) stack.pop(); }
    off += size;
  }
  return root.children[0] || root;
}

module.exports = { parseAxml };
