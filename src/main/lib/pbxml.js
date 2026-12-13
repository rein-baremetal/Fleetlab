'use strict';
// Minimal protobuf reader for aapt2's proto-format XML (AndroidManifest.xml inside an .aab).
// XmlNode{ element=1, text=2 } XmlElement{ namespace_declaration=1, namespace_uri=2, name=3, attribute=4, child=5 }
// XmlAttribute{ namespace_uri=1, name=2, value=3, source=4, resource_id=5, compiled_item=6 }

function readVarint(buf, pos) {
  let result = 0, shift = 0, b;
  do {
    b = buf[pos++];
    if (b === undefined) throw new Error('Truncated varint');
    result += (b & 0x7f) * Math.pow(2, shift);
    shift += 7;
  } while (b & 0x80);
  return [result, pos];
}

function* fields(buf) {
  let pos = 0;
  while (pos < buf.length) {
    let tag; [tag, pos] = readVarint(buf, pos);
    const field = Math.floor(tag / 8), wire = tag & 7;
    if (wire === 0) { let v; [v, pos] = readVarint(buf, pos); yield { field, wire, value: v }; }
    else if (wire === 2) { let len; [len, pos] = readVarint(buf, pos); yield { field, wire, value: buf.subarray(pos, pos + len) }; pos += len; }
    else if (wire === 1) { yield { field, wire, value: buf.subarray(pos, pos + 8) }; pos += 8; }
    else if (wire === 5) { yield { field, wire, value: buf.subarray(pos, pos + 4) }; pos += 4; }
    else throw new Error('Unsupported wire type ' + wire);
  }
}

function parseElement(buf) {
  const el = { tag: '', attrs: {}, children: [] };
  for (const f of fields(buf)) {
    if (f.field === 3 && f.wire === 2) el.tag = f.value.toString('utf8');
    else if (f.field === 4 && f.wire === 2) {
      let name = '', value = '';
      for (const a of fields(f.value)) {
        if (a.field === 2 && a.wire === 2) name = a.value.toString('utf8');
        else if (a.field === 3 && a.wire === 2) value = a.value.toString('utf8');
      }
      if (name) el.attrs[name] = value;
    } else if (f.field === 5 && f.wire === 2) {
      const child = parseNode(f.value);
      if (child) el.children.push(child);
    }
  }
  return el;
}

function parseNode(buf) {
  for (const f of fields(buf)) if (f.field === 1 && f.wire === 2) return parseElement(f.value);
  return null;
}

function parseProtoXml(buf) {
  const node = parseNode(buf);
  if (!node) throw new Error('Empty proto XML');
  return node;
}

module.exports = { parseProtoXml };
