/* فاحص — مولّد APK مصغّر للاختبارات: ZIP + AndroidManifest.xml ثنائي (AXML)
   مكتوبين بالإيد من غير أي مكتبات خارجية. العينات دي للاختبار بس. */

"use strict";

const zlib = require("zlib");

/* ------------------------------- أدوات بايت ------------------------------- */

function u16(v) { const b = Buffer.alloc(2); b.writeUInt16LE(v & 0xffff, 0); return b; }
function u32(v) { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0, 0); return b; }

const AXML_RES_IDS = {
  theme: 0x01010000, label: 0x01010001, icon: 0x01010002, name: 0x01010003,
  permission: 0x01010006, readPermission: 0x01010007, writePermission: 0x01010008,
  protectionLevel: 0x01010009, hasCode: 0x0101000c, enabled: 0x0101000e,
  debuggable: 0x0101000f, exported: 0x01010010, process: 0x01010011,
  authorities: 0x01010018, grantUriPermissions: 0x0101001b, launchMode: 0x0101001d,
  minSdkVersion: 0x0101020c, versionCode: 0x0101021b, versionName: 0x0101021c,
  targetSdkVersion: 0x01010270, maxSdkVersion: 0x01010271,
  testOnly: 0x01010272, allowBackup: 0x01010280, usesCleartextTraffic: 0x010104ec,
  networkSecurityConfig: 0x01010527, compileSdkVersion: 0x01010572
};

function encLen8(n) {
  return n > 0x7f ? Buffer.from([0x80 | ((n >> 8) & 0x7f), n & 0xff]) : Buffer.from([n & 0x7f]);
}

function buildStringPool(strings, utf16) {
  const offsets = [];
  const chunks = [];
  let pos = 0;
  strings.forEach((s) => {
    offsets.push(pos);
    let entry;
    if (utf16) {
      const b = Buffer.from(s, "utf16le");
      entry = Buffer.concat([u16(s.length), b, u16(0)]);
    } else {
      const b = Buffer.from(s, "utf8");
      entry = Buffer.concat([encLen8(s.length), encLen8(b.length), b, Buffer.from([0])]);
    }
    chunks.push(entry);
    pos += entry.length;
  });
  let data = Buffer.concat(chunks);
  const pad = (4 - (data.length % 4)) % 4;
  if (pad) data = Buffer.concat([data, Buffer.alloc(pad)]);
  const headerSize = 28;
  const stringsStart = headerSize + strings.length * 4;
  const size = stringsStart + data.length;
  const head = Buffer.alloc(headerSize);
  head.writeUInt16LE(0x0001, 0);
  head.writeUInt16LE(headerSize, 2);
  head.writeUInt32LE(size, 4);
  head.writeUInt32LE(strings.length, 8);
  head.writeUInt32LE(0, 12);
  head.writeUInt32LE(utf16 ? 0 : 0x100, 16);
  head.writeUInt32LE(stringsStart, 20);
  head.writeUInt32LE(0, 24);
  const offBuf = Buffer.alloc(strings.length * 4);
  offsets.forEach((o, i) => offBuf.writeUInt32LE(o, i * 4));
  return Buffer.concat([head, offBuf, data]);
}

function attrKind(a) {
  if (a.type) return a.type;
  if (typeof a.value === "boolean") return "bool";
  if (typeof a.value === "number") return "int";
  return "string";
}

function buildAxml(tree, opts) {
  opts = opts || {};
  const utf16 = !!opts.utf16;
  const includeNs = opts.namespace !== false;
  const includeResourceMap = opts.resourceMap !== false;
  const strings = [];
  const idxMap = new Map();
  function idx(s) {
    if (s == null) return -1;
    s = String(s);
    if (idxMap.has(s)) return idxMap.get(s);
    idxMap.set(s, strings.length);
    strings.push(s);
    return strings.length - 1;
  }
  if (includeNs) { idx("android"); idx("http://schemas.android.com/apk/res/android"); }
  function collect(el) {
    idx(el.tag);
    (el.attrs || []).forEach((a) => {
      idx(a.name);
      if (attrKind(a) === "string") idx(String(a.value));
    });
    (el.children || []).forEach(collect);
  }
  collect(tree);

  const pool = buildStringPool(strings, utf16);
  let resChunk = Buffer.alloc(0);
  if (includeResourceMap) {
    const map = Buffer.alloc(strings.length * 4);
    strings.forEach((s, i) => map.writeUInt32LE(AXML_RES_IDS[s] ? AXML_RES_IDS[s] >>> 0 : 0, i * 4));
    const h = Buffer.alloc(8);
    h.writeUInt16LE(0x0180, 0);
    h.writeUInt16LE(8, 2);
    h.writeUInt32LE(8 + map.length, 4);
    resChunk = Buffer.concat([h, map]);
  }

  function nsChunk(start, prefixIdx, uriIdx) {
    const b = Buffer.alloc(24);
    b.writeUInt16LE(start ? 0x0100 : 0x0101, 0);
    b.writeUInt16LE(16, 2);
    b.writeUInt32LE(24, 4);
    b.writeUInt32LE(1, 8);
    b.writeUInt32LE(0xffffffff, 12);
    b.writeUInt32LE(prefixIdx >>> 0, 16);
    b.writeUInt32LE(uriIdx >>> 0, 20);
    return b;
  }

  const chunks = [];
  const nsPrefix = includeNs ? idxMap.get("android") : -1;
  const nsUri = includeNs ? idxMap.get("http://schemas.android.com/apk/res/android") : -1;
  if (includeNs) chunks.push(nsChunk(true, nsPrefix, nsUri));

  let lineNo = 1;
  function emit(el) {
    const attrs = el.attrs || [];
    const startSize = 16 + 20 + attrs.length * 20;
    const s = Buffer.alloc(startSize);
    s.writeUInt16LE(0x0102, 0);
    s.writeUInt16LE(16, 2);
    s.writeUInt32LE(startSize, 4);
    s.writeUInt32LE(lineNo++, 8);
    s.writeUInt32LE(0xffffffff, 12);
    s.writeUInt32LE(0xffffffff, 16);
    s.writeUInt32LE(idx(el.tag) >>> 0, 20);
    s.writeUInt16LE(20, 24);
    s.writeUInt16LE(20, 26);
    s.writeUInt16LE(attrs.length, 28);
    s.writeUInt16LE(0, 30);
    s.writeUInt16LE(0, 32);
    s.writeUInt16LE(0, 34);
    attrs.forEach((a, i) => {
      const p = 36 + i * 20;
      const kind = attrKind(a);
      s.writeUInt32LE(includeNs && a.ns !== false ? nsUri >>> 0 : 0xffffffff, p);
      s.writeUInt32LE(idx(a.name) >>> 0, p + 4);
      if (kind === "string") s.writeUInt32LE(idx(String(a.value)) >>> 0, p + 8);
      else s.writeUInt32LE(0xffffffff, p + 8);
      s.writeUInt16LE(8, p + 12);
      s.writeUInt8(0, p + 14);
      let dtype = 0x03, data = 0;
      if (kind === "string") { dtype = 0x03; data = idx(String(a.value)); }
      else if (kind === "bool") { dtype = 0x12; data = a.value ? 0xffffffff : 0; }
      else if (kind === "int") { dtype = 0x10; data = Number(a.value); }
      else if (kind === "hex") { dtype = 0x11; data = Number(a.value); }
      else if (kind === "ref") { dtype = 0x01; data = Number(a.value); }
      s.writeUInt8(dtype, p + 15);
      s.writeUInt32LE(data >>> 0, p + 16);
    });
    chunks.push(s);
    (el.children || []).forEach(emit);
    const e = Buffer.alloc(24);
    e.writeUInt16LE(0x0103, 0);
    e.writeUInt16LE(16, 2);
    e.writeUInt32LE(24, 4);
    e.writeUInt32LE(lineNo++, 8);
    e.writeUInt32LE(0xffffffff, 12);
    e.writeUInt32LE(0xffffffff, 16);
    e.writeUInt32LE(idx(el.tag) >>> 0, 20);
    chunks.push(e);
  }
  emit(tree);
  if (includeNs) chunks.push(nsChunk(false, nsPrefix, nsUri));

  const body = Buffer.concat(chunks);
  const file = Buffer.alloc(8);
  file.writeUInt16LE(0x0003, 0);
  file.writeUInt16LE(8, 2);
  file.writeUInt32LE(8 + pool.length + resChunk.length + body.length, 4);
  return Buffer.concat([file, pool, resChunk, body]);
}

/* --------------------------------- ZIP --------------------------------- */

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function sigPair(id, value) {
  const len = 4 + value.length;
  const head = Buffer.alloc(12);
  head.writeUInt32LE(len >>> 0, 0);
  head.writeUInt32LE(0, 4);
  head.writeUInt32LE(id >>> 0, 8);
  return Buffer.concat([head, value]);
}

function buildSigningBlock(opt) {
  const pairs = [];
  if (opt.v2) pairs.push(sigPair(0x7109871a, Buffer.from("v2-signer-dummy")));
  if (opt.v3) pairs.push(sigPair(0xf05368c0, Buffer.from("v3-signer-dummy")));
  const pairsBuf = Buffer.concat(pairs);
  const totalMinus8 = pairsBuf.length + 8 + 16;
  const head = Buffer.alloc(8);
  head.writeUInt32LE(totalMinus8, 0);
  head.writeUInt32LE(0, 4);
  const foot = Buffer.alloc(8);
  foot.writeUInt32LE(totalMinus8, 0);
  foot.writeUInt32LE(0, 4);
  return Buffer.concat([head, pairsBuf, foot, Buffer.from("APK Sig Block 42")]);
}

function buildZip(entries, opts) {
  opts = opts || {};
  const parts = [];
  const central = [];
  let offset = 0;
  entries.forEach((e) => {
    const name = Buffer.from(e.name, "utf8");
    const data = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data || "");
    const comp = e.deflate ? zlib.deflateRawSync(data) : data;
    const method = e.deflate ? 8 : 0;
    const crc = crc32(data);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0x800, 6);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt16LE(0, 10);
    lh.writeUInt16LE(0x21, 12);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(comp.length, 18);
    lh.writeUInt32LE(data.length, 22);
    lh.writeUInt16LE(name.length, 26);
    lh.writeUInt16LE(0, 28);
    parts.push(lh, name, comp);
    central.push({ name, method, crc, comp, data, offset });
    offset += 30 + name.length + comp.length;
  });
  if (opts.signingBlock) {
    const block = buildSigningBlock(opts.signingBlock);
    parts.push(block);
    offset += block.length;
  }
  const cdStart = offset;
  let cdSize = 0;
  central.forEach((c) => {
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0x800, 8);
    ch.writeUInt16LE(c.method, 10);
    ch.writeUInt16LE(0, 12);
    ch.writeUInt16LE(0x21, 14);
    ch.writeUInt32LE(c.crc, 16);
    ch.writeUInt32LE(c.comp.length, 20);
    ch.writeUInt32LE(c.data.length, 24);
    ch.writeUInt16LE(c.name.length, 28);
    ch.writeUInt16LE(0, 30);
    ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34);
    ch.writeUInt16LE(0, 36);
    ch.writeUInt32LE(0, 38);
    ch.writeUInt32LE(c.offset, 42);
    parts.push(ch, c.name);
    cdSize += 46 + c.name.length;
  });
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(central.length, 8);
  eocd.writeUInt16LE(central.length, 10);
  eocd.writeUInt32LE(cdSize >>> 0, 12);
  eocd.writeUInt32LE(cdStart >>> 0, 16);
  eocd.writeUInt16LE(0, 20);
  parts.push(eocd);
  return Buffer.concat(parts);
}

/* ------------------------------- العينات ------------------------------- */

function A(name, value, type) { return { name, value, type }; }
function el(tag, attrs, children) { return { tag, attrs: attrs || [], children: children || [] }; }

function launcherActivity() {
  return el("activity", [A("name", ".MainActivity"), A("exported", true)], [
    el("intent-filter", [], [
      el("action", [A("name", "android.intent.action.MAIN")]),
      el("category", [A("name", "android.intent.category.LAUNCHER")])
    ])
  ]);
}

function cleanManifestTree() {
  return el("manifest", [A("package", "com.example.clean"), A("versionCode", 1), A("versionName", "1.0.0")], [
    el("uses-sdk", [A("minSdkVersion", 24), A("targetSdkVersion", 36), A("compileSdkVersion", 36)]),
    el("uses-permission", [A("name", "android.permission.INTERNET")]),
    el("application", [
      A("debuggable", false), A("allowBackup", false), A("usesCleartextTraffic", false),
      A("networkSecurityConfig", "@xml/network_security_config"),
      A("dataExtractionRules", "@xml/data_extraction_rules"),
      A("label", "Clean")
    ], [launcherActivity()])
  ]);
}

function maliciousManifestTree() {
  return el("manifest", [A("package", "com.example.evil"), A("versionCode", 3), A("versionName", "1.2")], [
    el("uses-sdk", [A("minSdkVersion", 21), A("targetSdkVersion", 26)]),
    el("uses-permission", [A("name", "android.permission.CAMERA")]),
    el("uses-permission", [A("name", "android.permission.SEND_SMS")]),
    el("uses-permission", [A("name", "android.permission.ACCESS_FINE_LOCATION")]),
    el("uses-permission", [A("name", "android.permission.INTERNET")]),
    el("application", [
      A("debuggable", true), A("allowBackup", true), A("usesCleartextTraffic", true), A("label", "Evil")
    ], [
      launcherActivity(),
      el("receiver", [A("name", ".EvilReceiver")], [
        el("intent-filter", [], [el("action", [A("name", "com.evil.PING")])])
      ]),
      el("provider", [A("name", ".LeakyProvider"), A("authorities", "com.example.evil.files"), A("exported", true)])
    ])
  ]);
}

function dexWith(strings) {
  const header = Buffer.from("dex\n035\0", "binary");
  return Buffer.concat([header, Buffer.from(strings.join("\0") + "\0", "latin1")]);
}

function makeMaliciousApk() {
  const axml = buildAxml(maliciousManifestTree(), { resourceMap: true });
  const dex = dexWith([
    "Lcom/example/evil/MainActivity;",
    "Lcom/google/firebase/analytics/FirebaseAnalytics;",
    "Lcom/google/android/gms/ads/AdView;",
    "Lcom/appsflyer/AppsFlyerLib;",
    "Lokhttp3/OkHttpClient;"
  ]);
  return buildZip([
    { name: "AndroidManifest.xml", data: axml, deflate: true },
    { name: "classes.dex", data: dex, deflate: true },
    { name: "lib/arm64-v8a/libflutter.so", data: Buffer.from("dummy-flutter-lib") },
    { name: "META-INF/MANIFEST.MF", data: Buffer.from("Manifest-Version: 1.0\n") },
    { name: "META-INF/CERT.RSA", data: Buffer.from("dummy-v1-signature") }
  ]);
}

function makeCleanApk(opt) {
  opt = opt || {};
  const axml = buildAxml(cleanManifestTree(), { resourceMap: true, utf16: !!opt.utf16 });
  const entries = [
    { name: "AndroidManifest.xml", data: axml, deflate: !!opt.deflate },
    { name: "classes.dex", data: dexWith(["Lcom/example/clean/MainActivity;"]), deflate: false },
    { name: "res/xml/network_security_config.xml", data: Buffer.from("<network-security-config/>") }
  ];
  if (opt.v1) {
    entries.push({ name: "META-INF/MANIFEST.MF", data: Buffer.from("Manifest-Version: 1.0\n") });
    entries.push({ name: "META-INF/CERT.RSA", data: Buffer.from("dummy-v1-signature") });
  }
  const signingBlock = (opt.unsigned || opt.v1) ? null : { v2: true, v3: true };
  return buildZip(entries, { signingBlock });
}

function makeTextManifestApk() {
  const xml = '<?xml version="1.0" encoding="utf-8"?>\n<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.text" android:versionCode="2" android:versionName="2.0">\n' +
    '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="36"/>\n' +
    '  <uses-permission android:name="android.permission.INTERNET"/>\n' +
    '  <application android:debuggable="false" android:allowBackup="false" android:usesCleartextTraffic="false">\n' +
    '    <activity android:name=".MainActivity" android:exported="true">\n' +
    '      <intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter>\n' +
    '    </activity>\n' +
    '  </application>\n' +
    '</manifest>\n';
  return buildZip([
    { name: "AndroidManifest.xml", data: Buffer.from(xml, "utf8") },
    { name: "classes.dex", data: dexWith(["Lcom/example/text/MainActivity;"]) }
  ], { signingBlock: { v2: true, v3: true } });
}

function makeNotApk() {
  return Buffer.from("This is a plain text file, not an APK archive. ".repeat(4) + "\nده ملف نصي عادي مش APK.\n", "utf8");
}

module.exports = {
  buildAxml,
  buildStringPool,
  buildZip,
  makeMaliciousApk,
  makeCleanApk,
  makeTextManifestApk,
  makeNotApk,
  cleanManifestTree,
  maliciousManifestTree
};
