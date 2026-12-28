#!/usr/bin/env node
/* فاحص — يولّد عينات APK مصغّرة (ZIP + AXML بالإيد) ويفحصها فعلًا من الملفات،
   ويطبع الأرقام الحقيقية. التشغيل: node tests/scan-apk.js */

"use strict";

const fs = require("fs");
const path = require("path");
const C = require("../core.js");
const G = require("./apk-generator.js");
C.init(require("../rules.json"));

const ROOT = path.join(__dirname, "..");
const OUT = path.join(ROOT, "samples", "apk");

async function main() {
  fs.mkdirSync(OUT, { recursive: true });
  const files = [
    { name: "malicious.apk", buf: G.makeMaliciousApk() },
    { name: "clean.apk", buf: G.makeCleanApk() },
    { name: "clean-utf16-deflated.apk", buf: G.makeCleanApk({ deflate: true, utf16: true }) },
    { name: "v1-only.apk", buf: G.makeCleanApk({ v1: true }) },
    { name: "unsigned.apk", buf: G.makeCleanApk({ unsigned: true }) },
    { name: "text-manifest.apk", buf: G.makeTextManifestApk() },
    { name: "not-an-apk.txt", buf: G.makeNotApk() }
  ];
  files.forEach((f) => fs.writeFileSync(path.join(OUT, f.name), f.buf));

  for (const f of files) {
    const bytes = new Uint8Array(fs.readFileSync(path.join(OUT, f.name)));
    const r = await C.analyzeApk(bytes, { fileName: f.name });
    if (!r.ok) {
      console.log("### " + f.name + " (" + bytes.length + " بايت) → مرفوض: " + r.error);
      continue;
    }
    const warns = r.issues.filter((i) => !i.note);
    const notes = r.issues.filter((i) => i.note);
    const high = warns.filter((i) => i.severity === "عالي").length;
    const med = warns.filter((i) => i.severity === "متوسط").length;
    const low = warns.filter((i) => i.severity === "منخفض").length;
    console.log("### " + f.name + " (" + bytes.length + " بايت) → " + (r.manifest && r.manifest.packageName) +
      " v" + (r.manifest && r.manifest.versionName) + " · targetSdk " + (r.manifest && r.manifest.targetSdkVersion) +
      " · نتائج: " + r.issues.length + " (عالي " + high + " · متوسط " + med + " · منخفض " + low + " · ملاحظات " + notes.length + ")");
    console.log("    SHA-256: " + r.sha256);
    console.log("    التوقيع: v1=" + r.signature.v1 + " v2=" + r.signature.v2 + " v3=" + r.signature.v3 + " signingBlock=" + r.signature.signingBlock);
    console.log("    المكتبات: " + (r.libraries.map((x) => x.name).join("، ") || "مفيش") + " · المتتبعات: " + (r.trackers.map((x) => x.name).join("، ") || "مفيش"));
    r.issues.forEach((i) => console.log("    - [" + i.severity + " / " + i.confidenceLabel + "] " + i.rule + " — " + i.problem));
    console.log("");
  }
}

main().catch((e) => { console.error(e); process.exit(1); });
