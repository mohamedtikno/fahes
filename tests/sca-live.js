#!/usr/bin/env node
/* فاحص — اختبار فحص المكتبات على الشبكة الحقيقية.
   بياخد package.json من samples/sca (فيه lodash 4.17.11 وexpress 4.16.0: إصدارين
   قديمين معروفين في OSV) ويستعلم القاعدة العامة.

   التشغيل: node tests/sca-live.js

   لو الشبكة مش متاحة، الاختبار بيكتب سطر «مش قادر أتحقق دلوقتي» وبيخرج بكود 0،
   لأن عدم التحقق نتيجة صادقة مش فشل. لو الشبكة شغالة ولodash مطلعتش ثغرة،
   الاختبار بيفشل (exit 1) لأن ده معناه إن الاستخراج أو المطابقة غلط. */

"use strict";

const fs = require("fs");
const path = require("path");
const C = require("../core.js");
const { lookupOSV } = require("../api/_osv.js");
C.init(require("../rules.json"));

const SAMPLE = path.join(__dirname, "..", "samples", "sca", "package.json");

(async function run() {
  const text = fs.readFileSync(SAMPLE, "utf8");
  const deps = C.scanDependencies([{ path: "package.json", content: text }]);
  console.log("### الاعتماديات اللي اتقرأت (" + deps.packages.length + ")");
  deps.packages.forEach(function (p) {
    console.log("  - " + p.ecosystem + " · " + p.name + " " + p.version + (p.dev ? " (تطوير)" : "") + (p.direct === false ? " (غير مباشرة)" : ""));
  });
  if (deps.unpinned.length) console.log("  ملاحظة منفصلة (إصدار مفتوح): " + deps.unpinned.map(function (u) { return u.name + " " + u.spec; }).join("، "));
  if (!deps.packages.length) {
    console.log("✗ مفيش اعتماديات مثبتة اتقرأت من العينة");
    process.exit(1);
  }

  console.log("\n### الاستعلام من OSV (api.osv.dev)");
  const t0 = Date.now();
  const out = await lookupOSV(deps.packages, { timeoutMs: 15000, detailTimeoutMs: 10000 });
  const ms = Date.now() - t0;

  if (!out.verified) {
    console.log("مش قادر أتحقق دلوقتي: " + out.line);
    console.log("الاختبار ده محتاج الشبكة. من غيرها مفيش حكم على المكتبات، ومفيش نتيجة اتخترعت. (" + ms + " مللي)");
    process.exit(0);
  }

  console.log(out.line + "  [" + ms + " مللي]");
  out.results.forEach(function (r) {
    if (r.status !== "vulnerable") {
      console.log("  ✓ " + r.name + "@" + r.version + ": مفيش ثغرة معروفة");
      return;
    }
    console.log("  ✗ " + r.name + "@" + r.version + ": " + r.vulns.length + " ثغرة" + (r.fixedMin ? " · أقل إصلاح " + r.fixedMin : ""));
    r.vulns.slice(0, 3).forEach(function (v) {
      console.log("      " + v.id + (v.cve ? " (" + v.cve + ")" : "") + " · " + (v.severity || "خطورة غير معلنة") + (v.score != null ? " CVSS " + v.score : "") + " · إصلاح: " + (v.fixed || "مش معلن"));
      console.log("      " + v.summary);
    });
  });

  const lodash = out.results.filter(function (r) { return r.name === "lodash"; })[0];
  if (!lodash) {
    console.log("✗ lodash مش موجودة في النتايج");
    process.exit(1);
  }
  if (lodash.status !== "vulnerable") {
    console.log("✗ lodash 4.17.11 المفروض فيها ثغرات معروفة (CVE-2019-10744 وغيرها) ومكنش فيه نتيجة");
    process.exit(1);
  }
  const hasCve = lodash.vulns.some(function (v) { return v.cve === "CVE-2019-10744" || (v.aliases || []).indexOf("CVE-2019-10744") !== -1; });
  if (!hasCve) {
    console.log("✗ CVE-2019-10744 مش في نتايج lodash (بس فيه ثغرات تانية)");
    process.exit(1);
  }
  if (lodash.fixedMin !== "4.17.12") {
    console.log("ملاحظة: أقل إصدار إصلاح طلع " + lodash.fixedMin + "، والمتوقع من GHSA-jf85 هو 4.17.12 (فيه ثغرات تانية ممكن ترفع الرقم)");
  }

  const sca = require("../api/sca.js");
  const issues = lodash.vulns.map(function (v) {
    return sca.issueOf({ name: lodash.name, version: lodash.version, ecosystem: lodash.ecosystem, manifest: lodash.manifest, direct: lodash.direct }, v);
  });
  console.log("\n### نتيجة فاحص على lodash (" + issues.length + " نتيجة)");
  console.log("  " + issues[0].problem);
  console.log("  " + issues[0].why.split("\n")[0]);
  console.log("  إصلاح: " + issues[0].fix.split("\n")[0]);
  console.log("  ثقة: " + issues[0].confidenceLabel + " · خطورة: " + issues[0].severity);
  console.log("\n✓ فحص المكتبات شغال على الشبكة الحقيقية");
})();
