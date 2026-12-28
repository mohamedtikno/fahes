#!/usr/bin/env node
/* فاحص — يشغّل المحرك على كود المشروع نفسه ويطبع كل نتيجة بسببها وحكمها.
   الغرض: إثبات الدقة بالأرقام (إنذارات كاذبة = صفر). */

"use strict";

const fs = require("fs");
const path = require("path");
const C = require("../core.js");
C.init(require("../rules.json"));

const ROOT = path.join(__dirname, "..");
/* كود التطبيق بس. ملفات الاختبارات والعينات مستبعدة بنفس منطق rules.json:
   جواها نمطات الثغرات مزروعة بالقصد، فالإنذار عليها مش إنذار كاذب على كود حقيقي
   بس كمان مش دليل على دقة — عشان كده مش بتتحسب في الجدول. */
const FILES = ["index.html", "core.js", "app.js", "styles.css", "sw.js", "manifest.webmanifest", "rules.json",
  "api/scan-url.js", "api/review.js", "api/_aiErrors.js", "api/_catalog.js", "api/_urlchecks.js", "api/_gemini.js",
  /* v1.6 */
  "api/sca.js", "api/_osv.js", "api/_osvmath.js", "api/_dnschecks.js", "api/_whois.js",
  "api/_tlscert.js", "api/_domainrules.js", "api/_domains.js"];

let totalWarn = 0, totalNotes = 0;

FILES.forEach((rel) => {
  const abs = path.join(ROOT, rel);
  if (!fs.existsSync(abs)) return;
  const content = fs.readFileSync(abs, "utf8");
  const issues = C.localScan([{ path: rel, content }]).issues;
  const warn = issues.filter((i) => !i.note);
  const notes = issues.filter((i) => i.note);
  totalWarn += warn.length;
  totalNotes += notes.length;
  console.log("### " + rel + " — إنذارات: " + warn.length + " · ملاحظات: " + notes.length);
  issues
    .sort((a, b) => (C.SEV_RANK[a.severity] == null ? 9 : C.SEV_RANK[a.severity]) - (C.SEV_RANK[b.severity] == null ? 9 : C.SEV_RANK[b.severity]))
    .forEach((i) => {
      console.log("  - [" + i.severity + (i.note ? " / ملاحظة" : "") + " / " + i.confidenceLabel + "] " +
        i.rule + (i.line ? " · سطر " + i.line : "") + " — " + i.problem);
      if (i.evidence && i.evidence.reason) console.log("      سبب الحكم: " + i.evidence.reason);
    });
  console.log("");
});

console.log("الإجمالي: " + totalWarn + " إنذار · " + totalNotes + " ملاحظة");
