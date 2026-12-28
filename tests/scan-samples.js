#!/usr/bin/env node
/* فاحص — تشغيل المحرك على العينات وطبع جدول النتائج (markdown).
   الأرقام دي من التشغيل الفعلي، مش تقدير.
   "إنذار" = نتيجة مش ملاحظة. "ملاحظة" = حكم منخفض من غير إصلاح جاهز. */

"use strict";

const fs = require("fs");
const path = require("path");
const C = require("../core.js");
C.init(require("../rules.json"));

const DIR = path.join(__dirname, "..", "samples");
const ORDER = ["vuln-01-password.js", "vuln-02-apisecret.js", "vuln-03-innerhtml-var.js", "vuln-04-sql-concat.js",
  "vuln-05-aws-token.js", "vuln-06-dart-http-no-try.dart", "clean-sample.js", "clean-try-catch.js",
  "clean-dart-try-on-catch.dart", "decoy-static-innerhtml.js", "decoy-escaped-html.js"];
const onDisk = fs.readdirSync(DIR).filter((f) => /\.(js|ts|py|dart|txt)$/.test(f));
const FILES = ORDER.filter((f) => onDisk.indexOf(f) !== -1).concat(onDisk.filter((f) => ORDER.indexOf(f) === -1).sort());

const PLANTED = {
  "vuln-01-password.js": "كلمة سر ثابتة بصيغة شائعة",
  "vuln-02-apisecret.js": "apiSecret بقيمة عشوائية",
  "vuln-03-innerhtml-var.js": "innerHTML بمتغير خام",
  "vuln-04-sql-concat.js": "SQL مبني بجمع نصوص",
  "vuln-05-aws-token.js": "توكن AWS",
  "vuln-06-dart-http-no-try.dart": "http.post في Dart من غير try",
  "clean-sample.js": "مفيش (عينة سليمة)",
  "clean-try-catch.js": "مفيش (كل الشبكة معالجة)",
  "clean-dart-try-on-catch.dart": "مفيش (كل نداءات الشبكة في Dart معالجة)",
  "decoy-static-innerhtml.js": "innerHTML بنص ثابت (خادعة)",
  "decoy-escaped-html.js": "innerHTML/document.write بمهربّات (خادعة)"
};

const rows = [];
let caught = 0, plantedTotal = 0;

FILES.forEach((name) => {
  const content = fs.readFileSync(path.join(DIR, name), "utf8");
  const issues = C.localScan([{ path: name, content }]).issues;
  const warnings = issues.filter((i) => !i.note);
  const notes = issues.filter((i) => i.note);
  const planted = PLANTED[name] || "-";
  if (name.indexOf("vuln-") === 0) {
    plantedTotal++;
    if (warnings.length) caught++;
  }
  rows.push({
    name,
    planted,
    warnings: warnings.length,
    notes: notes.length,
    hits: warnings.map((i) => i.rule + " / " + i.severity).join("، ") || "ولا حاجة",
    notesRule: notes.map((i) => i.rule).join("، ") || "—",
    severity: warnings.length ? warnings.map((i) => i.severity).join("، ") : "-",
    fix: warnings.some((i) => i.after) ? "أيوه" : "لأ"
  });
});

const head = ["العينة", "الثغرة المزروعة", "إنذارات", "ملاحظات", "اللي اتلقط", "الخطورة", "إصلاح جاهز", "الملاحظات"];
const table = [
  "| " + head.join(" | ") + " |",
  "|" + head.map(() => "---").join("|") + "|"
].concat(rows.map((r) => "| " + [r.name, r.planted, r.warnings, r.notes, r.hits, r.severity, r.fix, r.notesRule].join(" | ") + " |"));

console.log(table.join("\n"));
console.log("");
console.log("الثغرات المزروعة اللي اتلقطت: " + caught + " من " + plantedTotal);
["clean-sample.js", "clean-try-catch.js", "clean-dart-try-on-catch.dart"].forEach((n) => {
  const r = rows.find((x) => x.name === n);
  if (r) console.log("إنذارات " + n + ": " + r.warnings + " (ملاحظات: " + r.notes + ")");
});
["decoy-static-innerhtml.js", "decoy-escaped-html.js"].forEach((n) => {
  const r = rows.find((x) => x.name === n);
  if (r) console.log("العينة الخادعة " + n + ": " + r.warnings + " إنذار، " + r.notes + " ملاحظة");
});
