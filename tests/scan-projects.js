#!/usr/bin/env node
/* فاحص — يشغّل المحرك على مشاريع المستخدم الحقيقية (najda، techno-app، techno-ai)
   ويطبع كل نتيجة بسببها وحكمها. الغرض: إثبات صفر إنذار كاذب بالأرقام.

   التشغيل:
     node tests/scan-projects.js                 # المشاريع جنب مجلد fahes
     node tests/scan-projects.js --root "D:\\x"  # مسار تاني
     node tests/scan-projects.js --json          # نفس النتايج بصيغة JSON

   المشروع اللي مش موجود بيتخطى بسطر واضح، مش بيكسر التشغيل. */

"use strict";

const fs = require("fs");
const path = require("path");
const C = require("../core.js");

const args = process.argv.slice(2);
function arg(name, def) {
  const i = args.indexOf(name);
  return i !== -1 && args[i + 1] ? args[i + 1] : def;
}
const JSON_OUT = args.indexOf("--json") !== -1;
const rulesFile = arg("--rules", path.join(__dirname, "..", "rules.json"));
C.init(JSON.parse(fs.readFileSync(rulesFile, "utf8")));

const ROOT = path.resolve(arg("--root", path.join(__dirname, "..", "..")));
const PROJECTS = ["najda", "techno-app", "techno-ai"];
const SKIP_DIR = /(?:^|\/)(?:\.git|\.dart_tool|build|node_modules|\.idea|dist)$/;
const SCAN_EXT = /\.(?:dart|js|ts|jsx|tsx|py|html|css|json|ya?ml|xml|md|ps1|bat|txt)$/i;

function walk(dir, base, out) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, e.name);
    const rel = base ? base + "/" + e.name : e.name;
    if (e.isDirectory()) {
      if (SKIP_DIR.test(rel)) continue;
      walk(abs, rel, out);
    } else if (SCAN_EXT.test(e.name)) {
      out.push({ path: rel, content: fs.readFileSync(abs, "utf8") });
    }
  }
  return out;
}

const summary = [];
PROJECTS.forEach((proj) => {
  const dir = path.join(ROOT, proj);
  if (!fs.existsSync(dir)) {
    console.log("### " + proj + " — المشروع مش موجود في " + ROOT + "، اتخطى");
    return;
  }
  const files = walk(dir, "", []);
  const scan = C.localScan(files);
  const warn = scan.issues.filter((i) => !i.note);
  const notes = scan.issues.filter((i) => i.note);
  summary.push({ project: proj, files: scan.stats.files, lines: scan.stats.lines, warnings: warn.length, notes: notes.length });

  if (JSON_OUT) return;
  console.log("### " + proj + " — ملفات: " + scan.stats.files + " · إنذارات: " + warn.length + " · ملاحظات: " + notes.length);
  scan.issues
    .slice()
    .sort((a, b) => (a.note === b.note ? 0 : a.note ? 1 : -1) ||
      (C.SEV_RANK[a.severity] == null ? 9 : C.SEV_RANK[a.severity]) - (C.SEV_RANK[b.severity] == null ? 9 : C.SEV_RANK[b.severity]))
    .forEach((i) => {
      console.log("  - [" + i.severity + (i.note ? " / ملاحظة" : "") + " / " + i.confidenceLabel + "] " +
        i.path + (i.line ? ":" + i.line : "") + " · " + i.rule + " — " + i.problem);
      if (i.evidence && i.evidence.reason) console.log("      سبب الحكم: " + i.evidence.reason);
    });
  console.log("");
});

if (JSON_OUT) {
  console.log(JSON.stringify({ root: ROOT, rules: rulesFile, summary }, null, 1));
} else {
  console.log("الإجمالي: " + summary.reduce((n, s) => n + s.warnings, 0) + " إنذار · " +
    summary.reduce((n, s) => n + s.notes, 0) + " ملاحظة · " + summary.reduce((n, s) => n + s.files, 0) + " ملف");
}
