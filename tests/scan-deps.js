#!/usr/bin/env node
/* فاحص — فحص الاعتماديات على مشاريع المستخدم الحقيقية (بدون شبكة).
   الغرض: إثبات إن قراءة الاعتماديات مابتطلّعش إنذارات كاذبة، وإن اللي
   إصداره مفتوح بيظهر كملاحظة منفصلة، واللي مش موجود بيتخطى بسطر واضح.

   التشغيل: node tests/scan-deps.js   |   node tests/scan-deps.js --root "D:\\x" --json */

"use strict";

const fs = require("fs");
const path = require("path");
const C = require("../core.js");
C.init(require("../rules.json"));

const args = process.argv.slice(2);
function arg(name, def) {
  const i = args.indexOf(name);
  return i !== -1 && args[i + 1] ? args[i + 1] : def;
}
const JSON_OUT = args.indexOf("--json") !== -1;
const ROOT = path.resolve(arg("--root", path.join(__dirname, "..", "..")));
const PROJECTS = ["najda", "techno-app", "techno-ai", "fahes"];
const SKIP_DIR = /(?:^|\/)(?:\.git|\.dart_tool|build|node_modules|\.idea|dist|\.venv|samples)$/;

function walk(dir, base, out) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, e.name);
    const rel = base ? base + "/" + e.name : e.name;
    if (e.isDirectory()) {
      if (SKIP_DIR.test(rel)) continue;
      walk(abs, rel, out);
    } else if (C.isDepFile(rel)) {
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
  const deps = C.scanDependencies(files);
  const issues = C.dependencyIssues(deps);
  const warnings = issues.filter((i) => !i.note);
  const notes = issues.filter((i) => i.note);
  summary.push({ project: proj, manifests: deps.manifests.length, pinned: deps.counts.total, unpinned: deps.counts.unpinned, warnings: warnings.length, notes: notes.length });

  if (JSON_OUT) return;
  console.log("### " + proj + " — ملفات اعتماديات: " + deps.manifests.length + " · مكتبات مثبتة: " + deps.counts.total +
    " · بإصدار مفتوح: " + deps.counts.unpinned + " · إنذارات: " + warnings.length + " · ملاحظات: " + notes.length);
  if (deps.manifests.length) console.log("  الملفات: " + deps.manifests.map((m) => m.path).join("، "));
  console.log("  " + (deps.line || "—"));
  issues.forEach((i) => console.log("  - [" + i.severity + " / " + (i.note ? "ملاحظة" : "إنذار") + " / " + i.confidenceLabel + "] " + i.problem));
  console.log("");
});

if (JSON_OUT) console.log(JSON.stringify({ root: ROOT, summary }, null, 1));
else {
  console.log("الإجمالي: " + summary.reduce((n, s) => n + s.manifests, 0) + " ملف اعتماديات · " +
    summary.reduce((n, s) => n + s.pinned, 0) + " مكتبة مثبتة · " +
    summary.reduce((n, s) => n + s.unpinned, 0) + " بإصدار مفتوح · " +
    summary.reduce((n, s) => n + s.warnings, 0) + " إنذار · " +
    summary.reduce((n, s) => n + s.notes, 0) + " ملاحظة");
}
