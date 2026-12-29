#!/usr/bin/env node
/* فاحص — اختبارات المشروع. مفيش مكتبات: node tests/run-tests.js
   كل الاختبارات لازم تنجح (exit code 0). */

"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");

const C = require("../core.js");
const rules = require("../rules.json");
C.init(rules);

const ROOT = path.join(__dirname, "..");
const SAMPLES = path.join(ROOT, "samples");

let passed = 0;
const failures = [];
const queue = [];

function test(name, fn) { queue.push({ name, fn }); }

function issuesOf(content, name) {
  return C.localScan([{ path: name || "code.txt", content }]).issues;
}

function rulesOf(content) { return issuesOf(content).map((i) => i.rule); }

function sample(name) {
  return fs.readFileSync(path.join(SAMPLES, name), "utf8");
}

/* ------------------------------ 1) الأسرار ------------------------------ */

test("كلمة سر ثابتة بصيغة شائعة بتتلقط (كانت بتتفوت قبل كده)", () => {
  const list = rulesOf('const dbPassword = "MySecretPass123";');
  assert.ok(list.includes("secret-password-literal"), "expected secret-password-literal, got " + list.join(","));
});

test("قيم placeholder معروفة مابتتلقطش", () => {
  const values = ["YOUR_PASSWORD_HERE", "changeme", "CHANGE_ME", "placeholder", "xxxxxxxx", "<PASSWORD>",
    "process.env.DB_PASSWORD", "import.meta.env.VITE_DB_PASS", 'os.environ["DB_PASS"]', "", "...", "******"];
  values.forEach((v) => {
    const code = "const password = " + JSON.stringify(v).replace(/^"|"$/g, '"') + ";";
    assert.ok(!rulesOf(code).includes("secret-password-literal"), "placeholder got flagged: " + v);
  });
});

test("apiSecret بقيمة عشوائية بتتلقط", () => {
  assert.ok(rulesOf('const apiSecret = "Zx8Kq2Lm9vTa4Rw7";').includes("secret-assign"));
  assert.ok(rulesOf('const clientSecret = "a8f3k2m9q1z7W";').includes("secret-assign"));
  assert.ok(rulesOf('apiKey: "k9Q2mZ7xL4pR8tB3"').includes("secret-assign"));
  assert.ok(rulesOf('const apiSecrete = "Zx8Kq2Lm9vTa4Rw7";').includes("secret-assign"));
  assert.ok(rulesOf('const accessToken = "Zx8Kq2Lm9vTa4Rw7";').includes("secret-assign"));
  assert.ok(rulesOf('const privateKey = "Zx8Kq2Lm9vTa4Rw7";').includes("secret-assign"));
});

test("apiSecret بقيمة بيئة أو placeholder أو قصيرة مابتتلقطش", () => {
  assert.ok(!rulesOf("const apiSecret = process.env.API_SECRET;").includes("secret-assign"));
  assert.ok(!rulesOf('const apiSecret = "YOUR_API_SECRET";').includes("secret-assign"));
  assert.ok(!rulesOf('const apiSecret = "changeme";').includes("secret-assign"));
  assert.ok(!rulesOf('const apiSecret = "abc12";').includes("secret-assign"));
  assert.ok(!rulesOf('const apiSecret = "";').includes("secret-assign"));
  assert.ok(!rulesOf('const secretaryName = "Zx8Kq2Lm9vTa4Rw7";').includes("secret-assign"));
});

test("isPlaceholder بيميز القوالب عن القيم الحقيقية", () => {
  ["YOUR_TOKEN_HERE", "changeme", "placeholder", "xxx", "<token>", "process.env.X", ""].forEach((v) => {
    assert.strictEqual(C.isPlaceholder(v), true, "should be placeholder: " + v);
  });
  ["MySecretPass123", "Zx8Kq2Lm9vTa4Rw7", "hunter2", "S3cr3t-P@ssw0rd"].forEach((v) => {
    assert.strictEqual(C.isPlaceholder(v), false, "should NOT be placeholder: " + v);
  });
});

test("توكن AWS بيتلقط", () => {
  assert.ok(rulesOf('const id = "AKIA4Q7Z2XK9PLM3TUVW";').includes("secret-aws-key"));
});

test("قاعدة سر واحدة لكل سطر (مفيش تكرار)", () => {
  const list = issuesOf('const apiKey = "AKIA4Q7Z2XK9PLM3TUVW";').filter((i) => i.rule.indexOf("secret-") === 0);
  assert.strictEqual(list.length, 1);
});

/* ----------------------------- 2) innerHTML ----------------------------- */

test("innerHTML بمتغير: ثغرة عالية ومعاها إصلاح جاهز", () => {
  const list = issuesOf("box.innerHTML = comment.body;");
  const hit = list.find((i) => i.rule === "xss-innerhtml");
  assert.ok(hit, "should be flagged");
  assert.strictEqual(hit.severity, "عالي");
  assert.ok(hit.after.indexOf(".textContent") !== -1);
  assert.ok(!hit.note);
});

test("innerHTML بنص ثابت: ملاحظة منخفضة من غير إصلاح", () => {
  const hit = issuesOf('box.innerHTML = "<strong>تنبيه</strong>";').find((i) => i.rule === "xss-innerhtml");
  assert.ok(hit, "note should still be reported");
  assert.strictEqual(hit.severity, "منخفض");
  assert.strictEqual(hit.after, "");
  assert.strictEqual(hit.fix, "");
  assert.strictEqual(hit.note, true);
  assert.strictEqual(hit.category, "quality");
});

test("قالب بدون متغيرات = ثابت، وقالب بمتغير = ثغرة", () => {
  const staticHit = issuesOf("box.innerHTML = `نص ثابت`;").find((i) => i.rule === "xss-innerhtml");
  assert.strictEqual(staticHit.severity, "منخفض");
  assert.strictEqual(staticHit.note, true);

  const dynHit = issuesOf("box.innerHTML = `hi ${name}`;").find((i) => i.rule === "xss-innerhtml");
  assert.strictEqual(dynHit.severity, "عالي");
  assert.ok(!dynHit.note);
});

test("نص ثابت + متغير = تعبير متغير، مش ثابت", () => {
  const hit = issuesOf('box.innerHTML = "<b>" + name;').find((i) => i.rule === "xss-innerhtml");
  assert.strictEqual(hit.severity, "عالي");
});

test("+= بنص ثابت بتتحول ملاحظة", () => {
  const hit = issuesOf('box.innerHTML += "<br>";').find((i) => i.rule === "xss-innerhtml");
  assert.strictEqual(hit.note, true);
  assert.strictEqual(hit.severity, "منخفض");
});

/* ------------------- 3) مشروع حقيقي مقابل مقتطف ملف ------------------- */

test("مقتطف ملف واحد: مفيش تنبيه «مفيش اختبارات»", () => {
  const list = issuesOf("const a = 1;\n", "app.js");
  assert.ok(!list.some((i) => i.rule === "project-tests"));
});

test("مشروع بأكتر من ملف: تنبيه «مفيش اختبارات» بيظهر", () => {
  const res = C.localScan([
    { path: "src/app.js", content: "const a = 1;\n" },
    { path: "src/util.js", content: "const b = 2;\n" }
  ]);
  assert.ok(res.issues.some((i) => i.rule === "project-tests"));
});

test("مشروع فيه اختبارات: التنبيه بيختفي", () => {
  const res = C.localScan([
    { path: "src/app.js", content: "const a = 1;\n" },
    { path: "tests/app.test.js", content: "const t = 1;\n" }
  ]);
  assert.ok(!res.issues.some((i) => i.rule === "project-tests"));
});

test("isProjectLike: ملف واحد مش مشروع", () => {
  assert.strictEqual(C.isProjectLike([{ path: "code.txt", content: "x" }]), false);
  assert.strictEqual(C.isProjectLike([{ path: "a.js", content: "x" }, { path: "b.js", content: "y" }]), true);
});

/* ------------------------ 4) صياغة الأعداد العربية ------------------------ */

test("جمع الأعداد العربي", () => {
  assert.strictEqual(C.arCount(0, "issue"), "0 مشكلة");
  assert.strictEqual(C.arCount(1, "issue"), "مشكلة واحدة");
  assert.strictEqual(C.arCount(2, "issue"), "مشكلتين");
  assert.strictEqual(C.arCount(3, "issue"), "3 مشاكل");
  assert.strictEqual(C.arCount(10, "issue"), "10 مشاكل");
  assert.strictEqual(C.arCount(11, "issue"), "11 مشكلة");
  assert.strictEqual(C.arCount(1, "file"), "ملف واحد");
  assert.strictEqual(C.arCount(2, "file"), "ملفين");
  assert.strictEqual(C.arCount(5, "file"), "5 ملفات");
  assert.strictEqual(C.arCount(2, "line"), "سطرين");
});

/* ------------------------------ 5) المحرك ------------------------------ */

test("قراءة اللصق بأكتر من ملف", () => {
  const parsed = C.parsePaste("### index.html\n<h1>hi</h1>\n### api/x.js\nexport default 1;\n", "code.txt");
  assert.strictEqual(parsed.files.length, 2);
  assert.strictEqual(parsed.files[0].path, "index.html");
  assert.strictEqual(parsed.files[1].path, "api/x.js");
  assert.ok(parsed.files[0].content.indexOf("<h1>") !== -1);
});

test("قراءة اللصق: ملف واحد عادي", () => {
  const parsed = C.parsePaste("const a = 1;\n", "single.js");
  assert.strictEqual(parsed.files.length, 1);
  assert.strictEqual(parsed.files[0].path, "single.js");
});

test("تطبيق الإصلاح والتحقق: الثغرة بتتقفل", async () => {
  const content = "function render(box, data) {\n  box.innerHTML = data.body;\n}\n";
  const issues = C.localScan([{ path: "app.js", content }]).issues;
  const issue = issues.find((i) => i.rule === "xss-innerhtml");
  assert.ok(issue);

  const file = { path: "app.js", original: content, current: content };
  const baseline = C.securityRulesOf(file);
  const res = C.applyFix(issue, file, issue.after);
  assert.strictEqual(res.ok, true);

  file.current = res.content;
  issue.appliedAfter = issue.after;
  const v = await C.verifyFix(issue, [{ path: file.path, original: file.original, current: file.current }], {
    previousContent: res.previous,
    baselineRules: baseline,
    ambiguous: res.ambiguous
  });
  assert.strictEqual(v.status, "fixed_verified", v.summary);
  assert.ok(v.steps.every((s) => s.ok === true));
});

test("الفرق بين النسختين", () => {
  const ops = C.diffLines("a\nb\nc", "a\nB\nc");
  const text = ops.map((o) => o.type + o.text).join("|");
  assert.strictEqual(text, " a|-b|+B| c");
});

test("zip: توقيع صحيح واسم الملف جواه", () => {
  const bytes = C.toZip([{ path: "a.js", content: "const a = 1;" }]);
  assert.strictEqual(bytes[0], 0x50);
  assert.strictEqual(bytes[1], 0x4b);
  const text = Buffer.from(bytes).toString("latin1");
  assert.ok(text.indexOf("a.js") !== -1);
});

test("التقرير فيه الأقسام والإصلاح", () => {
  const content = "box.innerHTML = data.body;\n";
  const issues = C.localScan([{ path: "app.js", content }]).issues;
  const md = C.buildReport({ files: [{ path: "app.js", content }], issues, ai: { status: "off" } });
  assert.ok(md.indexOf("# تقرير فاحص") === 0);
  assert.ok(md.indexOf("## الثغرات الأمنية المفتوحة") !== -1);
  assert.ok(md.indexOf("innerHTML") !== -1);
  assert.ok(md.indexOf("الـ AI مش راجع") !== -1);
});

test("قبول/رفض ردود الـ AI", () => {
  const bad = C.validateAiIssues([{ problem: "x" }], "a.js");
  assert.strictEqual(bad.issues.length, 0);
  assert.strictEqual(bad.rejected, 1);

  const good = C.validateAiIssues([{ problem: "ثغرة", why: "ليه", fix: "كود", severity: "high", line: 3, rule: "xss-innerhtml" }], "a.js");
  assert.strictEqual(good.issues.length, 1);
  assert.strictEqual(good.issues[0].severity, "عالي");
  assert.strictEqual(good.issues[0].path, "a.js");
  assert.strictEqual(good.issues[0].source, "ai");
});

test("استخراج JSON من رد فيه ```", () => {
  const arr = C.extractJsonArray('```json\n[{"problem":"x"}]\n```');
  assert.ok(Array.isArray(arr));
  assert.strictEqual(arr.length, 1);
  assert.strictEqual(C.extractJsonArray("مش JSON"), null);
});

test("الملفات المضغوطة: أسرار بتتلقط، قواعد تانية بتتخطى", () => {
  const minified = "var a=1;" + "x".repeat(4000) + 'var k="AKIA4Q7Z2XK9PLM3TUVW";';
  const list = C.localScan([{ path: "bundle.min.js", content: minified }]).issues;
  assert.ok(list.some((i) => i.rule === "secret-aws-key"));
  assert.ok(!list.some((i) => i.rule === "xss-innerhtml"));
});

test("statsOf: العدادات بتطابق القائمة", () => {
  const content = 'box.innerHTML = data.body;\nconst password = "MySecretPass123";\n';
  const res = C.localScan([{ path: "a.js", content }]);
  assert.strictEqual(res.stats.files, 1);
  assert.strictEqual(res.stats.total, res.issues.length);
  assert.strictEqual(res.stats.high, res.issues.filter((i) => i.severity === "عالي").length);
});

/* -------------------------- 6) أخطاء الـ AI -------------------------- */

test("أخطاء الـ AI عربية ومعاها خطوة جاية", () => {
  const ai = require("../api/_aiErrors.js");
  ["no_key", "key_invalid", "quota", "timeout", "bad_json", "network"].forEach((code) => {
    const d = ai.describe(code);
    assert.ok(d.error && d.next, code);
    assert.ok(/[\u0600-\u06FF]/.test(d.error), "not arabic: " + d.error);
    assert.ok(!/\b(?:the|please|not valid|invalid|failed|error|quota exceeded|permission denied|missing)\b/i.test(d.error),
      "english sentence leaked in " + code + ": " + d.error);
    assert.ok(d.error.indexOf("الخطوة") === -1);
    assert.strictEqual(d.code, code);
  });
  assert.ok(ai.line(ai.describe("quota")).indexOf("الخطوة الجاية") !== -1);
  assert.strictEqual(ai.codeFromStatus(429), "quota");
  assert.strictEqual(ai.codeFromStatus(401), "key_invalid");
  assert.strictEqual(ai.codeFromStatus(404), "model_missing");
  assert.strictEqual(ai.codeFromStatus(400, "API key not valid"), "key_invalid");
});

test("دالة المراجعة بترد عربي لما مفيش مفتاح", async () => {
  if (process.env.GEMINI_API_KEY) return "skipped (مفتاح موجود في البيئة)";
  delete require.cache[require.resolve("../api/review.js")];
  const handler = require("../api/review.js");
  const out = await new Promise((resolve) => {
    const res = {
      code: 0,
      status(c) { this.code = c; return this; },
      json(o) { resolve({ code: this.code, body: o }); }
    };
    handler({ method: "POST", body: { file: { path: "a.js", content: "const a = 1;" } } }, res);
  });
  assert.strictEqual(out.code, 503);
  assert.ok(/مفتاح/.test(out.body.error));
  assert.ok(/الخطوة الجاية/.test(out.body.error));
  assert.ok(/[\u0600-\u06FF]/.test(out.body.error));
  assert.ok(!/\b(?:the|please|invalid|failed|error|missing)\b/i.test(out.body.error));
});

test("دالة المراجعة بترفض الطريقة الغلط", async () => {
  const handler = require("../api/review.js");
  const out = await new Promise((resolve) => {
    const res = { code: 0, status(c) { this.code = c; return this; }, json(o) { resolve({ code: this.code, body: o }); } };
    handler({ method: "GET" }, res);
  });
  assert.strictEqual(out.code, 405);
});

/* -------------------------- 7) الواجهة (فحص ثابت) -------------------------- */

test("الـ AI مقفول افتراضيًا في الواجهة", () => {
  const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
  assert.ok(/<input type="checkbox" id="aiToggle">/.test(html), "aiToggle should be unchecked");
  assert.ok(/<input type="checkbox" id="aiConsent">/.test(html), "aiConsent should be unchecked");
  assert.ok(/<input type="checkbox" id="urlAiConsent">/.test(html), "urlAiConsent should be unchecked");
  assert.ok(html.indexOf('id="aiToggle" checked') === -1);
});

test("أزرار النسخ مختلفة النص", () => {
  const app = fs.readFileSync(path.join(ROOT, "app.js"), "utf8");
  assert.ok(app.indexOf("نسخ الإصلاح") !== -1);
  assert.ok(app.indexOf("نسخ الكود المصحح") !== -1);
});

test("«امسح الكل» بيمسح الحالة كلها", () => {
  const app = fs.readFileSync(path.join(ROOT, "app.js"), "utf8");
  assert.ok(app.indexOf("function clearAll") !== -1);
  ["D.pasteBox.value = \"\"", "D.singleName.value = \"code.txt\"", "S.url = null", "D.navCount.textContent = \"0\""].forEach((frag) => {
    assert.ok(app.indexOf(frag) !== -1, "missing: " + frag);
  });
});

test("كس الـ CSS بيلف بدل التمرير الأفقي", () => {
  const css = fs.readFileSync(path.join(ROOT, "styles.css"), "utf8");
  const block = css.slice(css.indexOf(".fixwrap pre"), css.indexOf(".fixwrap pre") + 400);
  assert.ok(block.indexOf("white-space: pre-wrap") !== -1);
  assert.ok(block.indexOf("unicode-bidi: plaintext") !== -1);
  assert.ok(block.indexOf("overflow-x: auto") === -1);
});

/* --------------------------- 8) العينات --------------------------- */

const EXPECTED = {
  "vuln-01-password.js": "secret-password-literal",
  "vuln-02-apisecret.js": "secret-assign",
  "vuln-03-innerhtml-var.js": "xss-innerhtml",
  "vuln-04-sql-concat.js": "sqli-concat",
  "vuln-05-aws-token.js": "secret-aws-key"
};

test("العينات: 5 من 5 ثغرات مزروعة اتلقطت", () => {
  let caught = 0;
  Object.keys(EXPECTED).forEach((name) => {
    const list = C.localScan([{ path: name, content: sample(name) }]).issues;
    if (list.some((i) => i.rule === EXPECTED[name])) caught++;
  });
  assert.strictEqual(caught, 5);
});

test("العينة السليمة: صفر إنذارات", () => {
  const list = C.localScan([{ path: "clean-sample.js", content: sample("clean-sample.js") }]).issues;
  assert.deepStrictEqual(list.map((i) => i.rule), []);
});

test("العينة الخادعة: صفر أو ملاحظة منخفضة بس", () => {
  const list = C.localScan([{ path: "decoy-static-innerhtml.js", content: sample("decoy-static-innerhtml.js") }]).issues;
  list.forEach((i) => assert.strictEqual(i.severity, "منخفض", "decoy got a real warning: " + i.severity));
  assert.ok(list.every((i) => i.note !== false));
});


/* ================= 9) v1.2: التهريب، try/catch، الثقة، الدليل ================= */

function noteOf(content, ruleId, name) {
  return issuesOf(content, name).find((i) => i.rule === ruleId);
}
function allOf(content, ruleId, name) {
  return issuesOf(content, name).filter((i) => i.rule === ruleId);
}

test("innerHTML بدالة تهريب معرّفة في نفس الملف: ملاحظة، مش ثغرة", () => {
  const code = [
    "function esc(s) {",
    '  return String(s).replace(/[&<>"\']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]; });',
    "}",
    'function render(box, data) { box.innerHTML = "<b>" + esc(data.name) + "</b>"; }'
  ].join("\n");
  const hit = noteOf(code, "xss-innerhtml");
  assert.ok(hit, "الملاحظة لازم تظهر");
  assert.strictEqual(hit.note, true);
  assert.strictEqual(hit.severity, "منخفض");
  assert.strictEqual(hit.category, "quality");
  assert.strictEqual(hit.fix, "");
  assert.strictEqual(hit.after, "");
  assert.strictEqual(hit.confidence, "confirmed");
});

test("دالة تهريب معرّفة محليًا (escapeHtml) بتنزل الإنذار لملاحظة", () => {
  const code = 'function escapeHtml(v) { return v.replace(/&/g, "&amp;").replace(/</g, "&lt;"); }\n' +
    "el.innerHTML = '<p>' + escapeHtml(text) + '</p>';";
  const hit = noteOf(code, "xss-innerhtml");
  assert.ok(hit);
  assert.strictEqual(hit.note, true);
});

test("variable اتبنى في سطر تاني بـ esc: ملاحظة", () => {
  const code = [
    "function esc(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;'); }",
    "function show(box, list) {",
    "  var html = list.map(function (x) { return '<i>' + esc(x) + '</i>'; }).join('');",
    "  box.innerHTML = html;",
    "}"
  ].join("\n");
  const hit = noteOf(code, "xss-innerhtml");
  assert.ok(hit);
  assert.strictEqual(hit.note, true, "should be a note, not a flaw");
});

test("متغير خام جوه قيمة مبنية = ثغرة عالية بإصلاح", () => {
  const code = 'var html = "<b>" + req.body.name + "</b>";\nbox.innerHTML = html;';
  const hit = noteOf(code, "xss-innerhtml");
  assert.ok(hit);
  assert.strictEqual(hit.note, false);
  assert.strictEqual(hit.severity, "عالي");
  assert.ok(hit.after.indexOf(".textContent") !== -1);
  assert.strictEqual(hit.confidence, "confirmed");
});

test("قالب JS فيه متغير مهرّب = ملاحظة، وفيه متغير خام = ثغرة", () => {
  const escaped = noteOf("box.innerHTML = `<b>${esc(name)}</b>`;", "xss-innerhtml");
  assert.strictEqual(escaped.note, true);
  const raw = noteOf("box.innerHTML = `<b>${name}</b>`;", "xss-innerhtml");
  assert.strictEqual(raw.note, false);
});

test("document.write بقيم مهرّبة = ملاحظة، وبمتغير خام = إنذار", () => {
  const okCode = 'function esc(s) { return s.replace(/&/g, "&amp;").replace(/</g, "&lt;"); }\n' +
    'w.document.write("<h3>" + esc(file.name) + "</h3>");';
  const okHit = noteOf(okCode, "xss-document-write");
  assert.strictEqual(okHit.note, true);
  assert.strictEqual(okHit.severity, "منخفض");

  const badHit = noteOf('w.document.write("<h3>" + userName + "</h3>");', "xss-document-write");
  assert.strictEqual(badHit.note, false);
  assert.strictEqual(badHit.severity, "متوسط");
});

test("insertAdjacentHTML مع DOMPurify = ملاحظة", () => {
  const hit = noteOf('el.insertAdjacentHTML("beforeend", DOMPurify.sanitize(raw));', "xss-insertadjacenthtml");
  assert.strictEqual(hit.note, true);
  assert.strictEqual(hit.confidence, "confirmed");
});

test("outerHTML ومنظّف معروف = ملاحظة", () => {
  const hit = noteOf("el.outerHTML = sanitizeHtml(html);", "xss-outerhtml");
  assert.strictEqual(hit.note, true);
});

test("net-no-try: النداء جوه try/catch مش إنذار", () => {
  const code = "async function f() {\n  try {\n    const r = await fetch(url);\n    return r.json();\n  } catch (e) {\n    show(e);\n  }\n}";
  assert.strictEqual(allOf(code, "net-no-try").length, 0);
});

test("net-no-try: .catch( متسلسل مش إنذار", () => {
  const code = "function f() {\n  return fetch(url)\n    .then(function (r) { return r.json(); })\n    .catch(function (e) { show(e); });\n}";
  assert.strictEqual(allOf(code, "net-no-try").length, 0);
});

test("net-no-try: الدالة async وجواها catch مش إنذار", () => {
  const code = "async function f() {\n  var r = await fetch(url);\n  try { return r.json(); } catch (e) { show(e); }\n}";
  assert.strictEqual(allOf(code, "net-no-try").length, 0);
});

test("net-no-try: الدالة async وكل استدعاءاتها في try/catch مش إنذار", () => {
  const code = "async function load() { return await fetch(url); }\nasync function main() { try { await load(); } catch (e) { show(e); } }";
  assert.strictEqual(allOf(code, "net-no-try").length, 0);
});

test("net-no-try: نداء من غير أي معالجة بينذر", () => {
  const hits = allOf("function f() { const r = fetch(url); return r; }", "net-no-try");
  assert.strictEqual(hits.length, 1);
  assert.strictEqual(hits[0].confidence, "confirmed");
  assert.ok(/try\/catch/.test(hits[0].evidence.reason));
});

test("net-no-try: try/finally من غير catch مش معالجة", () => {
  assert.strictEqual(allOf("function f() { try { fetch(url); } finally { done(); } }", "net-no-try").length, 1);
});

test("net-no-try: استدعاء في دالة async من غير try بينذر", () => {
  const code = "async function load() { return await fetch(url); }\nasync function main() { await load(); }";
  assert.strictEqual(allOf(code, "net-no-try").length, 1);
});

/* --------- حالات حقيقية من مشاريع المستخدم (التحقق النهائي v1.2) --------- */

test("service worker: fetch جوه then بدون catch بينذر (من techno-ai/sw.js)", () => {
  const code = [
    "self.addEventListener('fetch', (event) => {",
    "  event.respondWith(",
    "    caches.match(request).then((cached) => {",
    "      if (cached) return cached;",
    "      return fetch(request).then((response) => {",
    "        const copy = response.clone();",
    "        caches.open(VERSION).then((cache) => cache.put(request, copy));",
    "        return response;",
    "      });",
    "    })",
    "  );",
    "});"
  ].join("\n");
  assert.strictEqual(allOf(code, "net-no-try").length, 1);
});

test("نفس الـ fetch لو عليه .catch( مابينذرش (الفرع التاني من نفس الملف)", () => {
  const code = [
    "event.respondWith(",
    "  fetch(request)",
    "    .then((response) => { return response; })",
    "    .catch(() => caches.match('/index.html'))",
    ");"
  ].join("\n");
  assert.strictEqual(allOf(code, "net-no-try").length, 0);
});

test("AndroidManifest.xml: سطر «مش متأكد» مش إنذار (الـ xmlns كان إنذار كاذب)", () => {
  const code = '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n' +
    '  <uses-permission android:name="android.permission.INTERNET"/>\n</manifest>\n';
  const list = C.localScan([{ path: "android_snippet/AndroidManifest.xml", content: code }]).issues;
  assert.deepStrictEqual(list.filter((i) => !i.note).map((i) => i.rule), []);
  assert.strictEqual(list.filter((i) => i.note).length, 1);
});

test("catch (e) {} بيتحسب إنذار حقيقي مش كاذب — حتى لو المتشنج localStorage", () => {
  const hits = allOf("try { localStorage.setItem(K, v); } catch (e) {}", "empty-catch");
  assert.strictEqual(hits.length, 1);
  assert.strictEqual(hits[0].severity, "منخفض");
  assert.strictEqual(hits[0].confidence, "confirmed");
});

test("pubspec.yaml / analysis_options.yaml: مفيش إنذارات", () => {
  ["pubspec.yaml", "analysis_options.yaml"].forEach((name) => {
    const list = C.localScan([{ path: name, content: "dependencies:\n  http: ^1.0.0\n" }]).issues;
    assert.deepStrictEqual(list.filter((i) => !i.note).map((i) => i.rule), [], name);
  });
});

/* ------------------------- ملفات البيانات ------------------------- */

test("ملفات البيانات: مفيش إنذارات، وبس سطر «مش متأكد»", () => {
  ["rules.json", "yarn.lock", "bundle.min.js", "vercel.json", "config.yml"].forEach((name) => {
    const list = C.localScan([{ path: name, content: 'var x = 1;\nbox.innerHTML = userInput;\nfetch("http://x.test/a");\n' }]).issues;
    const real = list.filter((i) => !i.note);
    assert.deepStrictEqual(real.map((i) => i.rule), [], "data file got a warning: " + name);
    assert.ok(list.some((i) => i.rule === "data-file-skip"), "no review note for " + name);
  });
});

/* ملفات الاعتماديات مش «ملف بيانات مش متأكد»: ليها محلل خاص بيها في v1.6. */
test("ملفات الاعتماديات: مفيش سطر «مش متأكد» ومفيش إنذار من قواعد الكود", () => {
  ["package.json", "package-lock.json", "composer.json", "composer.lock", "pubspec.yaml", "pubspec.lock", "go.mod", "requirements.txt"].forEach((name) => {
    const content = '{"dependencies":{"lodash":"4.17.11"}}\n# ملاحظة: الملف ده مش كود\n';
    const list = C.localScan([{ path: name, content }]).issues;
    assert.deepStrictEqual(list.filter((i) => !i.note).map((i) => i.rule), [], "dep file got a warning: " + name);
    assert.strictEqual(list.filter((i) => i.rule === "data-file-skip").length, 0, "dep file got the data note: " + name);
  });
});

test("rules.json نفسه: صفر إنذارات", () => {
  const content = fs.readFileSync(path.join(ROOT, "rules.json"), "utf8");
  const list = C.localScan([{ path: "rules.json", content }]).issues;
  assert.strictEqual(list.filter((i) => !i.note).length, 0);
  assert.strictEqual(list.filter((i) => i.note).length, 1);
});

test("مفاتيح حقيقية في .env لسه بتتلقط", () => {
  const list = C.localScan([{ path: ".env", content: 'AWS_KEY="AKIA4Q7Z2XK9PLM3TUVW"\n' }]).issues;
  assert.ok(list.some((i) => i.rule === "secret-aws-key"), "secret in .env was missed");
});

/* ------------------------- الثقة والدليل ------------------------- */

test("كل قاعدة ليها مستوى ثقة معروف", () => {
  const rules = require("../rules.json");
  const bad = rules.codeRules.concat(rules.fileChecks, rules.projects || [], rules.projectRules || [])
    .filter((r) => ["confirmed", "likely", "review"].indexOf(r.confidence) === -1)
    .map((r) => r.id);
  assert.deepStrictEqual(bad, []);
});

test("كل نتيجة معاها دليل وثقة", () => {
  const code = 'box.innerHTML = body;\nconst password = "MySecretPass123";\nfetch("http://x.test/a");\n';
  const list = issuesOf(code, "app.js");
  assert.ok(list.length >= 3);
  list.forEach((i) => {
    assert.ok(i.evidence, "no evidence on " + i.rule);
    assert.ok(i.evidence.reason && i.evidence.reason.length > 5, "no reason on " + i.rule);
    assert.ok(["confirmed", "likely", "review"].indexOf(i.confidence) !== -1, "bad confidence on " + i.rule);
    assert.ok(/مؤكد|مرجّح|مراجعة/.test(i.confidenceLabel), "bad confidence label on " + i.rule);
  });
});

test("دليل السر بيمسك القيمة (مفيش سر خام في الدليل)", () => {
  const list = issuesOf('const dbPassword = "MySecretPass123";', "app.js");
  const hit = list.find((i) => i.rule === "secret-password-literal");
  assert.ok(hit);
  assert.ok(hit.evidence.snippet.indexOf("MySecretPass123") === -1, "secret leaked in evidence: " + hit.evidence.snippet);
  assert.ok(hit.evidence.line === 1);
});

test("قاعدة من غير confidence بتتعامل «مراجعة»", () => {
  assert.strictEqual(C.normalizeConfidence(undefined), "review");
  assert.strictEqual(C.normalizeConfidence("high"), "confirmed");
  assert.strictEqual(C.normalizeConfidence("مرجّح"), "likely");
});

/* --------------- فحص فاحص على كوده هو (معيار الدقة) --------------- */

test("كود فاحص نفسه: صفر إنذارات كاذبة", () => {
  const files = ["index.html", "app.js", "core.js", "api/scan-url.js", "api/review.js",
    "api/_aiErrors.js", "api/_catalog.js", "api/_urlchecks.js", "api/_gemini.js"];
  const content = files.map((f) => ({ path: f, content: fs.readFileSync(path.join(ROOT, f), "utf8") }));
  const found = [];
  content.forEach((f) => {
    const list = C.localScan([f]).issues.filter((i) => !i.note && i.rule.indexOf("long-file") !== 0);
    list.forEach((i) => found.push(i.path + ":" + i.line + " " + i.rule));
  });
  assert.deepStrictEqual(found, [], "إنذار مش متوقع: " + found.join(" | "));
});

test("كود فاحص نفسه: الـ XSS كله ملاحظات مهرّبة", () => {
  const app = fs.readFileSync(path.join(ROOT, "app.js"), "utf8");
  const xss = C.localScan([{ path: "app.js", content: app }]).issues.filter((i) => /^xss-/.test(i.rule));
  assert.ok(xss.length >= 2);
  xss.forEach((i) => {
    assert.strictEqual(i.note, true, i.rule + " at " + i.line + " got a real warning");
    assert.strictEqual(i.severity, "منخفض");
  });
});

test("كود فاحص نفسه: الـ fetch اللي عليه معالجة مش ظاهر", () => {
  const app = fs.readFileSync(path.join(ROOT, "app.js"), "utf8");
  const net = C.localScan([{ path: "app.js", content: app }]).issues.filter((i) => i.rule === "net-no-try");
  assert.deepStrictEqual(net.map((i) => i.line), []);
});

/* ================= 10) v1.3: Dart / Flutter ================= */

function dartLines(lines) { return lines.join("\n"); }
function warningsOf(content, name) { return issuesOf(content, name).filter((i) => !i.note); }
function problemsOf(content, name, ruleId) { return warningsOf(content, name).filter((i) => i.rule === ruleId); }

test("Dart: http.post من غير معالجة بينذر (net-no-try-dart)", () => {
  const code = dartLines([
    "Future<String> load() async {",
    "  final r = await http.post(Uri.parse('https://x.test/api'), body: '{}');",
    "  return r.body;",
    "}"
  ]);
  const hits = problemsOf(code, "lib/a.dart", "net-no-try-dart", "lib/x.dart");
  assert.strictEqual(hits.length, 1);
  assert.strictEqual(hits[0].severity, "متوسط");
  assert.strictEqual(hits[0].confidence, "confirmed");
  assert.strictEqual(hits[0].line, 2);
});

test("Dart: النداء جوه try مع on ... catch مش إنذار", () => {
  const code = dartLines([
    "Future<String> load() async {",
    "  try {",
    "    final r = await http.post(Uri.parse('https://x.test/api'), body: '{}');",
    "    return r.body;",
    "  } on http.ClientException catch (e) {",
    "    return 'x';",
    "  }",
    "}"
  ]);
  assert.strictEqual(allOf(code, "net-no-try-dart", "lib/x.dart").length, 0);
});

test("Dart: on TimeoutException { } من غير catch كمان معالجة", () => {
  const code = dartLines([
    "Future<void> go() async {",
    "  try {",
    "    await http.get(Uri.parse('https://x.test/g'));",
    "  } on TimeoutException {",
    "    print('t');",
    "  }",
    "}"
  ]);
  assert.strictEqual(allOf(code, "net-no-try-dart", "lib/x.dart").length, 0);
});

test("Dart: .catchError( مش إنذار", () => {
  const code = dartLines([
    "Future<void> go() {",
    "  return http.get(Uri.parse('https://x.test/g')).catchError((Object e) { print(e); });",
    "}"
  ]);
  assert.strictEqual(allOf(code, "net-no-try-dart", "lib/x.dart").length, 0);
});

test("Dart: دالة async وجواها try/catch مش إنذار", () => {
  const code = dartLines([
    "Future<int> go() async {",
    "  try {",
    "    final r = await http.get(Uri.parse('https://x.test/g'));",
    "    return r.statusCode;",
    "  } catch (e) {",
    "    return 0;",
    "  }",
    "}"
  ]);
  assert.strictEqual(allOf(code, "net-no-try-dart", "lib/x.dart").length, 0);
});

test("Dart: النداء المقسوم على أسطر بيتلقط", () => {
  const bad = dartLines([
    "Future<String> reply() async {",
    "  final res = await _client",
    "      .post(Uri.parse('https://x.test/c'), body: '{}');",
    "  return res.body;",
    "}"
  ]);
  const hits = allOf(bad, "net-no-try-dart", "lib/x.dart");
  assert.strictEqual(hits.length, 1);
  assert.ok(hits[0].evidence.snippet.indexOf(".post(") !== -1, "الدليل لازم يوضّح النداء كله");

  const good = dartLines([
    "Future<String> reply() async {",
    "  http.Response response;",
    "  try {",
    "    response = await _client",
    "        .post(Uri.parse('https://x.test/c'), body: '{}')",
    "        .timeout(const Duration(seconds: 45));",
    "  } on TimeoutException {",
    "    throw StateError('t');",
    "  } on http.ClientException {",
    "    throw StateError('c');",
    "  }",
    "  return response.body;",
    "}"
  ]);
  assert.strictEqual(allOf(good, "net-no-try-dart", "lib/x.dart").length, 0);
});

test("Dart: http.Client() وDio() لوحدهم مش نداء شبكة", () => {
  const code = dartLines([
    "class B {",
    "  B({http.Client? client}) : _client = client ?? http.Client();",
    "  final http.Client _client;",
    "  final dio = Dio();",
    "}"
  ]);
  assert.strictEqual(allOf(code, "net-no-try-dart", "lib/x.dart").length, 0);
});

test("Dart: Dio و__client وHttpClient() كلهم بيتلقطوا", () => {
  ["await dio.post('https://x.test/a');",
    "await _dio.get('https://x.test/a');",
    "await HttpClient().getUrl(Uri.parse('https://x.test/a'));",
    "await http.Client().post(Uri.parse('https://x.test/a'));",
    "await client.delete(Uri.parse('https://x.test/a'));"
  ].forEach((line) => {
    const code = "Future<void> f() async {\n  " + line + "\n}";
    assert.strictEqual(allOf(code, "net-no-try-dart", "lib/x.dart").length, 1, "اتفوت: " + line);
  });
});

test("Dart: في نفس الملف، نداء معالج وواحد مش معالج — واحد بس بينذر", () => {
  const code = dartLines([
    "Future<void> a() async {",
    "  try { await http.get(Uri.parse('https://x.test/1')); } catch (e) { print(e); }",
    "}",
    "Future<void> b() async {",
    "  await http.get(Uri.parse('https://x.test/2'));",
    "}"
  ]);
  const hits = allOf(code, "net-no-try-dart", "lib/x.dart");
  assert.strictEqual(hits.length, 1);
  assert.strictEqual(hits[0].line, 5);
});

test("Dart: مفاتيح Google/OpenAI/AWS/GitHub/Telegram/JWT/Bearer كلها بتتلقط جوه نص Dart", () => {
  const cases = [
    ["AIzaSyD-1234567890abcdefghijklmnopqrstu", "secret-google-api-key"],
    ["sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12", "secret-openai-key"],
    ["AKIA4Q7Z2XK9PLM3TUVW", "secret-aws-key"],
    ["ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", "secret-github-token"],
    ["123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw", "secret-telegram-bot"],
    ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N", "secret-jwt"]
  ];
  cases.forEach(([value, rule]) => {
    const code = "class C {\n  static const String k = '" + value + "';\n}";
    assert.ok(allOf(code, rule, "lib/c.dart").length >= 1, "اتفوت " + rule);
  });
  const bearer = "class C {\n  final h = 'Bearer " + "a1b2c3d4e5f6g7h8i9j0k1l2" + "';\n}";
  assert.ok(allOf(bearer, "secret-bearer", "lib/c.dart").length >= 1, "اتفوت Bearer");
});

test("Dart: مفتاح Google في تعريف const بيتلقط", () => {
  const hits = allOf("class C {\n  static const String k = 'AIzaSyD-1234567890abcdefghijklmnopqrstu';\n}", "secret-google-api-key");
  assert.strictEqual(hits.length, 1);
});

test("Dart: مفتاح عشوائي في final باسم فيه Key بيتلقط (secret-dart-assign)", () => {
  ["final signingKey = 'Zx8Kq2Lm9vTa4Rw7';",
    "static const _encryptionKey = 'k9Q2mZ7xL4pR8tB3';",
    "const String bot_token = 'a8f3k2m9q1z7w5e4';"
  ].forEach((line) => {
    const code = "class C {\n  " + line + "\n}";
    assert.ok(allOf(code, "secret-dart-assign", "lib/x.dart").length >= 1 || allOf(code, "secret-assign", "lib/x.dart").length >= 1,
      "اتفوت: " + line);
  });
});

test("Dart: قراءة من البيئة مش سر", () => {
  const code = dartLines([
    "class C {",
    "  static const String _key = String.fromEnvironment('API_KEY');",
    "  final _token = Platform.environment['TOKEN'] ?? '';",
    "}"
  ]);
  assert.strictEqual(warningsOf(code, "lib/c.dart").filter((i) => i.rule.indexOf("secret-") === 0).length, 0);
  assert.strictEqual(C.isPlaceholder("String.fromEnvironment('K')"), true);
  assert.strictEqual(C.isPlaceholder("Platform.environment['K']"), true);
});

test("Dart: القيمة القصيرة أو غير العشوائية مش إنذار", () => {
  ["final cacheKey = 'v1_cache_key';", "final keyName = 'drawer';", "final apiKey = 'changeme';",
    "static const Key sidebarKey = Key('drawer');"
  ].forEach((line) => {
    const code = "class C {\n  " + line + "\n}";
    assert.strictEqual(warningsOf(code, "lib/c.dart").filter((i) => i.rule.indexOf("secret-") === 0).length, 0, line);
  });
});

test("Dart: قواعد Dart مابتشتغلش على ملفات JavaScript", () => {
  const code = "const r = await http.post(u, body: {});";
  assert.strictEqual(allOf(code, "net-no-try-dart", "lib/x.dart").length, 1, "لازم يشتغل على .dart");
  assert.strictEqual(allOf(code, "net-no-try-dart", "app.js").length, 0, "مش المفروض يشتغل على .js");
  assert.strictEqual(allOf("fetch(url);", "net-no-try", "app.js").length, 1);
});

test("pubspec: اعتمادية any بينذر، و^x.y.z لأ", () => {
  const bad = dartLines(["name: x", "dependencies:", "  flutter:", "    sdk: flutter", "  http: any"]);
  const hits = warningsOf(bad, "pubspec.yaml").filter((i) => i.rule === "deps-open-version-yaml");
  assert.strictEqual(hits.length, 1);
  assert.strictEqual(hits[0].line, 5);

  const quoted = dartLines(["dependencies:", "  dio: 'any'"]);
  assert.strictEqual(warningsOf(quoted, "pubspec.yaml").filter((i) => i.rule === "deps-open-version-yaml").length, 1);

  const ok = dartLines(["name: x", "dependencies:", "  flutter:", "    sdk: flutter", "  http: ^1.2.2", "  intl: any"]);
  const okHits = warningsOf(ok, "pubspec.yaml").filter((i) => i.rule === "deps-open-version-yaml");
  assert.strictEqual(okHits.length, 1, "intl: any لازم يتلقط");
  assert.strictEqual(okHits[0].line, 6);
});

test("pubspec: الأقسام اللي مش اعتماديات مش بتتفحص", () => {
  const content = dartLines([
    "name: x",
    "environment:",
    "  sdk: any",
    "flutter:",
    "  uses-material-design: true",
    "  assets:",
    "    - any"
  ]);
  assert.strictEqual(warningsOf(content, "pubspec.yaml").filter((i) => i.rule === "deps-open-version-yaml").length, 0);
});

test("pubspec: ملف yaml تاني بيفضل «مش متأكد» مش إنذار", () => {
  const list = C.localScan([{ path: "analysis_options.yaml", content: "linter:\n  rules:\n    http: any\n" }]).issues;
  assert.deepStrictEqual(list.filter((i) => !i.note).map((i) => i.rule), []);
  assert.ok(list.some((i) => i.rule === "data-file-skip"));
});

test("الحدود: 800 سطر لـ .dart، و400 لباقي الملفات", () => {
  function lines(n) { const a = []; for (let i = 0; i < n; i++) a.push("int a" + i + " = 1;"); return a.join("\n"); }
  assert.strictEqual(warningsOf(lines(800), "lib/a.dart").filter((i) => i.rule === "long-file-lines").length, 0);
  assert.strictEqual(warningsOf(lines(801), "lib/a.dart").filter((i) => i.rule === "long-file-lines").length, 1);
  assert.strictEqual(warningsOf(lines(500), "big.js").filter((i) => i.rule === "long-file-lines").length, 1);
});

test("مشاريع المستخدم الحقيقية: القواعد الجديدة مابتطلعش ولا إنذار كاذب", () => {
  const root = path.join(ROOT, "..");
  const names = ["najda", "techno-app", "techno-ai"].filter((p) => fs.existsSync(path.join(root, p)));
  if (!names.length) return "skipped (المشاريع مش جنب fahes)";
  const NEW = ["net-no-try-dart", "secret-dart-assign", "deps-open-version-yaml"];
  const bad = [];
  names.forEach((proj) => {
    const dir = path.join(root, proj);
    (function walk(d, base) {
      fs.readdirSync(d, { withFileTypes: true }).forEach((e) => {
        const rel = base ? base + "/" + e.name : e.name;
        if (e.isDirectory()) {
          if (/(?:^|\/)(?:\.git|\.dart_tool|build|node_modules)$/.test(rel)) return;
          walk(path.join(d, e.name), rel);
          return;
        }
        if (!/\.(?:dart|js|ts|html|json|ya?ml|xml)$/i.test(e.name)) return;
        const content = fs.readFileSync(path.join(d, e.name), "utf8");
        C.localScan([{ path: rel, content }]).issues
          .filter((i) => !i.note && NEW.indexOf(i.rule) !== -1)
          .forEach((i) => bad.push(proj + "/" + rel + ":" + i.line + " " + i.rule));
      });
    })(dir, "");
  });
  assert.deepStrictEqual(bad, [], "إنذار كاذب: " + bad.join(" | "));
});

/* ================= 11) v1.4: الحدود والرفع والإعدادات والتقرير ================= */

function sized(n) { return "a".repeat(n); }

function byteHits(content, name) {
  return warningsOf(content, name).filter((i) => i.rule === "long-file-bytes");
}

test("حد الحجم: 24 ك.ب لباقي الملفات و32 ك.ب لملف .dart", () => {
  assert.strictEqual(byteHits(sized(24000), "a.js").length, 0, "24000 بايت تحت الحد") ;
  assert.strictEqual(byteHits(sized(25000), "a.js").length, 1, "25000 بايت فوق 24 ك.ب") ;
  assert.strictEqual(byteHits(sized(25000), "lib/a.dart").length, 0, ".dart عند 25000 مش إنذار");
  assert.strictEqual(byteHits(sized(32000), "lib/a.dart").length, 0, ".dart عند 32000 لسه تحت 32 ك.ب");
  assert.strictEqual(byteHits(sized(33000), "lib/a.dart").length, 1, ".dart عند 33000 فوق الحد");
  assert.strictEqual(byteHits(sized(33000), "big.js").length, 1, "js عند 33000 فوق الحد");
});

test("حد الحجم بيعرض الحد الصح في الدليل حسب نوع الملف", () => {
  const dart = byteHits(sized(33000), "lib/a.dart")[0];
  assert.ok(dart.evidence.reason.indexOf("32") !== -1, dart.evidence.reason);
  const js = byteHits(sized(33000), "big.js")[0];
  assert.ok(js.evidence.reason.indexOf("24") !== -1, js.evidence.reason);
});

test("رفع مجلد: الاستبعاد التلقائي وسببه", () => {
  const list = [
    { path: "src/app.js", content: "const a = 1;" },
    { path: "node_modules/react/index.js", content: "module.exports = 1;" },
    { path: ".git/config", content: "[core]" },
    { path: "build/main.js", content: "var x = 1;" },
    { path: "dist/bundle.js", content: "var y = 1;" },
    { path: "package-lock.json", content: '{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.11"}}}' },
    { path: "assets/logo.png", content: "\u0089PNG" },
    { path: "src/.env", content: "API_KEY=1" },
    { path: "lib/main.dart", content: "void main() {}" }
  ];
  const r = C.filterUploads(list);
  assert.deepStrictEqual(r.files.map((f) => f.path), ["src/app.js", "src/.env", "lib/main.dart"]);
  /* ملف قفل الاعتماديات مش بيتشال: بيتقرا كاعتماديات في لوحته لوحده */
  assert.deepStrictEqual(r.deps.map((f) => f.path), ["package-lock.json"]);
  assert.strictEqual(r.skipped.length, 5);
  const reasons = r.skipped.map((s) => s.reason);
  ["مكتبات خارجية", "تاريخ الريبو", "مخرجات بناء", "ملفات ثنائية"].forEach((want) => {
    assert.ok(reasons.indexOf(want) !== -1, "ناقص سبب: " + want);
  });
  assert.ok(r.summary.indexOf("اتخطى") === 0, r.summary);
  assert.ok(r.summary.indexOf("5") !== -1, r.summary);
});

test("رفع مجلد: الفاضي والمكرر والكبير بيتخطى بسبب واضح", () => {
  const r = C.filterUploads([
    { path: "a.js", content: "const a = 1;" },
    { path: "a.js", content: "const a = 2;" },
    { path: "empty.js", content: "   " },
    { path: "huge.js", content: sized(320000) }
  ]);
  assert.strictEqual(r.files.length, 1);
  const reasons = r.skipped.map((s) => s.reason);
  assert.ok(reasons.indexOf("مكرر") !== -1);
  assert.ok(reasons.indexOf("ملف فاضي") !== -1);
  assert.ok(reasons.indexOf("أكبر من الحد") !== -1);
  assert.strictEqual(C.summarizeSkipped([]), "");
});

test("إعدادات المشروع: تصدير واستيراد بيرجع نفس الاختيارات", () => {
  const s = C.buildSettings({ ai: { enabled: true }, files: [{ path: "a.js" }, { path: "b.dart" }], skipped: [{ path: "x", reason: "y" }] });
  assert.strictEqual(s.kind, C.SETTINGS_KIND);
  assert.strictEqual(s.version, C.SETTINGS_VERSION);
  const back = C.parseSettings(JSON.stringify(s));
  assert.strictEqual(back.ok, true);
  assert.strictEqual(back.settings.aiReview, true);
  assert.deepStrictEqual(back.settings.files, ["a.js", "b.dart"]);
  assert.strictEqual(back.settings.maxFile, 300 * 1024);
  assert.ok(back.note.indexOf("موافقتك") !== -1, "لازم يفضل فاضح إن الـ AI محتاج موافقة");
});

test("إعدادات المشروع: ملف غلط بيرجع رسالة عربية من غير ما يفتح حاجة", () => {
  const badJson = C.parseSettings("{");
  assert.strictEqual(badJson.ok, false);
  assert.ok(/[\u0600-\u06FF]/.test(badJson.error));
  assert.strictEqual(C.parseSettings('{"kind":"other"}').ok, false);
  assert.strictEqual(C.parseSettings('["x"]').ok, false);
  const newer = C.parseSettings('{"kind":"fahes-project-settings","version":99}');
  assert.strictEqual(newer.ok, false);
  assert.ok(/أحدث/.test(newer.error));
});

test("تقرير JSON: الحقول اللي الأدوات بتقراها موجودة", () => {
  const files = [{ path: "a.js", content: 'const dbPassword = "MySecretPass123";\n' }];
  const issues = C.localScan(files).issues;
  const rep = C.buildJsonReport({ files, issues });
  assert.strictEqual(rep.tool, "fahes");
  assert.ok(rep.rules.version);
  assert.strictEqual(rep.stats.files, 1);
  assert.strictEqual(rep.issues.length, issues.length);
  assert.ok(rep.issues.every((i) => typeof i.severityKey === "string" && typeof i.note === "boolean"));
  assert.ok(Array.isArray(rep.limits) && rep.limits.length >= 4);
  assert.ok(rep.limits.some((l) => l.indexOf("32") !== -1), "حد Dart لازم يبقى في الحدود");
  assert.strictEqual(rep.url, null);
  JSON.stringify(rep); /* لازم يتحول من غير دايرة (مرجع دائري) */
});

test("أسماء الملفات الناتجة ثابتة الشكل", () => {
  const d = new Date(2026, 11, 14, 9, 5);
  assert.strictEqual(C.reportFileName(d, "json"), "fahes-report-2026-12-14.json");
  assert.strictEqual(C.reportFileName(d, "md"), "fahes-report-2026-12-14.md");
  assert.strictEqual(C.settingsFileName(d), "fahes-settings-2026-12-14.json");
});

test("سجل الفحص: حصيلة وأسماء الملفات بس — مفيش سطر كود", () => {
  const files = [{ path: "a.js", content: "box.innerHTML = userInput;\n" }];
  const issues = C.localScan(files).issues;
  const h = C.historyEntry({ files, issues }, "code");
  assert.ok(h.id && h.at);
  assert.strictEqual(h.mode, "code");
  assert.strictEqual(h.files, 1);
  assert.ok(h.counts.total >= 1);
  const json = JSON.stringify(h);
  assert.ok(json.indexOf("userInput") === -1, "السجل شايل كود: " + json);
  const urlEntry = C.historyEntry({ urlScan: { url: "https://x.test", issues: [{ id: "hdr-csp", problem: "مفيش CSP", severity: "عالي" }] } }, "url");
  assert.strictEqual(urlEntry.mode, "url");
  assert.strictEqual(urlEntry.target, "https://x.test");
  assert.strictEqual(urlEntry.counts.high, 1);
});

test("رسائل الأخطاء للمستخدم عربية ومفيها نص تقني خام", () => {
  const cases = [new TypeError("Failed to fetch"), new Error("HTTP 502"), new Error("TypeError: x is not a function"), new Error("AbortError: timeout")];
  cases.forEach((e) => {
    const msg = C.friendlyError(e);
    assert.ok(/[\u0600-\u06FF]/.test(msg), "مش عربي: " + msg);
    assert.ok(!/Failed to fetch|HTTP 502|TypeError|AbortError/.test(msg), "فيه نص تقني: " + msg);
  });
  const withNext = Object.assign(new Error("x"), { userMessage: "مراجعة الـ AI وقفت.", next: "جرّب تاني." });
  const out = C.friendlyError(withNext);
  assert.ok(out.indexOf("الخطوة الجاية") !== -1, out);
  assert.ok(/[\u0600-\u06FF]/.test(C.friendlyError(null)));
});

test("Dart: نداء واحد بيتلقط مرة واحدة بقاعدة Dart مش قاعدتين", () => {
  const code = "Future<void> f() async {\n  await http.get(Uri.parse('https://x.test'));\n}";
  const net = allOf(code, "net-no-try", "lib/x.dart");
  const dart = allOf(code, "net-no-try-dart", "lib/x.dart");
  assert.strictEqual(net.length, 0, "قاعدة JavaScript المفروض تتنحى جانب لملفات Dart");
  assert.strictEqual(dart.length, 1);
  /* وفي JavaScript زي ما هو */
  assert.strictEqual(allOf("fetch(url);", "net-no-try", "app.js").length, 1);
  assert.strictEqual(allOf("fetch(url);", "net-no-try-dart", "app.js").length, 0);
});

/* ===================== v1.6: فحص المكتبات (SCA) ===================== */

const OSV = require("../api/_osv.js");
const GHSA = JSON.parse(fs.readFileSync(path.join(SAMPLES, "sca", "osv-ghsa-jf85-cpcp-j695.json"), "utf8"));
const SCA_PKG = JSON.parse(fs.readFileSync(path.join(SAMPLES, "sca", "package.json"), "utf8"));
const SCA_FILES = [{ path: "package.json", content: JSON.stringify(SCA_PKG) }];

test("CVSS v3: النتيجة الأساسية من المتجه صح", () => {
  assert.strictEqual(OSV.cvss3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8);
  assert.strictEqual(OSV.cvss3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H"), 9.1);
  assert.strictEqual(OSV.cvss3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1);
  assert.strictEqual(OSV.cvss3Score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0);
  assert.strictEqual(OSV.cvss3Score("مش متجه"), null);
});

test("مقارنة الإصدارات: أرقام وpre-release وv", () => {
  assert.strictEqual(OSV.compareVersions("4.17.11", "4.17.12"), -1);
  assert.strictEqual(OSV.compareVersions("4.17.12", "4.17.12"), 0);
  assert.strictEqual(OSV.compareVersions("2.0.0", "1.9.9"), 1);
  assert.strictEqual(OSV.compareVersions("1.0.0", "1.0.0-beta"), 1);
  assert.strictEqual(OSV.compareVersions("v1.2.3", "1.2.3"), 0);
  assert.strictEqual(OSV.compareVersions("1.2", "1.2.0"), 0);
});

test("خطورة الثغرة: من المصدر أولاً ثم من CVSS ثم «مراجعة»", () => {
  assert.strictEqual(OSV.severityOf(GHSA).level, "عالي");
  assert.strictEqual(OSV.severityOf(GHSA).source.indexOf("المصدر") !== -1, true);
  const noWord = { severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }] };
  assert.strictEqual(OSV.severityOf(noWord).level, "عالي");
  assert.strictEqual(OSV.severityOf(noWord).score, 9.8);
  const none = OSV.severityOf({ summary: "بلا خطورة" });
  assert.strictEqual(none.level, null);
});

test("ثغرة lodash الحقيقية: متأثرة، والإصلاح 4.17.12", () => {
  const pkg = { name: "lodash", version: "4.17.11", ecosystem: "npm" };
  const v = OSV.normalizeVuln({ id: GHSA.id }, pkg, GHSA);
  assert.strictEqual(v.affected, true);
  assert.strictEqual(v.fixed, "4.17.12");
  assert.strictEqual(v.severity, "عالي");
  assert.strictEqual(v.cve, "CVE-2019-10744");
  assert.ok(v.type.indexOf("prototype") !== -1, v.type);
  assert.ok(v.summary.indexOf("4.17.12") !== -1, v.summary);
  assert.ok(v.references.length >= 1 && /^https:/.test(v.references[0].url));
  assert.ok(/[\u0600-\u06FF]/.test(v.summary));
});

test("الإصدار الآمن مابيتعلمش كمتأثر", () => {
  assert.strictEqual(OSV.isAffected({ name: "lodash", version: "4.17.12", ecosystem: "npm" }, GHSA.affected[0]), false);
  assert.strictEqual(OSV.isAffected({ name: "lodash", version: "4.17.20", ecosystem: "npm" }, GHSA.affected[0]), false);
  assert.strictEqual(OSV.minFixedVersion({ name: "lodash", version: "4.17.12", ecosystem: "npm" }, GHSA.affected[0]), null);
  assert.strictEqual(OSV.isAffected({ name: "lodash-es", version: "4.17.12", ecosystem: "npm" }, GHSA.affected[1]), true);
});

test("OSV: رد وهمي كامل بيرجع نتيجة مربوطة بالحزمة", async () => {
  const calls = [];
  const fakeFetch = async (url, init) => {
    calls.push({ url, init });
    if (/querybatch/.test(url)) {
      const body = JSON.parse(init.body);
      assert.strictEqual(body.queries.length, 2);
      return { ok: true, status: 200, json: async () => ({ results: [{ vulns: [{ id: GHSA.id, modified: "x" }] }, {}] }) };
    }
    if (url.indexOf("/v1/vulns/") !== -1) return { ok: true, status: 200, json: async () => GHSA };
    return { ok: false, status: 404, json: async () => ({}) };
  };
  const out = await OSV.lookupOSV([
    { name: "lodash", version: "4.17.11", ecosystem: "npm", manifest: "package.json" },
    { name: "express", version: "4.16.0", ecosystem: "npm" }
  ], { fetchImpl: fakeFetch });
  assert.strictEqual(out.verified, true);
  assert.strictEqual(out.counts.vulnerable, 1);
  assert.strictEqual(out.counts.clean, 1);
  assert.strictEqual(out.results[0].status, "vulnerable");
  assert.strictEqual(out.results[0].fixedMin, "4.17.12");
  assert.strictEqual(out.results[1].status, "clean");
  assert.ok(/[\u0600-\u06FF]/.test(out.line));
  assert.ok(calls.length >= 2);
});

test("OSV: لو الشبكة وقعت بيقول «مش قادر أتحقق دلوقتي» ومفيش نتايج", async () => {
  const boom = async () => { throw new Error("fetch failed"); };
  const out = await OSV.lookupOSV([{ name: "lodash", version: "4.17.11", ecosystem: "npm" }], { fetchImpl: boom });
  assert.strictEqual(out.verified, false);
  assert.strictEqual(out.results.length, 0);
  assert.strictEqual(out.counts.vulnerable, 0);
  assert.ok(out.line.indexOf("مش قادر أتحقق دلوقتي") !== -1, out.line);
});

test("OSV: رد 500 من الخدمة بيتعامل كعدم تحقق مش كتبييض", async () => {
  const err = async () => ({ ok: false, status: 500, json: async () => ({}) });
  const out = await OSV.lookupOSV([{ name: "lodash", version: "4.17.11", ecosystem: "npm" }], { fetchImpl: err });
  assert.strictEqual(out.verified, false);
  assert.ok(out.line.indexOf("مش قادر أتحقق دلوقتي") !== -1);
  assert.strictEqual(out.results.length, 0);
});

test("OSV: تفاصيل ثغرة مش متاحة بتفضل «مراجعة» مش إنذار مؤكد", async () => {
  const fakeFetch = async (url) => {
    if (/querybatch/.test(url)) return { ok: true, status: 200, json: async () => ({ results: [{ vulns: [{ id: "GHSA-xxxx-yyyy-zzzz" }] }] }) };
    return { ok: false, status: 503, json: async () => ({}) };
  };
  const out = await OSV.lookupOSV([{ name: "left-pad", version: "1.0.0", ecosystem: "npm" }], { fetchImpl: fakeFetch });
  assert.strictEqual(out.verified, true);
  const v = out.results[0].vulns[0];
  assert.strictEqual(v.detailsMissing, true);
  assert.strictEqual(v.severity, null);
  const sca = require("../api/sca.js");
  const iss = sca.issueOf({ name: "left-pad", version: "1.0.0", ecosystem: "npm", manifest: "package.json", direct: true }, v);
  assert.strictEqual(iss.confidence, "review");
  assert.strictEqual(iss.note, false);
  assert.ok(iss.evidence.snippet.indexOf("left-pad@1.0.0") !== -1);
});

test("OSV: next_page_token بيترجع ويتكمّل", async () => {
  let round = 0;
  const fakeFetch = async (url) => {
    if (/querybatch/.test(url)) {
      round++;
      if (round === 1) return { ok: true, status: 200, json: async () => ({ results: [{ vulns: [{ id: GHSA.id }], next_page_token: "tok" }] }) };
      return { ok: true, status: 200, json: async () => ({ results: [{ vulns: [{ id: "GHSA-other-0000-1111" }] }] }) };
    }
    return { ok: true, status: 200, json: async () => GHSA };
  };
  const out = await OSV.lookupOSV([{ name: "lodash", version: "4.17.11", ecosystem: "npm" }], { fetchImpl: fakeFetch });
  assert.strictEqual(round, 2, "لازم جولة تانية لما ييجي token");
  assert.strictEqual(out.results[0].vulns.length, 2);
});

test("دالة SCA: ترفض GET، وترفض طلب من غير قائمة، وبترد بحقول الدليل والإصلاح", async () => {
  const handler = require("../api/sca.js");
  const call = async (req, fetchMock) => {
    const old = global.fetch;
    if (fetchMock) global.fetch = fetchMock;
    try {
      return await new Promise((resolve) => {
        const res = { code: 0, status(c) { this.code = c; return this; }, json(o) { resolve({ code: this.code, body: o }); } };
        handler(req, res);
      });
    } finally { global.fetch = old; }
  };

  const get = await call({ method: "GET" });
  assert.strictEqual(get.code, 405);

  const noPkgs = await call({ method: "POST", body: {} });
  assert.strictEqual(noPkgs.code, 400);
  assert.ok(/[\u0600-\u06FF]/.test(noPkgs.body.error));

  const fakeFetch = async (url) => {
    if (/querybatch/.test(url)) return { ok: true, status: 200, json: async () => ({ results: [{ vulns: [{ id: GHSA.id }] }, {}] }) };
    return { ok: true, status: 200, json: async () => GHSA };
  };
  const ok = await call({
    method: "POST",
    body: { packages: [{ name: "lodash", version: "4.17.11", ecosystem: "npm", manifest: "package.json" }, { name: "express", version: "4.16.0", ecosystem: "npm" }, { name: "bad", version: "", ecosystem: "npm" }] }
  }, fakeFetch);
  assert.strictEqual(ok.code, 200);
  assert.strictEqual(ok.body.ok, true);
  assert.strictEqual(ok.body.verified, true);
  assert.strictEqual(ok.body.issues.length, 1);
  assert.strictEqual(ok.body.rejected, 1);
  const i = ok.body.issues[0];
  assert.strictEqual(i.source, "sca");
  assert.strictEqual(i.severity, "عالي");
  assert.strictEqual(i.confidence, "confirmed");
  assert.ok(/npm install lodash@4\.17\.12/.test(i.fix), i.fix);
  assert.ok(i.why.indexOf("4.17.12") !== -1, i.why);
  assert.ok(/[\u0600-\u06FF]/.test(i.problem));
  assert.ok(i.evidence.reason.indexOf("OSV") !== -1);
  assert.strictEqual(i.fixedIn, "4.17.12");
  assert.ok(i.refs.length >= 1);
});

test("دالة SCA: فشل الشبكة بيرجع سطر صريح ومفيش نتايج", async () => {
  const handler = require("../api/sca.js");
  const old = global.fetch;
  global.fetch = async () => { throw new Error("network"); };
  try {
    const out = await new Promise((resolve) => {
      const res = { code: 0, status(c) { this.code = c; return this; }, json(o) { resolve({ code: this.code, body: o }); } };
      handler({ method: "POST", body: { packages: [{ name: "lodash", version: "4.17.11", ecosystem: "npm" }] } }, res);
    });
    assert.strictEqual(out.code, 200);
    assert.strictEqual(out.body.verified, false);
    assert.strictEqual(out.body.issues.length, 0);
    assert.ok(out.body.line.indexOf("مش قادر أتحقق دلوقتي") !== -1);
  } finally { global.fetch = old; }
});

test("قراءة الاعتماديات: npm + القفل + requirements + composer + pubspec + go", () => {
  const files = [
    { path: "package.json", content: JSON.stringify({ dependencies: { lodash: "4.17.11", express: "^4.16.0" }, devDependencies: { mocha: "10.2.0" } }) },
    { path: "package-lock.json", content: JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/lodash": { version: "4.17.11" }, "node_modules/express/node_modules/body-parser": { version: "1.18.0" } } }) },
    { path: "requirements.txt", content: "flask==2.0.0\nrequests>=2.0\n# تعليق\n-r other.txt\n" },
    { path: "composer.json", content: JSON.stringify({ require: { php: ">=8.0", "monolog/monolog": "^2.0" } }) },
    { path: "composer.lock", content: JSON.stringify({ packages: [{ name: "monolog/monolog", version: "v2.3.5" }] }) },
    { path: "pubspec.yaml", content: "name: x\n\ndependencies:\n  flutter:\n    sdk: flutter\n  http: ^0.13.4\n  bloc: 8.1.0\n" },
    { path: "pubspec.lock", content: "packages:\n  bloc:\n    dependency: \"direct main\"\n    version: \"8.1.0\"\n" },
    { path: "go.mod", content: "module x\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.7.0\n\tgolang.org/x/net v0.0.0-20210101 // indirect\n)\n" }
  ];
  const d = C.scanDependencies(files);
  const get = (n) => d.packages.filter((p) => p.name === n)[0];
  assert.ok(get("lodash") && get("lodash").version === "4.17.11" && get("lodash").direct === true);
  assert.ok(get("body-parser") && get("body-parser").direct === false);
  assert.ok(get("mocha") && get("mocha").dev === true && get("mocha").version === "10.2.0");
  assert.ok(get("flask") && get("flask").ecosystem === "PyPI");
  assert.ok(get("monolog/monolog") && get("monolog/monolog").version === "2.3.5" && get("monolog/monolog").ecosystem === "Packagist");
  assert.ok(get("bloc") && get("bloc").version === "8.1.0" && get("bloc").ecosystem === "Pub" && get("bloc").direct === true);
  assert.ok(get("github.com/gin-gonic/gin") && get("github.com/gin-gonic/gin").ecosystem === "Go");
  assert.ok(!get("flutter"), "flutter SDK مش حزمة منشورة");
  assert.strictEqual(d.manifests.length, 8);
  assert.ok(d.unpinned.some((u) => u.name === "express"));
  assert.ok(d.unpinned.some((u) => u.name === "requests"));
  assert.strictEqual(d.errors.length, 0);
  assert.ok(/[\u0600-\u06FF]/.test(d.line));
});

test("package-lock القديم (v1) بيتقرا كمان", () => {
  const lock = JSON.stringify({ lockfileVersion: 1, dependencies: { lodash: { version: "4.17.11", dependencies: { nested: { version: "1.0.0" } } } } });
  const d = C.scanDependencies([{ path: "package-lock.json", content: lock }]);
  assert.ok(d.packages.some((p) => p.name === "lodash" && p.version === "4.17.11" && p.direct));
  assert.ok(d.packages.some((p) => p.name === "nested" && !p.direct));
});

test("الإصدار المفتوح ملاحظة منفصلة: صفر إنذارات", () => {
  const d = C.scanDependencies(SCA_FILES);
  const list = C.dependencyIssues(d);
  assert.ok(list.length >= 1);
  list.forEach((i) => {
    assert.strictEqual(i.note, true);
    assert.strictEqual(i.confidence, "review");
    assert.ok(i.evidence && i.evidence.reason);
    assert.ok(/[\u0600-\u06FF]/.test(i.problem));
  });
  assert.ok(list.some((i) => i.problem.indexOf("^10.2.0") !== -1), list.map((i) => i.problem).join(" | "));
  assert.strictEqual(C.dependencyIssues(C.scanDependencies([])).length, 0);
});

test("ملف اعتماديات مش مقروء = ملاحظة مراجعة مش إنذار", () => {
  const d = C.scanDependencies([{ path: "package.json", content: "{ مش JSON" }]);
  const list = C.dependencyIssues(d);
  assert.strictEqual(list.length, 1);
  assert.strictEqual(list[0].note, true);
  assert.ok(/[\u0600-\u06FF]/.test(list[0].problem));
  assert.strictEqual(list.filter((i) => !i.note).length, 0);
});

test("specVersion: المثبت والمفتوح", () => {
  assert.strictEqual(C.specVersion("4.17.11").pinned, true);
  assert.strictEqual(C.specVersion("1.2").pinned, true);
  assert.strictEqual(C.specVersion("^4.17.0").pinned, false);
  assert.strictEqual(C.specVersion("~1.2.3").pinned, false);
  assert.strictEqual(C.specVersion("latest").pinned, false);
  assert.strictEqual(C.specVersion("git+https://github.com/x/y.git").pinned, false);
  assert.strictEqual(C.specVersion("any").pinned, false);
});

/* ===================== v1.6: أولويات الإصلاح ===================== */

test("الأولويات: مؤكد-عالي أولاً ثم المتوسط ثم الملاحظات", () => {
  const list = [
    { id: "n1", problem: "ملاحظة", severity: "منخفض", category: "quality", note: true, confidence: "review", source: "sca", path: "a" },
    { id: "m1", problem: "متوسط", severity: "متوسط", category: "security", note: false, confidence: "confirmed", source: "local", path: "b" },
    { id: "h2", problem: "عالي مش مؤكد", severity: "عالي", category: "security", note: false, confidence: "review", source: "url", path: "c" },
    { id: "h1", problem: "عالي مؤكد", severity: "عالي", category: "security", note: false, confidence: "confirmed", source: "local", path: "d" },
    { id: "f1", problem: "اتقفلت", severity: "عالي", category: "security", note: false, confidence: "confirmed", source: "local", path: "e", status: "fixed_verified" }
  ];
  const pr = C.priorities(list);
  assert.deepStrictEqual(pr.list.map((r) => r.issue.id), ["h1", "h2", "m1", "n1"]);
  assert.deepStrictEqual(pr.counts, { high: 2, medium: 1, low: 0, notes: 1 });
  assert.strictEqual(pr.startHere.rank, 1);
  assert.ok(pr.startHere.line.indexOf("ابدأ من هنا") === 0, pr.startHere.line);
  assert.ok(pr.startHere.line.indexOf("عالي مؤكد") !== -1);
  pr.list.forEach((r) => assert.ok(r.reason.length > 5));
});

test("الأولويات: قائمة ملاحظات بس مالهاش «ابدأ من هنا» لثغرة", () => {
  const pr = C.priorities([{ id: "a", problem: "ملاحظة", severity: "منخفض", note: true, confidence: "review", source: "sca", path: "x" }]);
  assert.strictEqual(pr.startHere.rank, 0);
  assert.strictEqual(pr.startHere.issue, null);
  assert.ok(pr.startHere.line.indexOf("مفيش ثغرة") !== -1, pr.startHere.line);
  assert.strictEqual(C.priorities([]).list.length, 0);
});

test("التقرير فيه أولويات + قسم المكتبات + قسم النطاق", () => {
  const d = C.scanDependencies(SCA_FILES);
  const md = C.buildReport({
    files: [], issues: C.dependencyIssues(d), deps: d,
    sca: { verified: false, line: "مش قادر أتحقق دلوقتي من قاعدة OSV", checkedAt: "2026-12-16T00:00:00Z", summary: { vulnerable: 0 } },
    urlScan: { url: "https://example.com", ok: true, issues: [], domain: { apex: "example.com", host: "example.com", dns: { a: ["1.2.3.4"], aaaa: [], cname: [], mx: [], ns: [], caa: [], txt: [], dnssecText: "مفيش DNSSEC على النطاق" }, tls: { ok: true, protocol: "TLSv1.3", issuer: "R11", validTo: "Jan 1 2027", daysLeft: 40 }, whois: { ok: true, registrar: "Example", created: "2010-01-01", expires: "2028-01-01", ageText: "16 سنة" }, email: { spfText: "موجود", dmarcText: "مفيش", dkimText: "مش بيتفحص" }, server: { server: "nginx", ip: "1.2.3.4", country: "Egypt" } } }
  });
  assert.ok(md.indexOf("## أولويات الإصلاح") !== -1);
  assert.ok(md.indexOf("## فحص المكتبات (SCA)") !== -1);
  assert.ok(md.indexOf("### نطاق الموقع") !== -1);
  assert.ok(md.indexOf("مش قادر أتحقق دلوقتي") !== -1);

  const js = C.buildJsonReport({ files: [], issues: C.dependencyIssues(d), deps: d, sca: { verified: true, line: "تم التحقق", checkedAt: "x", queried: 2, summary: {} }, urlScan: null });
  assert.ok(js.dependencies && js.dependencies.packages.length >= 2);
  assert.ok(js.priorities && typeof js.priorities.startHere === "string");
  assert.strictEqual(js.sca.verified, true);
});

/* ===================== v1.6: نطاق الموقع ===================== */

const DOMMOD = require("../api/_domains.js");

test("نطاق الجذر: الحالات الشائعة", () => {
  assert.strictEqual(DOMMOD.apexOf("www.example.com"), "example.com");
  assert.strictEqual(DOMMOD.apexOf("example.com"), "example.com");
  assert.strictEqual(DOMMOD.apexOf("www.example.co.uk"), "example.co.uk");
  assert.strictEqual(DOMMOD.apexOf("a.b.example.com"), "example.com");
  assert.strictEqual(DOMMOD.apexOf("example.com.eg"), "example.com.eg");
  assert.strictEqual(DOMMOD.apexOf("techno-ai-tau.vercel.app"), "vercel.app");
});

test("SPF: موجود/ناقص/مفتوح/مكرر", () => {
  assert.strictEqual(DOMMOD.spfOf(["v=spf1 include:x -all"]).present, true);
  assert.strictEqual(DOMMOD.spfOf(["v=spf1 include:x -all"]).allQualifier, "-");
  assert.strictEqual(DOMMOD.spfOf(["v=spf1 +all"]).allQualifier, "+");
  assert.strictEqual(DOMMOD.spfOf(["v=spf1 ~all"]).allQualifier, "~");
  assert.strictEqual(DOMMOD.spfOf([]).present, false);
  assert.strictEqual(DOMMOD.spfOf(["v=spf1 -all", "v=spf1 ~all"]).count, 2);
  assert.ok(/[\u0600-\u06FF]/.test(DOMMOD.spfOf(["v=spf1 +all"]).text));
});

test("DMARC: ناقص/مراقبة بس/رفض/مكرر", () => {
  assert.strictEqual(DOMMOD.dmarcOf([]).present, false);
  assert.strictEqual(DOMMOD.dmarcOf(["v=DMARC1; p=none"]).policy, "none");
  assert.strictEqual(DOMMOD.dmarcOf(["v=DMARC1; p=reject; rua=mailto:a@b.c"]).policy, "reject");
  assert.strictEqual(DOMMOD.dmarcOf(["v=DMARC1; p=none", "v=DMARC1; p=reject"]).count, 2);
});

test("security.txt وrobots.txt: قراءة صح", () => {
  const sec = DOMMOD.parseSecurityTxt("Contact: mailto:security@example.com\nExpires: 2027-01-01T00:00:00Z\n");
  assert.strictEqual(sec.present, true);
  assert.strictEqual(sec.contact, "mailto:security@example.com");
  assert.strictEqual(DOMMOD.parseSecurityTxt("# تعليق\nPolicy: https://x/p\n").contact, "");

  const rb = DOMMOD.parseRobots("User-agent: *\nDisallow: /admin\nDisallow: /blog\nSitemap: https://x/s.xml\n");
  assert.strictEqual(rb.present, true);
  assert.deepStrictEqual(rb.sensitive, ["/admin"]);
  assert.deepStrictEqual(rb.disallow, ["/admin", "/blog"]);
  assert.strictEqual(rb.sitemaps[0], "https://x/s.xml");
});

test("أثر الأخطاء المكشوف: قاطع للـPHP، ومرجّح للـNode، ومفيش على HTML عادي", () => {
  const php = DOMMOD.findTraces("<b>Fatal error</b>: Uncaught Error in <b>/var/www/app.php</b> on line <b>42</b>");
  assert.strictEqual(php.length, 1);
  assert.strictEqual(php[0].confidence, "confirmed");
  const node = DOMMOD.findTraces("TypeError: x is not a function\n    at render (/app/server.js:120:15)");
  assert.strictEqual(node[0].confidence, "likely");
  assert.strictEqual(DOMMOD.findTraces("<html><body><h1>أهلاً</h1></body></html>").length, 0);
  assert.strictEqual(DOMMOD.findTraces("").length, 0);
});

test("RDAP: المسجل والتواريخ والعمر", () => {
  const r = DOMMOD.parseRdap({
    entities: [{ roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Namecheap, Inc."]]] }],
    events: [{ eventAction: "registration", eventDate: "2019-03-05T00:00:00Z" }, { eventAction: "expiration", eventDate: "2027-03-05T00:00:00Z" }],
    status: ["client transfer prohibited"],
    nameservers: [{ ldhName: "NS1.EXAMPLE.COM" }]
  }, "example.com");
  assert.strictEqual(r.ok, true);
  assert.strictEqual(r.registrar, "Namecheap, Inc.");
  assert.strictEqual(r.created, "2019-03-05T00:00:00Z");
  assert.ok(r.ageDays > 300);
  assert.deepStrictEqual(r.nameservers, ["ns1.example.com"]);
  assert.strictEqual(DOMMOD.parseRdap(null, "x.com").ok, false);
});

test("WHOIS كبديل: مسجل وتواريخ", () => {
  const w = DOMMOD.parseWhois("Registrar: GoDaddy.com, LLC\nCreation Date: 2015-01-02T00:00:00Z\nRegistry Expiry Date: 2028-01-02T00:00:00Z\n", "example.com");
  assert.strictEqual(w.ok, true);
  assert.strictEqual(w.registrar, "GoDaddy.com, LLC");
  assert.ok(w.expires.indexOf("2028") === 0);
  assert.strictEqual(DOMMOD.parseWhois("", "x.com").ok, false);
});

test("تحليل النطاق: الملاحظات بتفضل ملاحظات والإنذارات بدليلها", () => {
  const domain = {
    host: "www.example.com", apex: "example.com",
    dns: { a: ["1.2.3.4"], aaaa: [], cname: [], mx: [], txt: ["v=spf1 +all"], ns: ["a.iana-servers.net"], caa: [],
      dnssec: { status: "unsigned", text: "مفيش DNSSEC على النطاق", signed: false, validated: false }, errors: [] },
    tls: { ok: true, protocol: "TLSv1.3", issuer: "R11", issuerCN: "R11", subject: "example.com", validFrom: "Nov 1 00:00:00 2026 GMT",
      validTo: "Jan 30 23:59:59 2027 GMT", daysLeft: 45, sanCount: 1, san: ["example.com"], selfSigned: false, hostnameMatch: false, authorizationError: null },
    whois: { ok: true, source: "RDAP", registrar: "Example Registrar", created: "2010-01-01T00:00:00Z",
      expires: new Date(Date.now() + 20 * 86400000).toISOString(), status: [], nameservers: [], ageText: "16 سنة" },
    email: { spf: DOMMOD.spfOf(["v=spf1 +all"]), dmarc: DOMMOD.dmarcOf([]), dkim: { checked: false, found: [], selectors: [], text: "مش بيتفحص" }, hasMail: false },
    server: { server: "nginx", poweredBy: "Express", ip: "1.2.3.4", geoOk: true, country: "United States", countryCode: "US", city: "", asn: "", org: "" }
  };
  const http = {
    pageUrl: "https://www.example.com/",
    securityTxt: { found: false, url: "https://www.example.com/security.txt", status: 404 },
    robots: { url: "https://www.example.com/robots.txt", status: 200, present: true, disallow: ["/admin"], sensitive: ["/admin"], sitemaps: [] },
    notFound: { url: "https://www.example.com/fahes-not-found-x", status: 404, bytes: 180, sameAsHome: false, soft: false, looksLikeSpa: false, generic: true, traces: [] },
    traces: [{ id: "php-fatal", label: "Fatal error بتاع PHP", confidence: "confirmed", snippet: "Fatal error", where: "https://www.example.com/" }]
  };
  const r = DOMMOD.analyzeDomain(domain, http);
  const byId = (id) => r.issues.filter((i) => i.id === id || i.id.indexOf(id) === 0)[0];
  assert.ok(byId("url-dnssec-missing").note === true);
  assert.ok(byId("url-caa-missing").note === true);
  assert.ok(byId("url-dmarc-missing").note === true);
  assert.ok(byId("url-securitytxt-missing").note === true);
  assert.ok(!byId("url-tls-hostname-mismatch").note);
  assert.strictEqual(byId("url-tls-hostname-mismatch").severity, "عالي");
  assert.strictEqual(byId("url-spf-permissive").severity, "متوسط");
  assert.strictEqual(byId("url-stack-trace").severity, "عالي");
  r.issues.forEach((i) => {
    assert.ok(i.evidence && i.evidence.reason, "مفيش دليل: " + i.id);
    assert.ok(["مؤكد", "مرجّح", "مراجعة"].indexOf(i.confidenceLabel) !== -1, i.id);
  });
  assert.strictEqual(r.issues.filter((i) => !i.note && i.confidence === "review").length, 0);
  assert.strictEqual(DOMMOD.analyzeDomain(null, null).issues.length, 0);
});

test("تحليل النطاق: TLS مش مقروء = «مش قادر أتحقق» مش إنذار", () => {
  const r = DOMMOD.analyzeDomain({
    host: "x.example", apex: "example",
    dns: { a: [], aaaa: [], cname: [], mx: [], txt: [], ns: [], caa: [], dnssec: { status: "unknown", text: "مش قادر أتحقق", signed: null }, errors: [] },
    tls: { ok: false, error: "ENOTFOUND" },
    whois: { ok: false, error: "مش قادر أتحقق" },
    email: { spf: DOMMOD.spfOf([]), dmarc: DOMMOD.dmarcOf([]), dkim: { checked: false, found: [], selectors: [], text: "" }, hasMail: false },
    server: { server: "", poweredBy: "", ip: "", geoOk: false, geoError: "مش قادر أتحقق" }
  }, null);
  assert.strictEqual(r.issues.filter((i) => i.id.indexOf("tls") !== -1).length, 0);
  assert.ok(r.info.unknown.filter((u) => u.what.indexOf("TLS") !== -1).length === 1);
  assert.strictEqual(r.issues.filter((i) => !i.note).length, 0);
});

test("شهادة TLS على عنوان محلي: فشل مرتب من غير ما يرمي", async () => {
  const out = await DOMMOD.tlsProbe("127.0.0.1", 1500);
  assert.strictEqual(out.ok, false);
  assert.ok(out.error);
});

test("isPublicIp: العناوين الداخلية مش عامة", () => {
  assert.strictEqual(DOMMOD.isPublicIp("8.8.8.8"), true);
  assert.strictEqual(DOMMOD.isPublicIp("10.0.0.1"), false);
  assert.strictEqual(DOMMOD.isPublicIp("192.168.1.1"), false);
  assert.strictEqual(DOMMOD.isPublicIp("127.0.0.1"), false);
});

test("دالة الرابط: دومين مش موجود بترد عربي مرتب", async () => {
  const handler = require("../api/scan-url.js");
  const out = await new Promise((resolve) => {
    const res = { code: 0, status(c) { this.code = c; return this; }, json(o) { resolve({ code: this.code, body: o }); } };
    handler({ method: "POST", body: { url: "https://fahes-not-real-9z8y7x.invalid", consent: true } }, res);
  });
  assert.strictEqual(out.body.ok, false);
  assert.ok(/[\u0600-\u06FF]/.test(out.body.error));
});

test("ملفات الصفحة العامة على سيرفر محلي: security.txt وrobots و404 وأثر خطأ", async () => {
  const http = require("http");
  const scan = require("../api/scan-url.js").scanHttpExtras;
  assert.strictEqual(typeof scan, "function", "scanHttpExtras لازم تتصدر للاختبار");
  const routes = {
    "/": { type: "text/html", body: "<html><body><h1>hi</h1></body></html>" },
    "/robots.txt": { type: "text/plain", body: "User-agent: *\nDisallow: /admin\nDisallow: /blog\n" },
    "/.well-known/security.txt": { type: "text/plain", body: "Contact: mailto:security@example.com\nExpires: 2027-01-01T00:00:00Z\n" }
  };
  const srv = http.createServer((req, res) => {
    if (req.url.indexOf("/fahes-not-found-") === 0) {
      res.writeHead(404, { "Content-Type": "text/html" });
      res.end("<b>Fatal error</b>: boom in <b>/var/www/x.php</b> on line <b>7</b>");
      return;
    }
    const r = routes[req.url];
    if (r) { res.writeHead(200, { "Content-Type": r.type }); res.end(r.body); return; }
    res.writeHead(404, { "Content-Type": "text/plain" }); res.end("nope");
  });
  await new Promise((ok) => srv.listen(0, "127.0.0.1", ok));
  const port = srv.address().port;
  const base = "http://127.0.0.1:" + port;
  const out = await scan(base + "/", routes["/"].body);
  srv.close();

  assert.strictEqual(out.securityTxt.found, true);
  assert.strictEqual(out.securityTxt.contact, "mailto:security@example.com");
  assert.strictEqual(out.robots.present, true);
  assert.deepStrictEqual(out.robots.sensitive, ["/admin", "/blog"].filter((p) => p === "/admin"));
  assert.strictEqual(out.notFound.status, 404);
  assert.strictEqual(out.notFound.generic, true);
  assert.ok(out.notFound.traces.length >= 1);
  assert.ok(out.traces.some((t) => t.id === "php-fatal"));
});

test("الواجهة: بطاقات المكتبات والنطاق والأولويات موجودة ومربوطة", () => {
  const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
  ["priorityCard", "startHere", "prioList", "depCard", "depLine", "scaBtn", "scaLine", "depList", "domainCard", "domainList"].forEach((id) => {
    assert.ok(html.indexOf('id="' + id + '"') !== -1, "ناقص في index.html: " + id);
  });
  const app = fs.readFileSync(path.join(ROOT, "app.js"), "utf8");
  ["function renderPriorities", "function renderDeps", "function renderDomain", "async function runSca", "/api/sca"].forEach((frag) => {
    assert.ok(app.indexOf(frag) !== -1, "ناقص في app.js: " + frag);
  });
  assert.ok(app.indexOf("domain: data.domain") !== -1, "الرد مش بيحتفظ ببيانات النطاق");
});

test("الحدود مكتوبة صريح: مفيش DAST عدائي ولا PoC", () => {
  const limits = C.buildJsonReport({ files: [], issues: [] }).limits.join(" ");
  assert.ok(limits.indexOf("DAST") !== -1);
  assert.ok(limits.indexOf("PoC") !== -1);
  assert.ok(limits.indexOf("فحص منافذ") !== -1);
  assert.ok(limits.indexOf("OSV") !== -1);
  const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
  assert.ok(html.indexOf("مفيش DAST عدائي") !== -1);
});

/* ===================== v1.7: فحص APK (محلي بالكامل) ===================== */

const APKGEN = require("./apk-generator.js");
const NODE_CRYPTO = require("crypto");

async function scanApkBuf(buf, name) {
  return C.analyzeApk(new Uint8Array(buf), { fileName: name || "sample.apk" });
}

test("APK ZIP: قراءة المدخلات المخزنة والمضغوطة واستخراجها", async () => {
  const text = "مرحبا بالعالم — hello APK";
  const buf = APKGEN.buildZip([
    { name: "stored.txt", data: Buffer.from(text, "utf8"), deflate: false },
    { name: "deflated.txt", data: Buffer.from(text, "utf8"), deflate: true }
  ]);
  const zip = C.readApkZip(new Uint8Array(buf));
  assert.strictEqual(zip.ok, true);
  assert.strictEqual(zip.entries.length, 2);
  const e0 = zip.entries.find((e) => e.name === "stored.txt");
  const e1 = zip.entries.find((e) => e.name === "deflated.txt");
  assert.strictEqual(e0.method, 0);
  assert.strictEqual(e1.method, 8);
  const d0 = await C.extractZipEntry(new Uint8Array(buf), e0);
  const d1 = await C.extractZipEntry(new Uint8Array(buf), e1);
  assert.strictEqual(Buffer.from(d0).toString("utf8"), text);
  assert.strictEqual(Buffer.from(d1).toString("utf8"), text);
});

test("AXML: string pool UTF-8 وUTF-16 وresource map", () => {
  const tree = APKGEN.cleanManifestTree();
  [false, true].forEach((utf16) => {
    const axml = APKGEN.buildAxml(tree, { utf16, resourceMap: true });
    const parsed = C.parseAxml(new Uint8Array(axml));
    assert.strictEqual(parsed.ok, true, "parse failed utf16=" + utf16);
    assert.ok(parsed.strings.includes("com.example.clean"));
    assert.ok(parsed.resourceIds.length >= parsed.strings.length);
    assert.strictEqual(parsed.root.tag, "manifest");
    const app = parsed.root.children.find((c) => c.tag === "application");
    assert.strictEqual(app.attrs.debuggable, false);
    assert.strictEqual(app.attrs.allowBackup, false);
    const sdk = parsed.root.children.find((c) => c.tag === "uses-sdk");
    assert.strictEqual(sdk.attrs.targetSdkVersion, 36);
  });
});

test("APK خبيث: debuggable + receiver/provider مصدّرين + صلاحيات خطرة + cleartext", async () => {
  const r = await scanApkBuf(APKGEN.makeMaliciousApk(), "malicious.apk");
  assert.strictEqual(r.ok, true, r.error);
  assert.strictEqual(r.manifest.packageName, "com.example.evil");
  assert.strictEqual(r.manifest.versionName, "1.2");
  assert.strictEqual(r.manifest.versionCode, 3);
  assert.strictEqual(r.manifest.targetSdkVersion, 26);
  assert.strictEqual(r.manifest.minSdkVersion, 21);
  assert.strictEqual(r.manifest.debuggable, true);
  assert.strictEqual(r.manifest.allowBackup, true);
  assert.strictEqual(r.manifest.usesCleartextTraffic, true);
  assert.strictEqual(r.signature.v1, true);
  assert.strictEqual(r.signature.signingBlock, false);
  assert.strictEqual(r.issues.length, 10);
  const rules = r.issues.map((i) => i.rule);
  ["apk-debuggable", "apk-allowbackup", "apk-cleartext", "apk-target-sdk",
    "apk-exported-receiver", "apk-exported-provider", "apk-signature-v1-only"].forEach((id) => {
    assert.ok(rules.includes(id), "ناقص: " + id + " في " + rules.join(","));
  });
  assert.strictEqual(rules.filter((x) => x === "apk-dangerous-permission").length, 3);
  const deb = r.issues.find((i) => i.rule === "apk-debuggable");
  assert.strictEqual(deb.severity, "عالي");
  assert.strictEqual(deb.confidence, "confirmed");
  assert.ok(deb.evidence.snippet.indexOf("debuggable") !== -1);
  const prov = r.issues.find((i) => i.rule === "apk-exported-provider");
  assert.strictEqual(prov.severity, "عالي");
  const rec = r.issues.find((i) => i.rule === "apk-exported-receiver");
  assert.strictEqual(rec.severity, "متوسط");
  assert.ok(r.issues.every((i) => i.source === "apk" && i.fix && i.why));
  assert.ok(rec.problem.indexOf(".EvilReceiver") !== -1);
  /* الـ activity بتاعة الـ launcher مش هتتقال عليها إنذار */
  assert.ok(!rules.includes("apk-exported-activity"));
  /* الصلاحيات الخطرة في مانيفست بس */
  const perms = r.permissions.filter((p) => p.dangerous).map((p) => p.name);
  assert.deepStrictEqual(perms.sort(), ["android.permission.ACCESS_FINE_LOCATION", "android.permission.CAMERA", "android.permission.SEND_SMS"]);
  assert.strictEqual(r.permissions.find((p) => p.name === "android.permission.INTERNET").dangerous, false);
});

test("APK نظيف: 0 تحذيرات و0 ملاحظات وv2/v3 وتوقيع حديث", async () => {
  const r = await scanApkBuf(APKGEN.makeCleanApk(), "clean.apk");
  assert.strictEqual(r.ok, true, r.error);
  assert.strictEqual(r.issues.length, 0, "نتائج غير متوقعة: " + r.issues.map((i) => i.rule).join(","));
  assert.strictEqual(r.manifest.packageName, "com.example.clean");
  assert.strictEqual(r.manifest.targetSdkVersion, 36);
  assert.strictEqual(r.manifest.debuggable, false);
  assert.strictEqual(r.manifest.allowBackup, false);
  assert.strictEqual(r.manifest.usesCleartextTraffic, false);
  assert.strictEqual(r.signature.signed, true);
  assert.strictEqual(r.signature.v2, true);
  assert.strictEqual(r.signature.v3, true);
  assert.strictEqual(r.signature.signingBlock, true);
  assert.strictEqual(r.signature.manifestMf, false);
  assert.strictEqual(r.components.counts.exported, 1);
  assert.strictEqual(r.components.counts.exportedWithoutPermission, 0);
});

test("APK نظيف مضغوط ومانيفست UTF-16: نفس النتيجة", async () => {
  const r = await scanApkBuf(APKGEN.makeCleanApk({ deflate: true, utf16: true }), "clean16.apk");
  assert.strictEqual(r.ok, true, r.error);
  assert.strictEqual(r.issues.length, 0);
  assert.strictEqual(r.manifest.packageName, "com.example.clean");
  assert.strictEqual(r.manifestFormat, "axml");
});

test("APK غير موقّع: إنذار عالي apk-unsigned", async () => {
  const r = await scanApkBuf(APKGEN.makeCleanApk({ unsigned: true }), "unsigned.apk");
  assert.strictEqual(r.ok, true);
  assert.deepStrictEqual(r.issues.map((i) => i.rule), ["apk-unsigned"]);
  assert.strictEqual(r.issues[0].severity, "عالي");
  assert.strictEqual(r.signature.signed, false);
});

test("APK بتوقيع v1 فقط: apk-signature-v1-only", async () => {
  const r = await scanApkBuf(APKGEN.makeCleanApk({ v1: true }), "v1.apk");
  assert.strictEqual(r.ok, true);
  assert.deepStrictEqual(r.issues.map((i) => i.rule), ["apk-signature-v1-only"]);
  assert.strictEqual(r.signature.v1, true);
  assert.strictEqual(r.signature.v2, false);
  assert.strictEqual(r.signature.signingBlock, false);
});

test("عيّنة مش APK: تترفض برسالة عربية", async () => {
  const r = await scanApkBuf(APKGEN.makeNotApk(), "not-apk.txt");
  assert.strictEqual(r.ok, false);
  assert.ok(/[\u0600-\u06FF]/.test(r.error), r.error);
  assert.ok(r.error.indexOf("APK") !== -1);
  /* ZIP عادي من غير AndroidManifest.xml */
  const zipOnly = APKGEN.buildZip([{ name: "readme.txt", data: Buffer.from("hi") }]);
  const r2 = await scanApkBuf(zipOnly, "zip.zip");
  assert.strictEqual(r2.ok, false);
  assert.ok(/[\u0600-\u06FF]/.test(r2.error), r2.error);
  assert.ok(r2.error.indexOf("AndroidManifest") !== -1);
  /* ملف صغير جدًا */
  const r3 = await scanApkBuf(Buffer.from("hi"), "short.apk");
  assert.strictEqual(r3.ok, false);
  assert.ok(/[\u0600-\u06FF]/.test(r3.error));
});

test("APK بمانيفست XML نصي: الفحص بيرجع نفس الحقول", async () => {
  const r = await scanApkBuf(APKGEN.makeTextManifestApk(), "text.apk");
  assert.strictEqual(r.ok, true, r.error);
  assert.strictEqual(r.manifestFormat, "text");
  assert.strictEqual(r.manifest.packageName, "com.example.text");
  assert.strictEqual(r.manifest.versionCode, 2);
  assert.strictEqual(r.manifest.targetSdkVersion, 36);
  assert.strictEqual(r.issues.length, 0, r.issues.map((i) => i.rule).join(","));
});

test("المكتبات والمتتبعات المرصودة من المسارات و classes.dex", async () => {
  const r = await scanApkBuf(APKGEN.makeMaliciousApk());
  const libs = r.libraries.map((x) => x.id);
  ["flutter", "firebase", "admob", "okhttp"].forEach((id) => assert.ok(libs.includes(id), "مكتبة ناقصة: " + id + " في " + libs.join(",")));
  const trks = r.trackers.map((x) => x.id);
  ["google-analytics", "admob-trk", "appsflyer"].forEach((id) => assert.ok(trks.includes(id), "متتبع ناقص: " + id + " في " + trks.join(",")));
  const flutter = r.libraries.find((x) => x.id === "flutter");
  assert.ok(flutter.evidence.indexOf("libflutter.so") !== -1);
  const ga = r.trackers.find((x) => x.id === "google-analytics");
  assert.ok(ga.evidence.indexOf("classes.dex") !== -1);
  /* العينة النظيفة مفيهاش مكتبات ولا متتبعات */
  const clean = await scanApkBuf(APKGEN.makeCleanApk());
  assert.strictEqual(clean.libraries.length, 0);
  assert.strictEqual(clean.trackers.length, 0);
});

test("SHA-256: متجه معروف + مطابقة لبصمة Node على APK", async () => {
  assert.strictEqual(await C.sha256Hex(new Uint8Array(Buffer.from("abc"))), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.strictEqual(C.sha256HexPure(new Uint8Array(Buffer.from("abc"))), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  const buf = APKGEN.makeCleanApk();
  const r = await scanApkBuf(buf);
  const nodeHash = NODE_CRYPTO.createHash("sha256").update(buf).digest("hex");
  assert.strictEqual(r.sha256, nodeHash);
  assert.strictEqual(r.sha256.length, 64);
});

test("APK في أولويات الإصلاح: مصدره APK وسبب ترتيبه مكتوب", async () => {
  const r = await scanApkBuf(APKGEN.makeMaliciousApk());
  const pr = C.priorities(r.issues);
  assert.strictEqual(pr.counts.high, 2);
  assert.strictEqual(pr.counts.medium, 8);
  assert.strictEqual(pr.counts.low, 0);
  assert.strictEqual(pr.startHere.rank, 1);
  assert.strictEqual(pr.list[0].issue.severity, "عالي");
  assert.ok(pr.list.some((row) => row.reason.indexOf("فحص APK") !== -1));
  const allReasons = pr.list.map((x) => x.reason).join(" ");
  assert.ok(allReasons.indexOf("من فحص APK") !== -1);
});

test("تقرير APK في Markdown وJSON مع الأقسام والحقول", async () => {
  const r = await scanApkBuf(APKGEN.makeMaliciousApk(), "malicious.apk");
  const md = C.buildReport({ files: [], issues: [], apk: r });
  assert.ok(md.indexOf("## فحص APK") !== -1);
  assert.ok(md.indexOf("com.example.evil") !== -1);
  assert.ok(md.indexOf(r.sha256) !== -1);
  assert.ok(md.indexOf("صحة الشهادة: محتاج مراجعة") !== -1);
  assert.ok(md.indexOf("فحص APK محلي") !== -1);
  assert.ok(md.indexOf("apk-debuggable") !== -1);
  assert.ok(md.indexOf("## حدود التقرير") !== -1);
  assert.ok(md.indexOf("ZIP و AndroidManifest.xml") !== -1);
  const js = C.buildJsonReport({ files: [], issues: [], apk: r });
  assert.ok(js.apk);
  assert.strictEqual(js.apk.manifest.packageName, "com.example.evil");
  assert.strictEqual(js.apk.signature.v1, true);
  assert.ok(js.apk.signature.certificateNote.indexOf("مراجعة") !== -1);
  assert.ok(js.apk.permissions.some((p) => p.dangerous && p.name === "android.permission.CAMERA"));
  assert.ok(js.apk.libraries.some((l) => l.id === "flutter"));
  assert.ok(js.apk.trackers.some((t) => t.id === "appsflyer"));
  assert.strictEqual(js.issues.length, r.issues.length);
  assert.ok(js.issues.some((i) => i.source === "apk" && i.rule === "apk-debuggable"));
  assert.ok(js.priorities.startHere.indexOf("ابدأ من هنا") === 0);
  assert.ok(js.limits.some((l) => l.indexOf("APK") !== -1));
  JSON.stringify(js);
});

test("سجل الفحص: عملية APK بحصيلة وأسماء بس", async () => {
  const r = await scanApkBuf(APKGEN.makeMaliciousApk(), "malicious.apk");
  const h = C.historyEntry({ apk: r }, "apk");
  assert.strictEqual(h.mode, "apk");
  assert.strictEqual(h.target, "malicious.apk");
  assert.strictEqual(h.counts.total, 10);
  assert.strictEqual(h.counts.high, 2);
  assert.strictEqual(h.top.length, 3);
  assert.ok(JSON.stringify(h).length < 4000);
});

test("APK Signing Block: كشف v2/v3 وقراءة IDs", async () => {
  const buf = APKGEN.makeCleanApk();
  const r = await scanApkBuf(buf);
  assert.strictEqual(r.signature.signingBlock, true);
  assert.ok(r.signature.blockIds.includes("0x7109871a"));
  assert.ok(r.signature.blockIds.includes("0xf05368c0"));
  assert.strictEqual(r.signature.malformed, false);
  const zip = C.readApkZip(new Uint8Array(buf));
  const sig = C.analyzeApkSignature(new Uint8Array(buf), zip);
  assert.strictEqual(sig.v2, true);
  assert.strictEqual(sig.v3, true);
});

test("الواجهة: تبويب APK موجود ومربوط + الإصدار متسق", () => {
  const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
  assert.ok(html.indexOf('data-tab="apk"') !== -1);
  assert.ok(html.indexOf('id="pane-apk"') !== -1);
  ["apkInput", "apkDropZone", "scanApkBtn", "apkCard", "apkInfo", "apkPerms", "apkLibs"].forEach((id) => {
    assert.ok(html.indexOf('id="' + id + '"') !== -1, "ناقص في index.html: " + id);
  });
  const app = fs.readFileSync(path.join(ROOT, "app.js"), "utf8");
  ["async function scanApk", "function renderApkCard", "C.analyzeApk", "apkIssues"].forEach((frag) => {
    assert.ok(app.indexOf(frag) !== -1, "ناقص في app.js: " + frag);
  });
  const sw = fs.readFileSync(path.join(ROOT, "sw.js"), "utf8");
  assert.ok(sw.indexOf("fahes-shell-v1.8") !== -1);
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "manifest.webmanifest"), "utf8"));
  assert.strictEqual(manifest.version, "1.8");
  assert.ok(manifest.description.indexOf("APK") !== -1);
  assert.strictEqual(rules.meta.version, "2026.12.8");
  assert.strictEqual(rules.meta.updatedAt, "2026-12-29");
  assert.ok(rules.meta.apk && rules.meta.apk.checks.length >= 10);
});

/* ===================== v1.8: أدوات الاختبارات وCI ===================== */

test("v1.8: مشروع من غير أدوات اختبار وCI بيطلع التنبيهات", () => {
  const files = [
    { path: "src/a.js", content: "export function add(a,b){return a+b}\n" },
    { path: "src/b.js", content: "export const x = 1;\n" }
  ];
  const list = C.localScan(files).issues.map((i) => i.rule);
  assert.ok(list.indexOf("project-test-runner") !== -1, "test-runner missing not raised");
  assert.ok(list.indexOf("project-e2e-tests") !== -1, "e2e missing not raised");
  assert.ok(list.indexOf("project-ci-tests") !== -1, "ci missing not raised");
});

test("v1.8: مشروع فيه Jest وCypress وGitHub Actions مافيهوش التنبيهات", () => {
  const files = [
    { path: "package.json", content: '{"devDependencies":{"jest":"^29.0.0","cypress":"^13.0.0"},"scripts":{"test":"jest"}}' },
    { path: "src/a.js", content: "export const x = 1;\n" },
    { path: "src/a.test.js", content: "test('x', () => {});\n" },
    { path: ".github/workflows/test.yml", content: "name: CI\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n" }
  ];
  const list = C.localScan(files).issues.map((i) => i.rule);
  assert.ok(list.indexOf("project-test-runner") === -1, "test-runner false alarm");
  assert.ok(list.indexOf("project-e2e-tests") === -1, "e2e false alarm");
  assert.ok(list.indexOf("project-ci-tests") === -1, "ci false alarm");
});

test("v1.8: ملف واحد مقتطف مايطلعش تنبيهات المشروع", () => {
  const list = C.localScan([{ path: "snippet.js", content: "function f(){return 1}\n" }]).issues.map((i) => i.rule);
  assert.ok(list.indexOf("project-test-runner") === -1);
  assert.ok(list.indexOf("project-ci-tests") === -1);
});

/* ------------------------------ التشغيل ------------------------------ */

(async function run() {
  for (const t of queue) {
    try {
      const note = await t.fn();
      passed++;
      console.log("✓ " + t.name + (typeof note === "string" ? "  [" + note + "]" : ""));
    } catch (e) {
      failures.push({ name: t.name, err: e });
      console.log("✗ " + t.name + "\n    " + (e && e.message ? e.message : e));
    }
  }
  console.log("\n" + passed + "/" + queue.length + " اختبار نجح");
  if (failures.length) {
    console.log("فشل: " + failures.map((f) => f.name).join(" | "));
    process.exit(1);
  }
})();
