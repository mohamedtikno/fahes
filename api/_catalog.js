// فاحص — كتالوج الفحوصات المشترك (يقرا من rules.json)
// الدالة والرابط بيعتمدوا على نفس الملف، فالـ AI بيراجع على نفس القائمة بالظبط.

const rules = require("../rules.json");

function lineOf(rule) {
  return "- " + rule.id + " | " + (rule.title || rule.header || rule.path || "") +
    " | " + (rule.category || "security") +
    (rule.owasp ? " | " + rule.owasp : "") +
    (rule.asvs ? " | " + rule.asvs : "");
}

function codeCatalog() {
  const parts = [];
  parts.push("قواعد الكود:");
  (rules.codeRules || []).forEach((r) => parts.push(lineOf(r)));
  parts.push("قواعد المشروع:");
  (rules.projectRules || []).forEach((r) => parts.push(lineOf(r)));
  return parts.join("\n");
}

function webCatalog() {
  const u = rules.urlRules || {};
  const parts = ["قواعد الويب (هيدرز/كوكيز/ملفات/فورمز):"];
  (u.headers || []).forEach((h) => parts.push("- " + h.id + " | هيدر " + h.header + " | " + h.severity));
  (u.cookies || []).forEach((c) => parts.push("- " + c.id + " | كوكي: " + c.problem + " | " + c.severity));
  return parts.join("\n");
}

module.exports = { rules, codeCatalog, webCatalog, MODEL: process.env.GEMINI_MODEL || "gemini-3.5-flash-lite" };
