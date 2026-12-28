// فاحص — دالة SCA: بتستقبل حزم المشروع (اسم + إصدار + نظام) وترد بثغراتها
// المعروفة من قاعدة OSV العامة. الدالة دي موجودة لأن OSV مش بيدعم CORS،
// فالمتصفح مش قادر يكلمه مباشرة.
//
// مفيش مفتاح، ومفيش تخزين: الطلب بيروح لـ api.osv.dev ويرجع. لو الشبكة وقعت،
// الرد بيقول «مش قادر أتحقق دلوقتي» ومفيش أي نتيجة مخترعة.

"use strict";

const { lookupOSV, ECOSYSTEMS, NOT_VERIFIED, MAX_PACKAGES } = require("./_osv");
const { rules } = require("./_catalog");

const MAX_ISSUES = 60;

const CONF_LABEL = { confirmed: "مؤكد", likely: "مرجّح", review: "مراجعة" };
const SEV_RANK = { "عالي": 0, "متوسط": 1, "منخفض": 2 };

function fail(res, status, error, code) {
  res.status(status).json({ ok: false, error: error, code: code || null });
}

function nz(s) { return String(s == null ? "" : s); }

function cleanName(v) {
  const s = nz(v).trim();
  if (!s || s.length > 120) return "";
  return s;
}

function cleanVersion(v) {
  const s = nz(v).trim();
  if (!s || s.length > 60) return "";
  if (!/^[0-9A-Za-z.+_-]+$/.test(s)) return "";
  return s;
}

function ecosystemOf(v) {
  const want = nz(v).trim().toLowerCase();
  for (const e of ECOSYSTEMS) if (e.toLowerCase() === want) return e;
  return "";
}

/* إصلاح جاهز بلغة نظام الحزم نفسه. */
function fixOf(eco, name, fixed, direct) {
  const at = fixed || "أحدث إصدار";
  const lines = [];
  lines.push("حدّث «" + name + "» لـ " + at + " أو أحدث، وبعدها أعد الفحص.");
  const v = fixed ? "^" + fixed : "latest";
  if (eco === "npm") {
    lines.push("");
    lines.push("npm install " + name + "@" + (fixed || "latest"));
    lines.push("pnpm up " + name + "@" + (fixed || "latest"));
  } else if (eco === "PyPI") {
    lines.push("");
    lines.push("pip install -U \"" + name + (fixed ? ">=" + fixed : "") + "\"");
    lines.push("وفي requirements.txt: " + name + (fixed ? ">=" + fixed : ""));
  } else if (eco === "Packagist") {
    lines.push("");
    lines.push("composer require " + name + ":" + v);
  } else if (eco === "Pub") {
    lines.push("");
    lines.push("في pubspec.yaml: " + name + ": " + v);
    lines.push("وبعدها: flutter pub get");
  } else if (eco === "Go") {
    lines.push("");
    lines.push("go get " + name + "@v" + (fixed || "latest"));
    lines.push("go mod tidy");
  } else {
    lines.push("");
    lines.push("حدّث الحزمة من مدير الحزم بتاع النظام ده.");
  }
  if (direct === false) {
    lines.push("");
    lines.push("مكتبة غير مباشرة: مش بتتحدّث لوحدها. حدّث الحزمة اللي بتجيبها، أو ثبّتها من فوق (npm: overrides، yarn: resolutions) على إصدار آمن.");
  }
  return lines.join("\n");
}

function issueOf(row, vuln) {
  const name = row.name, version = row.version;
  const unknown = vuln.severityUnknown || vuln.detailsMissing;
  const severity = vuln.severity || "متوسط";
  const title = vuln.cve ? vuln.cve + " · " + name + "@" + version : name + "@" + version + " · " + vuln.id;
  const refsText = (vuln.references || []).map(function (r) { return r.url; }).slice(0, 2).join(" ");
  const whyBits = [vuln.summary];
  if (vuln.summarySource) whyBits.push("الملخص الأصلي من المصدر (بالإنجليزية): " + vuln.summarySource);
  if (vuln.detailsMissing) whyBits.push("تفاصيل الثغرة دي مش متاحة من المصدر دلوقتي، فالحكم عليها «مراجعة».");
  if (vuln.severityUnknown) whyBits.push("المصدر مذكرش درجة خطورة، فبنعرضها متوسطة للمراجعة مش كحكم نهائي.");

  let fix = fixOf(row.ecosystem, name, vuln.fixed, row.direct);
  if (refsText) fix += "\n\nالمرجع: " + refsText;

  return {
    id: "sca|" + row.ecosystem + "|" + name + "@" + version + "|" + vuln.id,
    rule: vuln.cwe && vuln.cwe.id ? "sca-" + nz(vuln.cwe.id).toLowerCase() : "sca-osv",
    ruleTitle: "ثغرة معروفة (OSV)",
    title: title,
    source: "sca",
    severity: severity,
    category: "security",
    note: false,
    confidence: unknown ? "review" : "confirmed",
    confidenceLabel: CONF_LABEL[unknown ? "review" : "confirmed"],
    problem: title + " — " + (vuln.type || "ثغرة معروفة"),
    why: whyBits.join("\n\n"),
    fix: fix,
    before: "",
    after: "",
    owasp: "A06:2021 Vulnerable and Outdated Components",
    asvs: "V14.2 (تحديث الاعتماديات)",
    path: row.manifest || "ملف الاعتماديات",
    line: 0,
    where: row.manifest || "",
    evidence: {
      line: 0,
      snippet: name + "@" + version + "  ·  " + vuln.id + (vuln.cve ? " (" + vuln.cve + ")" : ""),
      reason: "ثغرة منشورة في قاعدة OSV العامة، الخطورة " + (vuln.severity || "غير معلنة") +
        (vuln.score != null ? " (CVSS " + vuln.score + ")" : "") +
        "، وأقل إصدار فيه الإصلاح: " + (vuln.fixed || "مش معلن") + "."
    },
    refs: (vuln.references || []).slice(0, 3),
    vulnId: vuln.id,
    cve: vuln.cve,
    fixedIn: vuln.fixed,
    ecosystem: row.ecosystem,
    packageName: name,
    packageVersion: version,
    status: "open",
    verification: null
  };
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") return fail(res, 405, "الطريقة دي مش مسموحة");

  let body = req.body;
  if (typeof body === "string") {
    try { body = JSON.parse(body); } catch (e) { body = null; }
  }
  if (!body || typeof body !== "object") return fail(res, 400, "مفيش بيانات في الطلب", "bad_body");

  const raw = Array.isArray(body.packages) ? body.packages : null;
  if (!raw) return fail(res, 400, "لازم تبعت قائمة مكتبات (packages) عشان نفحصها", "no_packages");

  const packages = [];
  let rejected = 0;
  raw.slice(0, MAX_PACKAGES).forEach(function (p) {
    if (!p || typeof p !== "object") { rejected++; return; }
    const name = cleanName(p.name);
    const version = cleanVersion(p.version);
    const eco = ecosystemOf(p.ecosystem);
    if (!name || !version || !eco) { rejected++; return; }
    packages.push({
      name: name,
      version: version,
      ecosystem: eco,
      manifest: nz(p.manifest).slice(0, 200),
      dev: !!p.dev,
      direct: p.direct !== false
    });
  });

  const out = await lookupOSV(packages, { timeoutMs: 15000, detailTimeoutMs: 10000 });

  const issues = [];
  out.results.forEach(function (row) {
    (row.vulns || []).forEach(function (v) { issues.push(issueOf(row, v)); });
  });
  issues.sort(function (a, b) {
    const sa = SEV_RANK[a.severity] == null ? 9 : SEV_RANK[a.severity];
    const sb = SEV_RANK[b.severity] == null ? 9 : SEV_RANK[b.severity];
    if (sa !== sb) return sa - sb;
    return a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
  });

  const capped = issues.length > MAX_ISSUES ? issues.slice(0, MAX_ISSUES) : issues;

  res.status(200).json({
    ok: true,
    verified: !!out.verified,
    line: out.line || (out.verified ? "" : NOT_VERIFIED),
    source: out.source,
    checkedAt: new Date().toISOString(),
    queried: out.queried,
    rejected: rejected,
    summary: out.counts,
    issues: capped,
    issuesTotal: issues.length,
    issuesHidden: issues.length - capped.length,
    results: out.results.map(function (r) {
      return {
        name: r.name, version: r.version, ecosystem: r.ecosystem, manifest: r.manifest,
        dev: r.dev, direct: r.direct, status: r.status, fixedMin: r.fixedMin,
        vulns: (r.vulns || []).map(function (v) {
          return {
            id: v.id, cve: v.cve, severity: v.severity, score: v.score,
            type: v.type, fixed: v.fixed, detailsMissing: v.detailsMissing
          };
        })
      };
    }),
    errors: out.errors,
    ruleSet: (rules.meta && rules.meta.version) || null
  });
};

module.exports.issueOf = issueOf;
module.exports.fixOf = fixOf;
