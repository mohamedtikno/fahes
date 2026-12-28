// فاحص — حساب الإصدارات والخطورة لقاعدة OSV: مقارنة الإصدارات، نتيجة CVSS v3،
// استخراج الخطورة، ومعرفة إذا كان الإصدار جوه نطاق متأثر وأقل إصدار فيه الإصلاح.
// الملف ده حساب بحت: مفيش شبكة ولا تخزين. النداء نفسه في _osv.js.

"use strict";

const SEV_LEVEL = { critical: "عالي", high: "عالي", moderate: "متوسط", medium: "متوسط", low: "منخفض" };

/* أنواع شائعة من CWE بالعربي: الترجمة هنا لتسمية النوع بس، مش لحكم على الثغرة. */
const CWE_AR = {
  "CWE-20": "تحقق إدخال ناقص",
  "CWE-22": "تجاوز مسار (Path traversal)",
  "CWE-77": "حقن أوامر",
  "CWE-78": "حقن أوامر في نظام التشغيل",
  "CWE-79": "حقن سكربت (XSS)",
  "CWE-89": "حقن SQL",
  "CWE-94": "تنفيذ كود",
  "CWE-116": "تهريب إخراج ناقص",
  "CWE-119": "كتابة خارج حدود المخزن",
  "CWE-125": "قراءة خارج حدود المخزن",
  "CWE-1321": "تلويث prototype",
  "CWE-190": "تجاوز رقمي",
  "CWE-200": "كشف معلومات",
  "CWE-269": "إدارة صلاحيات غير آمنة",
  "CWE-287": "تحقق هوية ناقص",
  "CWE-295": "تحقق شهادة ناقص",
  "CWE-306": "صلاحية من غير تحقق",
  "CWE-310": "مشكلة تشفير",
  "CWE-312": "تخزين بيانات حساسة من غير تشفير",
  "CWE-319": "نقل بيانات من غير تشفير",
  "CWE-326": "قوة تشفير غير كافية",
  "CWE-327": "خوارزمية تشفير ضعيفة",
  "CWE-352": "تزوير طلب (CSRF)",
  "CWE-362": "سباق توقيت (Race condition)",
  "CWE-400": "استهلاك موارد (تعطيل خدمة)",
  "CWE-416": "استخدام بعد التحرير",
  "CWE-434": "رفع ملفات خطيرة",
  "CWE-476": "قراءة قيمة فاضية (Null dereference)",
  "CWE-502": "فك تسلسل غير آمن",
  "CWE-532": "كتابة معلومات حساسة في السجل",
  "CWE-601": "تحويل مفتوح",
  "CWE-611": "XXE",
  "CWE-770": "استهلاك موارد من غير حد",
  "CWE-798": "بيانات دخول ثابتة في الكود",
  "CWE-862": "صلاحيات ناقصة",
  "CWE-863": "تحقق صلاحيات غلط",
  "CWE-918": "تزوير طلب من السيرفر (SSRF)",
  "CWE-1333": "تعطيل خدمة بتعبير نمطي (ReDoS)"
};

/* ------------------------------- أدوات ------------------------------- */

function nz(s) { return String(s == null ? "" : s); }

function clampText(s, n) {
  const t = nz(s).replace(/\s+/g, " ").trim();
  return t.length > n ? t.slice(0, n - 1) + "…" : t;
}

/* مقارنة إصدارات: رقمية-نقطية مع pre-release. مش بديل كامل عن semver،
   بس صح على اللي بيتولد في npm/PyPI/Pub/Go، وليه اختبارات مباشرة. */
function splitVersion(v) {
  let s = nz(v).trim().toLowerCase();
  if (s.charAt(0) === "v") s = s.slice(1);
  const plus = s.indexOf("+");
  if (plus !== -1) s = s.slice(0, plus);
  const dash = s.indexOf("-");
  const core = dash === -1 ? s : s.slice(0, dash);
  const pre = dash === -1 ? "" : s.slice(dash + 1);
  return { core: core, pre: pre };
}

function parseNums(core) {
  return core.split(".").map(function (p) {
    const m = /^(\d+)/.exec(p);
    return m ? parseInt(m[1], 10) : null;
  });
}

function compareVersions(a, b) {
  const A = splitVersion(a), B = splitVersion(b);
  const an = parseNums(A.core), bn = parseNums(B.core);
  const len = Math.max(an.length, bn.length);
  for (let i = 0; i < len; i++) {
    const x = an[i] == null ? 0 : an[i];
    const y = bn[i] == null ? 0 : bn[i];
    if (x === null && y === null) continue;
    const xv = x === null ? 0 : x;
    const yv = y === null ? 0 : y;
    if (xv !== yv) return xv < yv ? -1 : 1;
  }
  if (A.pre === B.pre) return 0;
  if (!A.pre) return 1;          // 1.0.0 > 1.0.0-beta
  if (!B.pre) return -1;
  return A.pre < B.pre ? -1 : A.pre > B.pre ? 1 : 0;
}

function isPinnedVersion(v) {
  return /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(nz(v).trim()) || /^\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(nz(v).trim());
}

/* ------------------------------ CVSS v3 ------------------------------ */

/* حساب النتيجة الأساسية لمتجه CVSS v3.1 (المعادلة المنشورة رسميًا).
   بنستخدمه لما المصدر ينشر متجه بدل درجة جاهزة. */
function cvss3Score(vector) {
  const v = nz(vector).toUpperCase();
  const parts = v.split("/");
  const m = {};
  parts.forEach(function (p) {
    const i = p.indexOf(":");
    if (i === -1) return;
    m[p.slice(0, i)] = p.slice(i + 1);
  });
  if (!m.AV || !m.AC || !m.PR || !m.UI || !m.S || !m.C || !m.I || !m.A) return null;

  const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV];
  const AC = { L: 0.77, H: 0.44 }[m.AC];
  const UI = { N: 0.85, R: 0.62 }[m.UI];
  const changed = m.S === "C";
  const PR = changed
    ? { N: 0.85, L: 0.68, H: 0.5 }[m.PR]
    : { N: 0.85, L: 0.62, H: 0.27 }[m.PR];
  const CIA = { H: 0.56, L: 0.22, N: 0 }[m.C];
  const C1 = CIA, I1 = { H: 0.56, L: 0.22, N: 0 }[m.I], A1 = { H: 0.56, L: 0.22, N: 0 }[m.A];

  if (AV == null || AC == null || UI == null || PR == null || C1 == null || I1 == null || A1 == null) return null;

  const iss = 1 - ((1 - C1) * (1 - I1) * (1 - A1));
  let impact;
  if (changed) impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  else impact = 6.42 * iss;
  const exploitability = 8.22 * AV * AC * PR * UI;

  if (impact <= 0) return 0;
  const raw = changed
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);
  return Math.ceil((raw - 1e-9) * 10) / 10;
}

function levelFromScore(score) {
  if (score == null || !isFinite(score)) return null;
  if (score >= 7) return "عالي";
  if (score >= 4) return "متوسط";
  return "منخفض";
}

/* خطورة الثغرة: من المصدر أولاً، وبعدين من متجه CVSS. */
function severityOf(vuln) {
  vuln = vuln || {};
  const db = vuln.database_specific || {};
  const word = nz(db.severity).toLowerCase();
  if (word && SEV_LEVEL[word]) {
    return { level: SEV_LEVEL[word], band: word.toUpperCase(), score: null, source: "المصدر (GHSA/OSV)" };
  }
  const list = Array.isArray(vuln.severity) ? vuln.severity : [];
  for (let i = 0; i < list.length; i++) {
    const s = list[i] || {};
    if (/CVSS_V3|CVSS_V31/i.test(nz(s.type))) {
      const score = cvss3Score(s.score);
      if (score != null) return { level: levelFromScore(score), band: null, score: score, source: "متجه CVSS v3" };
    }
  }
  for (let i = 0; i < list.length; i++) {
    const s = list[i] || {};
    if (/CVSS_V2/i.test(nz(s.type))) {
      const score = parseFloat(nz(s.score));
      if (isFinite(score)) return { level: levelFromScore(score), band: null, score: score, source: "متجه CVSS v2" };
    }
  }
  return { level: null, band: null, score: null, source: "المصدر مذكرش درجة خطورة" };
}

/* ------------------------- الحزم المتأثرة والأمان ------------------------- */

/* هل الحزمة/الإصدار جوه نطاق متأثر؟ بيرجع true / false / null (مش عارف). */
function isAffected(pkg, affectedEntry) {
  if (!affectedEntry) return null;
  const versions = Array.isArray(affectedEntry.versions) ? affectedEntry.versions : [];
  if (versions.length) {
    return versions.indexOf(nz(pkg.version)) !== -1;
  }
  const ranges = Array.isArray(affectedEntry.ranges) ? affectedEntry.ranges : [];
  if (!ranges.length) return null;

  let seen = false;
  for (const range of ranges) {
    const events = Array.isArray(range.events) ? range.events : [];
    let introduced = "0";
    let fixed = null;
    let lastAffected = null;
    for (const ev of events) {
      if (ev.introduced != null) introduced = nz(ev.introduced);
      if (ev.fixed != null) fixed = nz(ev.fixed);
      if (ev.last_affected != null) lastAffected = nz(ev.last_affected);
    }
    seen = true;
    const afterStart = introduced === "0" || compareVersions(pkg.version, introduced) >= 0;
    if (!afterStart) continue;
    if (fixed != null && compareVersions(pkg.version, fixed) >= 0) continue;
    if (lastAffected != null && compareVersions(pkg.version, lastAffected) > 0) continue;
    return true;
  }
  return seen ? false : null;
}

/* أقل إصدار فيه الإصلاح، من fixed الفعلي جوه النطاق اللي إحنا فيه. */
function minFixedVersion(pkg, affectedEntry) {
  if (!affectedEntry) return null;
  const ranges = Array.isArray(affectedEntry.ranges) ? affectedEntry.ranges : [];
  let best = null;
  for (const range of ranges) {
    const events = Array.isArray(range.events) ? range.events : [];
    let introduced = "0";
    for (const ev of events) {
      if (ev.introduced != null) introduced = nz(ev.introduced);
      if (ev.fixed == null) continue;
      const fixed = nz(ev.fixed);
      const afterStart = introduced === "0" || compareVersions(pkg.version, introduced) >= 0;
      if (!afterStart) continue;
      if (compareVersions(fixed, pkg.version) <= 0) continue;   // إصلاح أقدم من إصدارك مش مفيد
      if (best == null || compareVersions(fixed, best) < 0) best = fixed;
    }
  }
  return best;
}

function affectedEntryFor(pkg, vuln) {
  const list = Array.isArray(vuln.affected) ? vuln.affected : [];
  const wantName = nz(pkg.name).toLowerCase();
  const wantEco = nz(pkg.ecosystem).toLowerCase();
  let fallback = null;
  for (const a of list) {
    const p = a && a.package ? a.package : {};
    if (nz(p.name).toLowerCase() !== wantName) continue;
    if (wantEco && nz(p.ecosystem).toLowerCase() !== wantEco) continue;
    return a;
  }
  /* نفس الاسم في نظام تاني: مش بنستخدمه للحكم، بس بنعرضه لو محتاجين */
  for (const a of list) {
    const p = a && a.package ? a.package : {};
    if (nz(p.name).toLowerCase() === wantName) { fallback = a; break; }
  }
  return fallback;
}

function firstCwe(vuln) {
  const ids = (vuln.database_specific && vuln.database_specific.cwe_ids) || [];
  for (const id of ids) if (CWE_AR[id]) return { id: id, label: CWE_AR[id] };
  return ids.length ? { id: ids[0], label: "" } : null;
}

function typeLabel(vuln) {
  const cwe = firstCwe(vuln);
  if (cwe && cwe.label) return cwe.label;
  if (cwe && cwe.id) return cwe.id + " (نوع مش مترجم عندنا)";
  return "نوعها مش مصنّف في المصدر";
}

function bestRefs(vuln) {
  const refs = Array.isArray(vuln.references) ? vuln.references : [];
  const out = [];
  const pref = ["ADVISORY", "FIX", "WEB", "ARTICLE", "REPORT"];
  pref.forEach(function (kind) {
    refs.forEach(function (r) {
      if (out.length >= 3) return;
      if (nz(r.type).toUpperCase() !== kind) return;
      if (!/^https?:\/\//i.test(nz(r.url))) return;
      if (out.some(function (x) { return x.url === r.url; })) return;
      out.push({ type: kind, url: r.url });
    });
  });
  if (!out.length) {
    refs.slice(0, 2).forEach(function (r) {
      if (/^https?:\/\//i.test(nz(r.url))) out.push({ type: nz(r.type) || "WEB", url: r.url });
    });
  }
  return out;
}

function cveOf(vuln) {
  const aliases = Array.isArray(vuln.aliases) ? vuln.aliases : [];
  const cve = aliases.filter(function (a) { return /^CVE-\d{4}-\d+$/i.test(nz(a)); })[0];
  return cve ? nz(cve).toUpperCase() : null;
}

module.exports = {
  compareVersions, splitVersion, isPinnedVersion, cvss3Score, levelFromScore,
  severityOf, isAffected, minFixedVersion, affectedEntryFor, firstCwe, typeLabel,
  bestRefs, cveOf, clampText, nz, SEV_LEVEL, CWE_AR
};
