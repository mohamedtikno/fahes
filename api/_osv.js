// فاحص — عميل قاعدة OSV العامة: يبعت الحزم للـquerybatch، يجيب تفاصيل كل ثغرة من
// /v1/vulns/{id}، ويرجّع نتايج مربوطة بالحزمة. الحساب (الإصدارات/CVSS/النطاقات)
// في _osvmath.js.
//
// القاعدة اللي بنمشي عليها هنا:
//   1) مفيش اختراع نتائج. لو الشبكة مش متاحة أو الخدمة رجّعت خطأ، بنرجّع سطر
//      «مش قادر أتحقق دلوقتي» وبنقول صريح إن مفيش حكم على المكتبات.
//   2) الخطورة بتتاخد من المصدر أو بتتحسب من متجه CVSS اللي المصدر نفسه ناشره.
//      لو المصدر مذكرش حاجة، الحكم بيبقى «مراجعة» ومش بنخترع درجة.
//   3) أقل إصدار آمن بيتحسب من ranges[].events[].fixed الحقيقية.

"use strict";

const {
  compareVersions, cvss3Score, severityOf, isAffected, minFixedVersion,
  affectedEntryFor, firstCwe, typeLabel, bestRefs, cveOf, clampText, nz, CWE_AR
} = require("./_osvmath");

const OSV_BATCH = "https://api.osv.dev/v1/querybatch";
const OSV_VULN = "https://api.osv.dev/v1/vulns/";

const MAX_PACKAGES = 400;      // سقف الطلبات في النداء الواحد
const MAX_DETAILS = 80;        // سقف جلب تفاصيل الثغرات في نداء واحد
const BATCH_CHUNK = 100;       // OSV بيستقبل 1000 استعلام، بنقسّم للاحتياط

const NOT_VERIFIED = "مش قادر أتحقق دلوقتي من قاعدة OSV العامة (api.osv.dev). مفيش نتايج معروضة، ومفيش حكم على مكتباتك في الفحص ده.";

const ECOSYSTEMS = ["npm", "PyPI", "Packagist", "Pub", "Go", "crates.io", "RubyGems", "Maven", "NuGet"];

function summaryOf(vuln, pkg) {
  const fixed = minFixedVersion(pkg, affectedEntryFor(pkg, vuln));
  const sev = severityOf(vuln);
  const bits = [];
  bits.push("ثغرة معروفة في «" + pkg.name + "» " + pkg.version + " نوعها " + typeLabel(vuln) + ".");
  if (sev.level) bits.push("خطورتها " + sev.level + (sev.score != null ? " (CVSS " + sev.score + ")" : "") + " حسب " + sev.source + ".");
  else bits.push("المصدر مذكرش درجة خطورة واضحة، فالحكم عليها «مراجعة».");
  bits.push(fixed ? "أقل إصدار فيه الإصلاح: " + fixed + "." : "المصدر مفيش فيه إصدار إصلاح معلن للحزمة دي.");
  return bits.join(" ");
}

function normalizeVuln(kind, pkg, details) {
  const vuln = details || kind;
  const entry = affectedEntryFor(pkg, vuln);
  const affected = entry ? isAffected(pkg, entry) : null;
  const sev = severityOf(vuln);
  const fixed = entry ? minFixedVersion(pkg, entry) : null;
  const cve = cveOf(vuln);
  const id = nz(vuln.id) || "OSV-غير-معروف";
  const missing = !details && !kind.summary && !kind.affected;

  return {
    id: id,
    cve: cve,
    aliases: (Array.isArray(vuln.aliases) ? vuln.aliases : []).slice(0, 6),
    type: typeLabel(vuln),
    cwe: firstCwe(vuln),
    severity: sev.level,
    severityBand: sev.band,
    score: sev.score,
    severitySource: sev.source,
    severityUnknown: !sev.level,
    summary: summaryOf(vuln, pkg),
    summarySource: clampText(vuln.summary || vuln.details || "", 400),
    affected: affected,
    fixed: fixed,
    published: nz(vuln.published),
    modified: nz(vuln.modified),
    references: bestRefs(vuln),
    detailsMissing: missing
  };
}

/* ------------------------------ النداء ------------------------------ */

function timeoutSignal(ms, fetchImpl) {
  /* AbortController موجود في Node 18+ وVercel. لو مش موجود بنكمل من غير مهلة. */
  if (typeof AbortController === "function") {
    const ctrl = new AbortController();
    const timer = setTimeout(function () { ctrl.abort(); }, ms);
    return { signal: ctrl.signal, clear: function () { clearTimeout(timer); } };
  }
  return { signal: undefined, clear: function () {} };
}

async function fetchJson(fetchImpl, url, init, ms) {
  const t = timeoutSignal(ms, fetchImpl);
  try {
    const r = await fetchImpl(url, Object.assign({}, init, { signal: t.signal }));
    if (!r || !r.ok) {
      const code = r ? r.status : 0;
      const err = new Error("HTTP " + code);
      err.status = code;
      throw err;
    }
    return await r.json();
  } finally {
    t.clear();
  }
}

function netLine(err) {
  const msg = nz(err && (err.status ? err.status : err.message || err)).toLowerCase();
  if (/abort|timeout|timed out/.test(msg)) return NOT_VERIFIED + " (الخدمة ماردّتش في الوقت المسموح)";
  if (/enotfound|eai_again|getaddrinfo|network|fetch failed/.test(msg)) return NOT_VERIFIED + " (النت أو DNS مش متاح من السيرفر)";
  return NOT_VERIFIED;
}

/* المدخل: [{name, version, ecosystem}] — بنطابق كل واحد برد OSV.
   الخرج: { verified, line, results[], errors[], counts } */
async function lookupOSV(packages, opts) {
  opts = opts || {};
  const fetchImpl = opts.fetchImpl || (typeof fetch === "function" ? fetch : null);
  const list = (packages || []).filter(function (p) {
    return p && nz(p.name).trim() && nz(p.version).trim() && nz(p.ecosystem).trim();
  }).slice(0, MAX_PACKAGES);

  const out = {
    verified: false,
    line: "",
    source: "OSV (api.osv.dev)",
    queried: list.length,
    results: [],
    errors: [],
    counts: { vulnerable: 0, clean: 0, unknown: 0, vulns: 0 }
  };

  if (!list.length) {
    out.line = "مفيش مكتبات بإصدار مثبت تتفحص. ثبّت الإصدارات في ملف قفل (package-lock.json أو pubspec.lock أو غيره) وأعد الفحص.";
    out.verified = true;
    return out;
  }
  if (typeof fetchImpl !== "function") {
    out.line = NOT_VERIFIED;
    out.errors.push("no_fetch");
    return out;
  }

  /* 1) الاستعلام المجمّع: بيرجّع المعرّفات بس، فبنكمّل التفاصيل بعد كده. */
  const byKey = {};
  const queries = list.map(function (p) {
    const key = nz(p.ecosystem) + "|" + nz(p.name).toLowerCase() + "|" + nz(p.version);
    byKey[key] = p;
    return { package: { name: nz(p.name), ecosystem: nz(p.ecosystem) }, version: nz(p.version) };
  });

  const idsByKey = {};
  try {
    for (let start = 0; start < queries.length; start += BATCH_CHUNK) {
      const chunk = queries.slice(start, start + BATCH_CHUNK);
      const data = await fetchJson(fetchImpl, OSV_BATCH, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ queries: chunk })
      }, opts.timeoutMs || 15000);
      const results = (data && data.results) || [];
      const next = [];
      chunk.forEach(function (q, i) {
        const key = q.package.ecosystem + "|" + q.package.name.toLowerCase() + "|" + q.version;
        const row = results[i] || {};
        idsByKey[key] = Array.isArray(row.vulns) ? row.vulns.slice() : [];
        /* OSV بترجّع next_page_token لما نتيجة الاستعلام تعدّي السقف بس؛
           بنكمّل جولة واحدة للاستعلامات دي، مفيش لوب مفتوح. */
        if (row.next_page_token) next.push({ key: key, query: q, token: row.next_page_token });
      });
      if (next.length) {
        const again = await fetchJson(fetchImpl, OSV_BATCH, {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify({ queries: next.map(function (n) { return Object.assign({}, n.query, { page_token: n.token }); }) })
        }, opts.timeoutMs || 15000);
        const more = (again && again.results) || [];
        next.forEach(function (n, i) {
          const row = more[i] || {};
          if (Array.isArray(row.vulns)) idsByKey[n.key] = idsByKey[n.key].concat(row.vulns);
        });
      }
    }
  } catch (e) {
    out.line = netLine(e);
    out.errors.push(nz(e && e.status ? "http_" + e.status : "network"));
    return out;
  }

  out.verified = true;

  /* 2) التفاصيل: بنجيب كل معرّف مرة واحدة وبس، وبنحترم السقف. */
  const wanted = [];
  const seenId = {};
  Object.keys(idsByKey).forEach(function (key) {
    idsByKey[key].forEach(function (v) {
      const id = nz(v && v.id);
      if (!id || seenId[id]) return;
      seenId[id] = true;
      /* لو الاستعلام رجّع تفاصيل كاملة، مفيش داعي لنداء تاني */
      if (v && (v.summary || v.affected || v.severity || v.database_specific)) return;
      wanted.push(id);
    });
  });

  const details = {};
  const detailIds = wanted.slice(0, MAX_DETAILS);
  if (wanted.length > MAX_DETAILS) out.errors.push("details_capped");

  await Promise.all(detailIds.map(async function (id) {
    try {
      const full = await fetchJson(fetchImpl, OSV_VULN + encodeURIComponent(id), { headers: { accept: "application/json" } }, opts.detailTimeoutMs || 10000);
      details[id] = full;
    } catch (e) {
      details[id] = null;      // هنعلّم عليها إن تفاصيلها مش متاحة، ومش بنخترع
    }
  }));

  /* 3) النتايج لكل حزمة */
  list.forEach(function (p) {
    const key = nz(p.ecosystem) + "|" + nz(p.name).toLowerCase() + "|" + nz(p.version);
    const raw = idsByKey[key] || [];
    const vulns = [];
    raw.forEach(function (v) {
      const id = nz(v && v.id);
      const full = details[id] || (v && (v.summary || v.affected) ? v : null);
      const norm = normalizeVuln(v || {}, p, full);
      if (norm.affected === false) return;           // المصدر بيقول مش متأثر: مش هنعرضه
      vulns.push(norm);
    });

    vulns.sort(function (a, b) {
      const rank = { "عالي": 0, "متوسط": 1, "منخفض": 2 };
      const ra = a.severity == null ? 3 : rank[a.severity];
      const rb = b.severity == null ? 3 : rank[b.severity];
      if (ra !== rb) return ra - rb;
      return compareVersions(b.score || 0, a.score || 0);
    });

    const fixed = vulns.map(function (v) { return v.fixed; }).filter(Boolean).sort(compareVersions)[0] || null;
    const row = {
      name: nz(p.name),
      version: nz(p.version),
      ecosystem: nz(p.ecosystem),
      manifest: nz(p.manifest),
      dev: !!p.dev,
      direct: p.direct !== false,
      status: vulns.length ? "vulnerable" : "clean",
      fixedMin: fixed,
      vulns: vulns
    };
    out.results.push(row);
    if (vulns.length) { out.counts.vulnerable++; out.counts.vulns += vulns.length; }
    else out.counts.clean++;
  });

  if (!out.counts.vulnerable) {
    out.line = "تم التحقق من " + out.queried + " مكتبة على قاعدة OSV العامة: مفيش ثغرة معروفة على الإصدارات دي.";
  } else {
    out.line = "تم التحقق من " + out.queried + " مكتبة: " + out.counts.vulnerable + " فيها ثغرات معروفة (" + out.counts.vulns + " ثغرة).";
    if (out.errors.indexOf("details_capped") !== -1) out.line += " فيه ثغرات كتير فوق السقف، فبعض التفاصيل مش بتعرض في النداء الواحد.";
  }
  return out;
}

module.exports = {
  lookupOSV, normalizeVuln, summaryOf, ECOSYSTEMS, MAX_PACKAGES, NOT_VERIFIED,
  /* إعادة تصدير الحساب عشان المستدعي (api/sca.js والاختبارات) يلاقي كل حاجة في مكان واحد */
  compareVersions, cvss3Score, severityOf, isAffected, minFixedVersion,
  affectedEntryFor, typeLabel, bestRefs, cveOf, CWE_AR
};
