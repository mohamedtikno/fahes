// فاحص — فحص رابط: بيجيب الصفحة والملفات المرتبطة (مواقع عامة، بإقرار المستخدم)
const { analyzeAll } = require("./_urlchecks");
const { rules, codeCatalog } = require("./_catalog");
const { generate } = require("./_gemini");
const aiErrors = require("./_aiErrors");
const { gatherDomain, analyzeDomain, parseSecurityTxt, parseRobots, findTraces } = require("./_domains");

const UA = "FahesScanner/1.0 (security self-check; +https://github.com)";
const PRIVATE_HOST = /^(?:localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|0\.0\.0\.0|\[::1\]|.*\.local|.*\.internal|.*\.lan)$/i;

function fail(res, status, error, code) {
  res.status(status).json({ ok: false, error, code: code || null });
}

function parseTarget(raw) {
  let s = String(raw || "").trim();
  if (!s) throw new Error("مفيش رابط");
  if (!/^https?:\/\//i.test(s)) s = "https://" + s;
  let u;
  try { u = new URL(s); } catch (e) { throw new Error("الرابط مش صالح"); }
  if (!/^https?:$/.test(u.protocol)) throw new Error("الرابط لازم يبدأ بـ http أو https");
  if (u.username || u.password) throw new Error("الرابط فيه بيانات دخول، شيلها وجرّب تاني");
  if (PRIVATE_HOST.test(u.hostname)) throw new Error("الأداة بتفحص مواقع عامة بس (العناوين الداخلية مقفولة)");
  return u;
}

async function fetchOnce(url, opts) {
  opts = opts || {};
  const cap = opts.maxBytes || 600000;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), opts.timeout || 12000);
  try {
    const r = await fetch(url, {
      redirect: "manual",
      signal: ctrl.signal,
      headers: {
        "User-Agent": UA,
        "Accept": opts.accept || "text/html,application/xhtml+xml,*/*;q=0.8",
        "Accept-Language": "ar,en;q=0.8"
      }
    });

    let buf;
    if (r.body && typeof r.body.getReader === "function") {
      const reader = r.body.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const step = await reader.read();
        if (step.done) break;
        total += step.value.length;
        chunks.push(Buffer.from(step.value));
        if (total >= cap) {
          try { await reader.cancel(); } catch (e) { /* إلغاء القراءة بيستاهل يتشفط: الستريم ممكن يكون اتقفل خلاص */ }
          break;
        }
      }
      buf = Buffer.concat(chunks).slice(0, cap);
    } else {
      buf = Buffer.from(await r.arrayBuffer()).slice(0, cap);
    }

    const headers = {};
    r.headers.forEach((v, k) => { headers[String(k).toLowerCase()] = v; });
    const setCookies = typeof r.headers.getSetCookie === "function"
      ? r.headers.getSetCookie()
      : [r.headers.get("set-cookie")].filter(Boolean);

    return {
      ok: true,
      status: r.status,
      headers,
      setCookies,
      url: url,
      text: buf.toString("utf8"),
      latin: buf.toString("latin1"),
      size: buf.length
    };
  } catch (e) {
    const timeout = e && e.name === "AbortError";
    return { ok: false, timeout: timeout, error: timeout ? "timeout" : ((e && e.message) || "fetch_failed") };
  } finally {
    clearTimeout(timer);
  }
}

// بيتبع التحويلات بنفسه ويتأكد إن كل خطوة على موقع عام (حماية من SSRF)
async function fetchPage(url, opts) {
  let current = url;
  for (let hop = 0; hop < 4; hop++) {
    const r = await fetchOnce(current, opts);
    if (!r.ok) return r;
    if (r.status >= 300 && r.status < 400 && r.headers.location) {
      let next;
      try { next = new URL(r.headers.location, current); } catch (e) { return r; }
      if (!/^https?:$/.test(next.protocol) || PRIVATE_HOST.test(next.hostname)) {
        return { ok: false, error: "redirect_blocked" };
      }
      current = next.toString();
      continue;
    }
    r.url = current;
    return r;
  }
  return { ok: false, error: "too_many_redirects" };
}

function explainFailure(page) {
  if (!page.ok) {
    if (page.timeout) return { status: 504, error: "الموقع ما ردّش في 12 ثانية. ممكن يكون بطيء أو بيحجب الزيارات الآلية.", code: "timeout" };
    const msg = String(page.error || "");
    if (msg === "redirect_blocked") return { status: 400, error: "الموقع بيحوّل على عنوان داخلي أو بروتوكول تاني، والاتصال اتمنع.", code: "redirect_blocked" };
    if (msg === "too_many_redirects") return { status: 400, error: "الموقع بيعمل تحويلات كتير (أكتر من 4)، فمش ممكن نكمّل.", code: "too_many_redirects" };
    if (/ENOTFOUND|EAI_AGAIN|getaddrinfo/i.test(msg)) return { status: 502, error: "الدومين مش متحل (DNS). اتأكد من اسم الموقع.", code: "dns" };
    if (/CERT|SSL|TLS/i.test(msg)) return { status: 502, error: "شهادة HTTPS مش مقبولة، فمش ممكن الفحص بأمان.", code: "tls" };
    if (/ECONNREFUSED/i.test(msg)) return { status: 502, error: "السيرفر رفض الاتصال (مفيش خدمة على البورت ده).", code: "refused" };
    return { status: 502, error: "مش قادر أوصل للموقع من هنا.", code: "unreachable" };
  }
  const s = page.status;
  if (s === 401 || s === 403) return { status: 403, error: "الموقع رفض الزيارة (HTTP " + s + "). غالبًا فيه حماية بتمنع الفحص الآلي، أو الصفحة محتاجة تسجيل دخول.", code: "blocked" };
  if (s === 404) return { status: 404, error: "الصفحة مش موجودة (404). اتأكد من الرابط.", code: "notfound" };
  if (s === 429) return { status: 429, error: "الموقع بيحدد عدد الزيارات (429). جرّب بعد شوية.", code: "ratelimit" };
  if (s >= 500) return { status: 502, error: "السيرفر رجّع خطأ (HTTP " + s + "). غالبًا المشكلة في الموقع نفسه.", code: "server" };
  return null;
}

function scriptsOf(html, finalUrl) {
  const inline = [];
  const external = [];
  const inRe = /<script(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = inRe.exec(html)) && inline.length < 5) {
    const code = (m[1] || "").trim();
    if (code.length > 40) inline.push({ label: "inline script #" + (inline.length + 1), code: code.slice(0, 8000) });
  }

  const srcRe = /<script[^>]+src\s*=\s*["']([^"']+)["']/gi;
  while ((m = srcRe.exec(html)) && external.length < 8) {
    try {
      const abs = new URL(m[1], finalUrl);
      if (abs.origin !== new URL(finalUrl).origin) continue;
      if (!/\.js(\?|$)/i.test(abs.pathname)) continue;
      external.push(abs.toString());
    } catch (e) { /* لينك مكسور */ }
  }
  return { inline, external };
}

function aiPrompt(url, snippets) {
  return [
    "الصفحة: " + url,
    "دول أكواد JavaScript ظاهرة للعامة على الصفحة. راجعها أمنيًا بس.",
    "",
    "المطلوب: مشاكل أمنية حقيقية في الكود ده: XSS (innerHTML, document.write, insertAdjacentHTML, eval), حقن, مفاتيح أو توكنات مكشوفة, تخزين توكن في localStorage, طلبات على http, تعطيل تحقق TLS, CORS مفتوح.",
    "لو الكود مينيفايد أو محتواه مش مفهوم، متخترعش مشاكل.",
    "",
    "قائمة الفحوصات (نفس قائمة الأداة):",
    codeCatalog(),
    "",
    snippets.map((s) => "--- " + s.label + " ---\n" + s.code).join("\n\n"),
    "",
    "رجّع JSON array فيه: file (اسم الـ script أو اللينك), line, severity, category, rule (id من القائمة أو \"ai\"), problem, why, fix. أقصى 8 مشاكل. لو مفيش، []."
  ].join("\n");
}

function normalizeAiIssues(list, url) {
  if (!Array.isArray(list)) return [];
  const known = {};
  (rules.codeRules || []).forEach((r) => { known[r.id] = r; });
  const out = [];
  list.slice(0, 8).forEach((it, i) => {
    if (!it || typeof it !== "object") return;
    const problem = String(it.problem || "").trim();
    const fix = String(it.fix || "").trim();
    if (!problem || !fix) return;
    const rid = typeof it.rule === "string" && known[it.rule] ? it.rule : "ai";
    const sevRaw = String(it.severity || "").toLowerCase();
    const sev = /عالي|high|critical/.test(sevRaw) ? "عالي" : (/منخفض|low|minor/.test(sevRaw) ? "منخفض" : "متوسط");
    out.push({
      id: "ai|" + rid + "|" + i,
      rule: rid,
      source: "ai",
      severity: sev,
      category: "security",
      problem: problem.slice(0, 300),
      why: String(it.why || "").slice(0, 900),
      fix: fix.slice(0, 2500),
      owasp: known[rid] ? known[rid].owasp || "" : "",
      asvs: known[rid] ? known[rid].asvs || "" : "",
      where: String(it.file || "").slice(0, 160)
    });
  });
  return out;
}

/* ملفات ومناطق عامة بتتقرا GET بس: security.txt، robots.txt، ومسار عشوائي
   لاختبار صفحة 404. مفيش payload ولا محاولة استغلال ولا مسح مسارات:
   المسار العشوائي واحد، واسمه فيه "not-found" عشان يبان في السجلات إنه فحص.
   الأربع طلبات بتتبعت مع بعض عشان الوقت الكلي يفضل ثواني مش دقايق. */
async function scanHttpExtras(finalUrl, html) {
  const out = { securityTxt: null, robots: null, notFound: null, traces: [], pageUrl: finalUrl };
  let base;
  try { base = new URL(finalUrl); } catch (e) { return out; }

  const secPaths = ["/.well-known/security.txt", "/security.txt"].map(function (p) { return base.origin + p; });
  const robotsUrl = base.origin + "/robots.txt";
  const probe = base.origin + "/fahes-not-found-" + Math.random().toString(36).slice(2, 10);

  const [secResults, rr, pr] = await Promise.all([
    Promise.all(secPaths.map(function (abs) {
      return fetchPage(abs, { maxBytes: 20000, timeout: 6000, accept: "text/plain,*/*" })
        .then(function (r) { return { abs: abs, r: r }; })
        .catch(function () { return { abs: abs, r: { ok: false, status: 0, text: "" } }; });
    })),
    fetchPage(robotsUrl, { maxBytes: 60000, timeout: 6000, accept: "text/plain,*/*" })
      .catch(function () { return { ok: false, status: 0, text: "" }; }),
    fetchPage(probe, { maxBytes: 80000, timeout: 6000 })
      .catch(function () { return { ok: false, status: 0, text: "" }; })
  ]);

  // security.txt (RFC 9116): أول ملف صالح من المسارين
  secResults.forEach(function (item) {
    if (out.securityTxt && out.securityTxt.found) return;
    const r = item.r || {};
    const body = r.ok && r.status === 200 ? String(r.text || "") : "";
    const looksHtml = /<\s*(?:!doctype|html|head|body)\b/i.test(body);
    const parsed = body && !looksHtml ? parseSecurityTxt(body) : null;
    const isFile = !!parsed && (parsed.present || /^\s*#/m.test(body)) && body.trim().length > 0;
    if (isFile) {
      out.securityTxt = Object.assign({ found: true, url: item.abs, status: 200, body: body.slice(0, 800) }, parsed);
    } else if (!out.securityTxt) {
      out.securityTxt = { found: false, url: item.abs, status: r.ok ? r.status : 0 };
    }
  });

  // robots.txt
  if (rr.ok && rr.status === 200 && !/<\s*html\b/i.test(String(rr.text || ""))) {
    out.robots = Object.assign({ url: robotsUrl, status: 200 }, parseRobots(rr.text));
  } else {
    out.robots = { url: robotsUrl, status: rr.ok ? rr.status : 0, present: false, disallow: [], sensitive: [], sitemaps: [] };
  }

  // مسار عشوائي واحد لاختبار صفحة 404 (مش مسح مسارات)
  if (pr.ok) {
    const body = String(pr.text || "");
    const norm = function (s) { return String(s || "").replace(/\s+/g, " ").trim().slice(0, 600); };
    const sameAsHome = norm(body) === norm(html) && norm(html).length > 60;
    const soft = pr.status === 200;
    out.notFound = {
      url: probe,
      status: pr.status,
      bytes: body.length,
      sameAsHome: sameAsHome,
      soft: soft,
      looksLikeSpa: soft && (sameAsHome || /<(?:div|main|section)[^>]+id=["'](?:root|app|__next|svelte)["']/i.test(body)),
      generic: pr.status === 404 && body.length < 1500 && !/<(?:nav|header|main|footer)\b/i.test(body),
      traces: findTraces(body).map(function (t) { return Object.assign({ where: probe }, t); })
    };
  } else {
    out.notFound = { url: probe, status: 0, bytes: 0, sameAsHome: false, soft: false, looksLikeSpa: false, generic: false, traces: [] };
  }

  // أثر أخطاء مكشوف في الصفحة نفسها أو في صفحة 404
  out.traces = findTraces(html).map(function (t) { return Object.assign({ where: finalUrl }, t); });
  (out.notFound.traces || []).forEach(function (t) {
    if (out.traces.length < 3) out.traces.push(t);
  });
  out.traces = out.traces.slice(0, 3);
  return out;
}

module.exports = async function handler(req, res) {
  const _aiIp = require("./_ratelimit").ipFromReq(req);
  if (req.method !== "POST") return fail(res, 405, "الطريقة دي مش مسموحة");

  let body = req.body;
  if (typeof body === "string") {
    try { body = JSON.parse(body); } catch (e) { body = {}; }
  }
  body = body || {};

  if (body.consent !== true) {
    return fail(res, 400, "لازم تأكد إن الموقع بتاعك أو عندك تصريح بفحصه قبل ما نبدأ.", "no_consent");
  }

  let target;
  try {
    target = parseTarget(body.url);
  } catch (e) {
    return fail(res, 400, e.message, "bad_url");
  }

  const page = await fetchPage(target.toString(), { maxBytes: 600000, timeout: 12000 });
  const failure = explainFailure(page);
  if (failure) return fail(res, failure.status, failure.error, failure.code);

  const finalUrl = page.url;
  const html = page.ok ? page.text : "";
  const isHtml = /text\/html|application\/xhtml/i.test(String(page.headers["content-type"] || ""));

  /* فحص النطاق بيتشغّل بالتوازي مع الباقي: DNS + شهادة TLS + تسجيل النطاق +
     البريد + بلد الـIP. كل حاجة فيه قراءة عامة، وأي جزء مش قادر يتقرا بيرجع
     «مش قادر أتحقق» مش خطأ للطلب كله. */
  let host = "";
  try { host = new URL(finalUrl).hostname; } catch (e) { host = ""; }
  const domainJob = host
    ? gatherDomain(host, { headers: page.ok ? page.headers : {}, dnsMs: 3500, tlsMs: 5000, rdapMs: 6000 })
      .catch(function () { return null; })
    : Promise.resolve(null);

  // فحص الملفات الحساسة
  const pathRules = (rules.urlRules && rules.urlRules.paths) || [];
  const pathProbes = await Promise.all(pathRules.map(async (rule) => {
    let abs;
    try { abs = new URL(rule.path, finalUrl).toString(); } catch (e) { return null; }
    const r = await fetchPage(abs, { maxBytes: 20000, timeout: 6000, accept: "*/*" });
    if (!r.ok) return { rule, status: 0, body: "" };
    return { rule, status: r.status, body: r.text + "\n" + r.latin, url: abs };
  }));

  // تحويل HTTP إلى HTTPS
  let httpProbe = null;
  if (/^https:/i.test(finalUrl)) {
    const httpUrl = finalUrl.replace(/^https:/i, "http:");
    const r = await fetchOnce(httpUrl, { maxBytes: 2000, timeout: 6000 });
    httpProbe = r.ok ? { status: r.status, location: r.headers["location"] || "" } : { status: 0, location: "" };
  } else if (page.ok) {
    httpProbe = { status: page.status, location: "" };
  }

  // source maps + الملفات العامة الزايدة (security.txt، robots، 404)
  const scripts = scriptsOf(html, finalUrl);
  const mapProbes = [];
  for (const src of scripts.external.slice(0, 5)) {
    const r = await fetchPage(src + ".map", { maxBytes: 200000, timeout: 6000, accept: "*/*" });
    if (r.ok && r.status === 200) mapProbes.push({ url: src + ".map", status: 200, body: r.text });
  }

  const httpExtras = await scanHttpExtras(finalUrl, html);
  const domainData = await domainJob;

  const analyzed = analyzeAll({
    pageUrl: target.toString(),
    finalUrl,
    headers: page.ok ? page.headers : {},
    setCookies: page.ok ? page.setCookies : [],
    body: html,
    pathProbes,
    mapProbes,
    httpProbe
  });

  /* نطاق الموقع: DNS/DNSSEC/CAA/TLS/WHOIS/SPF/DMARC/DKIM + الحاجات العامة
     اللي اتقرأت فوق. كل قاعدة بتطلع «مراجعة» لو الدليل مش قاطع. */
  let domainOut = null;
  if (domainData) {
    try {
      domainOut = analyzeDomain(domainData, Object.assign({}, httpExtras, { pageUrl: finalUrl }));
      analyzed.issues = analyzed.issues.concat(domainOut.issues || []);
    } catch (e) {
      domainOut = { issues: [], info: { unknown: [{ what: "فحص النطاق", reason: "التحليل وقف قبل ما يكمل" }] } };
    }
  }

  // مراجعة الـ JS الظاهر بالـ AI: بتشتغل بس لما المستخدم يفعّلها صراحةً (body.ai === true)
  const wantAi = body.ai === true;
  const ai = { status: wantAi ? "skipped" : "off", error: null, next: null, count: 0, model: null };
  const snippets = scripts.inline.slice(0, 3);
  let externalBytes = 0;
  for (const src of scripts.external.slice(0, 4)) {
    if (externalBytes > 60000) break;
    const r = await fetchPage(src, { maxBytes: 40000, timeout: 8000, accept: "application/javascript,*/*" });
    if (!r.ok || r.status !== 200) continue;
    externalBytes += r.text.length;
    snippets.push({ label: src, code: r.text.slice(0, 12000) });
  }

  const totalJs = snippets.reduce((n, s) => n + s.code.trim().length, 0);
  if (!wantAi) {
    // مقفولة افتراضيًا: مفيش أي حاجة بتتبعت للموديل غير بموافقة صريحة
  } else if (snippets.length && totalJs > 50) {
    try {
      const out = await generate({
        system: "أنت «فاحص»، مراجع أمان ويب. بترد JSON array بس. ممنوع تخترع نتائج.",
        prompt: aiPrompt(finalUrl, snippets),
        ip: _aiIp,
        json: true,
        temperature: 0.1,
        maxTokens: 3072,
        timeoutMs: 40000
      });
      const parsed = (function () {
        const t = out.text.trim().replace(/^```(?:json)?\s*/i, "").replace(/```\s*$/, "");
        const a = t.indexOf("["), b = t.lastIndexOf("]");
        if (a === -1 || b === -1) return null;
        try { return JSON.parse(t.slice(a, b + 1)); } catch (e) { return null; }
      })();
      if (parsed === null) {
        const info = aiErrors.describe("bad_json");
        ai.status = "invalid";
        ai.error = info.error;
        ai.next = info.next;
      } else {
        const list = normalizeAiIssues(parsed, finalUrl);
        analyzed.issues = analyzed.issues.concat(list);
        ai.status = "done";
        ai.count = list.length;
        ai.model = out.model;
      }
    } catch (e) {
      const info = aiErrors.toResponse(e);
      ai.status = info.code === "no_key" ? "no_key" : "failed";
      ai.error = info.error;
      ai.next = info.next;
    }
  } else {
    ai.error = "مفيش JavaScript ظاهر كفاية للمراجعة، فاتخطت";
  }

  const order = { "عالي": 0, "متوسط": 1, "منخفض": 2 };
  analyzed.issues.sort((a, b) => (order[a.severity] == null ? 9 : order[a.severity]) - (order[b.severity] == null ? 9 : order[b.severity]));

  res.status(200).json({
    ok: true,
    url: target.toString(),
    finalUrl: finalUrl,
    status: page.ok ? page.status : 0,
    warning: failure ? failure.error : null,
    isHtml: isHtml,
    tech: analyzed.tech,
    issues: analyzed.issues,
    ai: ai,
    domain: domainOut ? domainOut.info : null,
    headersSeen: (function () {
      const want = ["content-security-policy", "strict-transport-security", "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy", "x-powered-by", "server"];
      const out = {};
      want.forEach((h) => { if (page.ok && page.headers[h]) out[h] = String(page.headers[h]).slice(0, 300); });
      return out;
    })(),
    checked: {
      paths: pathProbes.filter((p) => p && p.status).length,
      pathsTotal: pathRules.length,
      maps: mapProbes.length,
      scripts: snippets.length,
      cookies: page.ok ? page.setCookies.length : 0,
      securityTxt: httpExtras.securityTxt && httpExtras.securityTxt.found ? 1 : 0,
      robots: httpExtras.robots && httpExtras.robots.present ? 1 : 0,
      notFound: httpExtras.notFound && httpExtras.notFound.status ? 1 : 0,
      domain: domainOut ? 1 : 0
    },
    ruleSet: (rules.meta && rules.meta.version) || null,
    scannedAt: new Date().toISOString()
  });
};

/* مصدّر للاختبارات: قراءة الملفات العامة على سيرفر محلي، من غير ما تعدي حماية SSRF
   اللي بتحمي فحص الروابط الحقيقية. */
module.exports.scanHttpExtras = scanHttpExtras;
