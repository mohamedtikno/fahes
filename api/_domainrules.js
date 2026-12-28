// فاحص — قواعد قراءة نطاق الموقع: SPF/DMARC، security.txt، robots.txt، أثر الأخطاء،
// وتحويل الأدلة لعناصر نتيجة بنفس شكل باقي فاحص (خطورة + ثقة + دليل + إصلاح).
// الملف ده مابيعملش أي اتصال شبكة: بياخد الأدلة اللي اتجمّعت في _dnschecks.js ويفسرها.

"use strict";

const RULES = require("../rules.json");
const U = RULES.urlRules || {};
const { issue } = require("./_urlchecks");

const SEV = { high: "عالي", medium: "متوسط", low: "منخفض" };

function nz(s) { return String(s == null ? "" : s); }

function ruleOf(group, id) {
  const list = U[group] || [];
  for (const r of list) if (r.id === id) return r;
  return null;
}
function rule(group, id, extra) {
  const r = ruleOf(group, id);
  if (!r) return null;
  const o = Object.assign({}, extra || {});
  const conf = o.confidence || r.confidence || "confirmed";
  delete o.confidence;
  const made = issue(r, Object.assign({ source: "url" }, o));
  made.confidence = conf;
  made.confidenceLabel = conf === "likely" ? "مرجّح" : conf === "review" ? "مراجعة" : "مؤكد";
  if (r.note) made.note = true;
  return made;
}

/* ------------------------------- البريد ------------------------------- */

function spfOf(txts) {
  const all = (txts || []).filter(function (t) { return /^v=spf1\b/i.test(nz(t).trim()); });
  if (!all.length) return { present: false, count: 0, records: [], allQualifier: null, text: "مفيش" };
  const record = all[0].trim();
  const m = /(?:^|\s)([+\-~?])all(?:\s|$)/i.exec(record);
  const q = m ? m[1] : null;
  const text = q === "-" ? "موجود وبيقفل كل مصدر تاني (-all)"
    : q === "~" ? "موجود بس لين (~all: بيوسم مش بيرفض)"
    : q === "+" ? "موجود ومفتوح (+all: أي حد يقدر يبعت باسم النطاق)"
    : q === "?" ? "موجود ومحايد (?all)"
    : "موجود من غير سطر all";
  return { present: true, count: all.length, records: all.slice(0, 3), allQualifier: q, text: text };
}

function dmarcOf(txts) {
  const all = (txts || []).filter(function (t) { return /^v=DMARC1\b/i.test(nz(t).trim()); });
  if (!all.length) return { present: false, count: 0, records: [], policy: null, text: "مفيش" };
  const rec = all[0];
  const m = /(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\b/i.exec(rec);
  const p = m ? m[1].toLowerCase() : null;
  const text = p === "reject" ? "موجود والسياسة reject"
    : p === "quarantine" ? "موجود والسياسة quarantine"
    : p === "none" ? "موجود بس السياسة none (بيقرا ومابيمنعش)"
    : "موجود من غير سياسة p";
  return { present: true, count: all.length, records: all.slice(0, 2), policy: p, text: text };
}

/* ------------------------- ملفات HTTP العامة ------------------------- */

const ROBOTS_SENSITIVE = /^\s*Disallow\s*:\s*\/?(?:admin|administrator|backup|backups|db|database|config|private|staging|internal|\.git|\.env|server-status|phpmyadmin|wp-admin\/|api\/internal)/i;

function parseSecurityTxt(body) {
  const text = nz(body);
  const get = function (name) {
    const re = new RegExp("^\\s*" + name + "\\s*:\\s*(.+)$", "im");
    const m = re.exec(text);
    return m ? m[1].trim() : "";
  };
  return {
    present: /^\s*(?:#.*\n\s*)*Contact\s*:/im.test(text) || /Contact\s*:/i.test(text),
    contact: get("Contact"),
    expires: get("Expires"),
    canonical: get("Canonical"),
    policy: get("Policy"),
    language: get("Preferred-Languages")
  };
}

function parseRobots(body) {
  const text = nz(body);
  const lines = text.split(/\r?\n/);
  const disallow = [];
  const sitemaps = [];
  lines.forEach(function (l) {
    const d = /^\s*Disallow\s*:\s*(.+)$/i.exec(l);
    if (d && d[1].trim() && disallow.length < 40) disallow.push(d[1].trim());
    const s = /^\s*Sitemap\s*:\s*(.+)$/i.exec(l);
    if (s && s[1].trim() && sitemaps.length < 5) sitemaps.push(s[1].trim());
  });
  const sensitive = disallow.filter(function (p) { return ROBOTS_SENSITIVE.test("Disallow: " + p); });
  return { present: !!text.trim(), disallow: disallow.slice(0, 20), sensitive: sensitive.slice(0, 8), sitemaps: sitemaps };
}

/* أنماط أثر أخطاء مكشوفة. كل نمط بيحتاج دليل حقيقي في الرد، واللي مش قاطع
   بيخرج «مرجّح» مش «مؤكد». */
const TRACE_PATTERNS = [
  { id: "php-fatal", confidence: "confirmed", label: "Fatal error بتاع PHP", re: /<b>\s*Fatal error\s*<\/b>\s*:[^\n]{0,300}?on line\s*<b>\s*\d+\s*<\/b>/i },
  { id: "php-warning", confidence: "confirmed", label: "Warning بتاع PHP", re: /<b>\s*Warning\s*<\/b>\s*:[^\n]{0,200}?on line\s*<b>\s*\d+\s*<\/b>/i },
  { id: "py-traceback", confidence: "confirmed", label: "Traceback بتاع Python", re: /Traceback \(most recent call last\):[\s\S]{0,800}?File\s+"[^"]{1,300}",\s+line\s+\d+/ },
  { id: "sql-error", confidence: "confirmed", label: "خطأ SQL مكشوف", re: /(?:You have an error in your SQL syntax|SQLSTATE\[[0-9A-Z]{5}\]|pg_query\(\)\s*\[|ORA-\d{5}|Unclosed quotation mark after the character string|SQLite3?::(?:Error|Exception))/i },
  { id: "aspnet-error", confidence: "confirmed", label: "صفحة خطأ ASP.NET", re: /Server Error in ['\u2018]?\/['\u2019]? Application|System\.(?:NullReferenceException|InvalidOperationException|ArgumentException):/ },
  { id: "node-stack", confidence: "likely", label: "أثر stack بتاع Node/JS", re: /\n\s{2,}at\s+[\w.$<>\[\]'" ]{2,80}\s*\([^\n()]{2,160}:\d+:\d+\)/ },
  { id: "java-stack", confidence: "likely", label: "أثر stack بتاع Java", re: /\n\s+at\s+[a-z][\w.]{3,80}\.[A-Z]\w{2,60}\([A-Za-z]+\.java:\d+\)/ }
];

function findTraces(body) {
  const text = nz(body);
  if (!text) return [];
  const out = [];
  TRACE_PATTERNS.forEach(function (p) {
    const m = p.re.exec(text);
    if (!m) return;
    const at = Math.max(0, m.index);
    const snippet = text.slice(at, at + 240).replace(/\s+/g, " ").trim();
    out.push({ id: p.id, label: p.label, confidence: p.confidence, snippet: snippet });
  });
  return out.slice(0, 3);
}

/* ----------------------------- التحليل ----------------------------- */

function analyzeDomain(domain, http, opts) {
  const issues = [];
  const info = { unknown: [] };
  if (!domain) return { issues, info };

  const apex = domain.apex || domain.host;
  info.host = domain.host;
  info.apex = apex;

  /* DNS */
  info.dns = {
    a: domain.dns.a, aaaa: domain.dns.aaaa, cname: domain.dns.cname,
    mx: domain.dns.mx, ns: domain.dns.ns, caa: domain.dns.caa,
    txt: domain.dns.txt.slice(0, 20),
    dnssec: domain.dns.dnssec,
    dnssecText: domain.dns.dnssec.text
  };
  if (domain.dns.dnssec.signed === false) {
    const made = rule("domain", "url-dnssec-missing", {
      where: apex,
      evidence: { line: 0, snippet: "DNSKEY: مفيش", reason: "استعلام DNSKEY على " + apex + " رجع من غير مفاتيح، يعنى النطاق مش موقّع بـDNSSEC." }
    });
    if (made) issues.push(made);
  } else if (domain.dns.dnssec.signed === null) {
    info.unknown.push({ what: "DNSSEC", reason: domain.dns.dnssec.text });
  }

  if (!domain.dns.caa.length) {
    const made = rule("domain", "url-caa-missing", {
      where: apex,
      evidence: { line: 0, snippet: "CAA: مفيش", reason: "مفيش سجل CAA على " + apex + "، فأي جهة إصدار شهادات مسموح لها تصدر شهادة للنطاق." }
    });
    if (made) issues.push(made);
  }

  /* TLS */
  if (domain.tls && domain.tls.ok) {
    const t = domain.tls;
    info.tls = {
      ok: true, protocol: t.protocol, cipher: t.cipher, issuer: t.issuer || t.issuerCN,
      subject: t.subject, validFrom: t.validFrom, validTo: t.validTo, daysLeft: t.daysLeft,
      sanCount: t.sanCount, san: t.san, hostnameMatch: t.hostnameMatch,
      selfSigned: t.selfSigned, authorizationError: t.authorizationError,
      serial: t.serial
    };
    const evBase = {
      line: 0,
      snippet: "صادر من: " + (t.issuer || t.issuerCN || "مش معروف") + " · ينتهي: " + nz(t.validTo),
      reason: "بيانات الشهادة اتقرأت من اتصال TLS مباشر على " + domain.host + ":443 (بدون أي طلب HTTP)."
    };

    if (t.daysLeft != null && t.daysLeft < 0) {
      const made = rule("tls", "url-tls-expired", { where: domain.host, problem: "شهادة TLS منتهية من " + Math.abs(t.daysLeft) + " يوم", evidence: evBase });
      if (made) issues.push(made);
    } else if (t.daysLeft != null && t.daysLeft <= 14) {
      const made = rule("tls", "url-tls-expiring", { where: domain.host, problem: "شهادة TLS بتنتهي بعد " + t.daysLeft + " يوم", evidence: evBase });
      if (made) issues.push(made);
    }

    if (t.hostnameMatch === false) {
      const made = rule("tls", "url-tls-hostname-mismatch", {
        where: domain.host,
        evidence: { line: 0, snippet: "الأسماء في الشهادة: " + (t.san.slice(0, 4).join("، ") || t.subject || "مش معروفة"), reason: "الشهادة مش مغطية الاسم " + domain.host + "، والمتصفح هيعرض تحذير." }
      });
      if (made) issues.push(made);
    }

    if (t.authorizationError) {
      const made = rule("tls", "url-tls-untrusted", {
        where: domain.host,
        problem: "سلسلة شهادة TLS مش موثوقة (" + t.authorizationError + ")",
        evidence: { line: 0, snippet: t.authorizationError, reason: "التحقق من سلسلة الشهادة رجع خطأ: " + t.authorizationError }
      });
      if (made) issues.push(made);
    }

    if (/^TLSv1(?:\.1)?$|^SSLv/i.test(nz(t.protocol))) {
      const made = rule("tls", "url-tls-weak-protocol", {
        where: domain.host,
        problem: "بروتوكول TLS قديم: " + t.protocol,
        evidence: { line: 0, snippet: "protocol: " + t.protocol, reason: "السيرفر قبل الاتصال ببروتوكول قديم (" + t.protocol + ") وده مش مسموح في المعايير الحالية." }
      });
      if (made) issues.push(made);
    }
  } else {
    info.tls = { ok: false, error: (domain.tls && domain.tls.error) || "مش معروف" };
    info.unknown.push({ what: "شهادة TLS", reason: "الاتصال على 443 فشل: " + info.tls.error });
  }

  /* WHOIS */
  if (domain.whois && domain.whois.ok) {
    info.whois = {
      ok: true, source: domain.whois.source, registrar: domain.whois.registrar,
      created: domain.whois.created, expires: domain.whois.expires, updated: domain.whois.updated,
      status: domain.whois.status, nameservers: domain.whois.nameservers,
      ageDays: domain.whois.ageDays, ageText: domain.whois.ageText
    };
    const exp = Date.parse(domain.whois.expires);
    if (isFinite(exp)) {
      const days = Math.floor((exp - Date.now()) / 86400000);
      info.whois.expiresInDays = days;
      if (days >= 0 && days <= 30) {
        const made = rule("domain", "url-domain-expiring", {
          where: apex,
          problem: "تسجيل النطاق ينتهي بعد " + days + " يوم (" + domain.whois.expires.slice(0, 10) + ")",
          evidence: { line: 0, snippet: "expiration: " + domain.whois.expires, reason: "تاريخ الانتهاء جاي من " + domain.whois.source + " الرسمي." }
        });
        if (made) issues.push(made);
      }
    }
  } else {
    info.whois = { ok: false, error: nz(domain.whois && domain.whois.error) };
    info.unknown.push({ what: "بيانات تسجيل النطاق (WHOIS/RDAP)", reason: info.whois.error || "مش متاح" });
  }

  /* البريد */
  const spf = domain.email.spf, dmarc = domain.email.dmarc, dkim = domain.email.dkim;
  info.email = {
    spfText: spf.text + (spf.present ? " (" + spf.count + " سجل)" : ""),
    dmarcText: dmarc.text + (dmarc.present ? " (" + dmarc.count + " سجل)" : ""),
    dkimText: dkim.text,
    spf: { present: spf.present, count: spf.count, allQualifier: spf.allQualifier, records: spf.records.slice(0, 2) },
    dmarc: { present: dmarc.present, policy: dmarc.policy, records: dmarc.records },
    dkim: { checked: dkim.checked, found: dkim.found },
    hasMail: domain.email.hasMail,
    mx: domain.dns.mx
  };

  if (!spf.present) {
    const made = rule("email", "url-spf-missing", {
      where: apex,
      evidence: { line: 0, snippet: "TXT: " + (domain.dns.txt.slice(0, 2).join(" | ") || "مفيش"), reason: "مفيش سجل TXT يبدأ بـv=spf1 على " + apex + "." }
    });
    if (made) issues.push(made);
  } else if (spf.count > 1) {
    const made = rule("email", "url-spf-multiple", {
      where: apex,
      problem: "أكتر من سجل SPF (" + spf.count + ")",
      evidence: { line: 0, snippet: spf.records.join("\n").slice(0, 200), reason: "المعيار بيسمح بسجل SPF واحد؛ أكتر من واحد بيلغي التحقق عند المستقبلين." }
    });
    if (made) issues.push(made);
  } else if (spf.allQualifier === "+") {
    const made = rule("email", "url-spf-permissive", {
      where: apex,
      evidence: { line: 0, snippet: spf.records[0].slice(0, 200), reason: "السجل بينتهي بـ+all، يعني أي سيرفر في الدنيا يقدر يبعت بريد باسم النطاق." }
    });
    if (made) issues.push(made);
  }

  if (!dmarc.present) {
    const made = rule("email", "url-dmarc-missing", {
      where: apex,
      evidence: { line: 0, snippet: "_dmarc." + apex + ": مفيش TXT", reason: "مفيش سجل DMARC على _dmarc." + apex + "." }
    });
    if (made) issues.push(made);
  } else if (dmarc.count > 1) {
    const made = rule("email", "url-dmarc-multiple", {
      where: apex,
      problem: "أكتر من سجل DMARC (" + dmarc.count + ")",
      evidence: { line: 0, snippet: dmarc.records.join("\n").slice(0, 200), reason: "أكتر من سجل DMARC على نفس الاسم بيلغي التطبيق." }
    });
    if (made) issues.push(made);
  } else if (dmarc.policy === "none") {
    const made = rule("email", "url-dmarc-none", {
      where: apex,
      evidence: { line: 0, snippet: dmarc.records[0].slice(0, 200), reason: "السياسة p=none: السجل بيستقبل التقارير بس مابيمنعش انتحال النطاق." }
    });
    if (made) issues.push(made);
  }

  if (dkim.checked && !dkim.found.length) {
    const made = rule("email", "url-dkim-undetermined", {
      where: apex,
      evidence: { line: 0, snippet: "سيلكتورات اتجربت: " + dkim.selectors.join("، "), reason: "مفيش سيلكتور DKIM شائع معلن. ده ممكن يكون طبيعي لو بتستخدم سيلكتور خاص، فالبند للمراجعة." }
    });
    if (made) issues.push(made);
  }

  /* السيرفر */
  info.server = domain.server;

  /* HTTP: security.txt وrobots والصفحة 404 وأثر الأخطاء */
  if (http) {
    info.http = {};

    if (http.securityTxt && http.securityTxt.found) {
      info.http.securityTxt = http.securityTxt;
      if (!http.securityTxt.contact) {
        const made = rule("http", "url-securitytxt-no-contact", {
          where: http.securityTxt.url,
          evidence: { line: 0, snippet: http.securityTxt.body.slice(0, 200), reason: "الملف موجود بس مفيهوش سطر Contact." }
        });
        if (made) issues.push(made);
      }
    } else if (http.securityTxt) {
      const made = rule("http", "url-securitytxt-missing", {
        where: "/.well-known/security.txt",
        evidence: { line: 0, snippet: "/.well-known/security.txt: " + (http.securityTxt.status || "مفيش رد"), reason: "المسارين (/.well-known/security.txt و/security.txt) اترجعوا من غير ملف صالح (RFC 9116)." }
      });
      if (made) issues.push(made);
    }

    if (http.robots) {
      info.http.robots = { present: http.robots.present, sensitive: http.robots.sensitive, sitemaps: http.robots.sitemaps, count: http.robots.disallow.length };
      if (http.robots.present && http.robots.sensitive.length) {
        const made = rule("http", "url-robots-discloses", {
          where: "/robots.txt",
          problem: "robots.txt بيكشف مسارات حساسة: " + http.robots.sensitive.slice(0, 4).join("، "),
          evidence: { line: 0, snippet: http.robots.sensitive.slice(0, 4).map(function (p) { return "Disallow: " + p; }).join("\n"), reason: "المسارات دي مكتوبة في ملف عام، وأي حد يقراه يعرفها. الإخفاء مش حماية، بس ده بيدل حد على أماكن يجرّبها." }
        });
        if (made) issues.push(made);
      }
    }

    if (http.notFound) {
      info.http.notFound = http.notFound;
      const probePath = (function () {
        try { return new URL(http.notFound.url).pathname; } catch (e) { return "(مسار عشوائي)"; }
      })();
      if (http.notFound.soft && http.notFound.sameAsHome) {
        /* SPA بيرجع index لكل مسار: مفيش إنذار، بس بنقول للمراجعة. */
        if (http.notFound.looksLikeSpa) {
          const made = rule("http", "url-notfound-soft", {
            where: http.notFound.url,
            evidence: { line: 0, snippet: "GET " + probePath + " ← " + http.notFound.status, reason: "أي مسار بيرجع 200 بنفس محتوى الصفحة الرئيسية. لو الموقع SPA (React/Vue/Svelte) ده طبيعي، ولو لأ فصفحة 404 مش شغالة." }
          });
          if (made) issues.push(made);
        }
      } else if (!http.notFound.soft && http.notFound.generic) {
        const made = rule("http", "url-notfound-generic", {
          where: http.notFound.url,
          problem: "صفحة 404 مش مخصصة (رد افتراضي من السيرفر)",
          evidence: { line: 0, snippet: "GET " + probePath + " ← " + http.notFound.status + " · " + http.notFound.bytes + " بايت", reason: "رد 404 جاي من السيرفر نفسه من غير صفحة الموقع، فالمستخدم بيشوف صفحة الخطأ الافتراضية." }
        });
        if (made) issues.push(made);
      }
    }

    (http.traces || []).forEach(function (t, i) {
      const made = rule("http", "url-stack-trace", {
        where: t.where || http.pageUrl,
        problem: "أثر خطأ مكشوف في رد عام: " + t.label,
        confidence: t.confidence,
        evidence: { line: 0, snippet: t.snippet, reason: "النمط ده ظهر في نص الرد العام اللي رجع من السيرفر (بدون أي محاولة استغلال)." }
      });
      if (made) {
        made.id = made.id + "|" + t.id + "|" + i;
        issues.push(made);
      }
    });
  }

  /* أي حقل مش مقروء بيتسجل هنا: الحقول دي للعرض «مش قادر أتحقق»، مش إنذارات. */
  if (!domain.dns.a.length && !domain.dns.aaaa.length) {
    info.unknown.push({ what: "سجلات DNS", reason: "مفيش A أو AAAA، ومحتمل إن الاستعلام فشل أو النطاق مش متحل" });
  }

  return { issues, info };
}


module.exports = {
  spfOf, dmarcOf, parseSecurityTxt, parseRobots, findTraces, analyzeDomain,
  TRACE_PATTERNS, ruleOf
};
