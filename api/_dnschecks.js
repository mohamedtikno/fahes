// فاحص — فحص نطاق الموقع عند الطبقة الشبكية: DNS وDNSSEC وTLS وWHOIS/WHOIS-RDAP وبلد الـIP.
//
// كل حاجة هنا قراءة عامة: استعلامات DNS، استعلام DNS-over-HTTPS (لDNSSEC محتاج علم DO)،
// اتصال TLS واحد على 443 لقراءة الشهادة وبعدين بيقفل، RDAP على HTTPS، وWHOIS على 43
// كبديل لو RDAP مش متاح. مفيش فحص منافذ ومفيش أي طلب على البورت ده.
//
// parser البريد وملفات HTTP وتحليل النتائج في ملف تاني (_domainrules.js) عشان كل
// ملف يفضل مقروء.

"use strict";

const dns = require("dns").promises;
const tls = require("tls");
const net = require("net");

const { spfOf, dmarcOf } = require("./_domainrules");
const { whoisLookup } = require("./_whois");
const { tlsProbe } = require("./_tlscert");

const UA = "FahesScanner/1.0 (read-only domain check; +https://github.com)";
const MAX_BYTES = 60000;

const SEV = { high: "عالي", medium: "متوسط", low: "منخفض" };

/* ------------------------------- أدوات ------------------------------- */

function nz(s) { return String(s == null ? "" : s); }

function delay(ms) {
  return new Promise(function (resolve) { setTimeout(resolve, ms); });
}

/* أي وعد بمهلة: الفشل بيرجع null مش exception، لأن كل الفحوصات هنا اختيارية. */
async function withTimeout(promise, ms, fallback) {
  let timer = null;
  try {
    return await Promise.race([
      promise,
      new Promise(function (resolve) { timer = setTimeout(function () { resolve(fallback); }, ms); })
    ]);
  } catch (e) {
    return fallback;
  } finally {
    if (timer) clearTimeout(timer);
  }
}


/* نطاق الجذر (apex): www.x -> x. مش بديل كامل عن Public Suffix List، بس
   بيغطي الحالات الشائعة (co.uk، com.eg، com.br …) ومكتوب صريح في الحدود. */
const SECOND_LEVEL = /^(?:co|com|org|net|gov|edu|ac|or|ne|go|in|nic|sch)\.[a-z]{2}$/i;

function apexOf(host) {
  let h = nz(host).toLowerCase().replace(/\.$/, "");
  if (!h || /^\d+\.\d+\.\d+\.\d+$/.test(h) || h.indexOf(":") !== -1) return h;
  const parts = h.split(".").filter(Boolean);
  if (parts.length <= 2) return h;
  const last2 = parts.slice(-2).join(".");
  const last3 = parts.slice(-3).join(".");
  return /^[^.]+\.[a-z]{2}$/i.test(last2) && SECOND_LEVEL.test(last2)
    ? last3
    : last2;
}

function txtStrings(records) {
  /* resolveTxt بيرجع مصفوفة من مصفوفات أجزاء؛ السجل النصي = أجزاؤه ملزوقة. */
  return (records || []).map(function (chunks) {
    return Array.isArray(chunks) ? chunks.join("") : nz(chunks);
  });
}

/* -------------------------------- DNS -------------------------------- */

async function dohJson(name, type, doFlag, ms) {
  const url = "https://dns.google/resolve?name=" + encodeURIComponent(name) +
    "&type=" + encodeURIComponent(type) + (doFlag ? "&do=1" : "");
  const ctrl = typeof AbortController === "function" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(function () { ctrl.abort(); }, ms || 4000) : null;
  try {
    const r = await fetch(url, {
      headers: { accept: "application/dns-json" },
      signal: ctrl ? ctrl.signal : undefined
    });
    if (!r.ok) return null;
    return await r.json();
  } catch (e) {
    return null;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

const DNS_TYPE = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, DS: 43, DNSKEY: 48, CAA: 257 };

async function dnssecState(apex) {
  const key = await dohJson(apex, "DNSKEY", true, 5000);
  if (!key) return { status: "unknown", text: "مش قادر أتحقق (استعلام DNS-over-HTTPS مش متاح)", signed: null, validated: null };

  const answer = Array.isArray(key.Answer) ? key.Answer : [];
  const keys = answer.filter(function (a) { return a && a.type === DNS_TYPE.DNSKEY; });
  if (!keys.length) {
    return { status: "unsigned", text: "مفيش DNSSEC على النطاق (مفيش DNSKEY)", signed: false, validated: false };
  }
  if (key.AD === true) {
    return { status: "validated", text: "موقّع ومتحقق منه (AD=1)", signed: true, validated: true };
  }
  return { status: "signed_unvalidated", text: "فيه مفاتيح موقّعة بس الريسولفر مأكدش السلسلة (AD=0) — محتاجة مراجعة", signed: true, validated: false };
}

async function dnsBlock(host, apex, ms) {
  const out = {
    host: host, apex: apex,
    a: [], aaaa: [], cname: [], mx: [], txt: [], ns: [], caa: [],
    dnssec: { status: "unknown", text: "مش قادر أتحقق", signed: null, validated: null },
    errors: []
  };

  function note(kind, e) {
    const code = nz(e && e.code ? e.code : e && e.message ? e.message : "ERR");
    /* ENODATA/ENOTFOUND على نوع مش موجود مش خطأ في الأداة، ومش بنعرضه. */
    if (/ENODATA|ENOTFOUND|NODATA|ENOTIMP|EBADNAME/i.test(code)) return;
    out.errors.push({ field: kind, code: code });
  }

  const [a, aaaa, cname, mx, txt, ns, caa] = await Promise.all([
    withTimeout(dns.resolve4(host, { ttl: true }).catch(function (e) { note("A", e); return null; }), ms, null),
    withTimeout(dns.resolve6(host).catch(function (e) { note("AAAA", e); return null; }), ms, null),
    withTimeout(dns.resolveCname(host).catch(function (e) { note("CNAME", e); return null; }), ms, null),
    withTimeout(dns.resolveMx(apex).catch(function (e) { note("MX", e); return null; }), ms, null),
    withTimeout(dns.resolveTxt(apex).catch(function (e) { note("TXT", e); return null; }), ms, null),
    withTimeout(dns.resolveNs(apex).catch(function (e) { note("NS", e); return null; }), ms, null),
    withTimeout((dns.resolveCaa ? dns.resolveCaa(apex) : Promise.resolve(null)).catch(function (e) { note("CAA", e); return null; }), ms, null)
  ]);

  out.a = (a || []).map(function (r) { return r.address; }).filter(Boolean).slice(0, 8);
  out.aaaa = (aaaa || []).filter(Boolean).slice(0, 8);
  out.cname = (cname || []).filter(Boolean).slice(0, 4);
  out.mx = (mx || []).map(function (r) { return nz(r.exchange).replace(/\.$/, "") + (r.priority != null ? " (" + r.priority + ")" : ""); }).slice(0, 8);
  out.txt = txtStrings(txt).slice(0, 40);
  out.ns = (ns || []).filter(Boolean).slice(0, 8);
  out.caa = (caa || []).map(function (r) {
    return (r.critical != null ? (r.critical ? "critical " : "") : "") + nz(r.tag) + "=" + nz(r.value);
  }).slice(0, 8);

  /* CAA مش مدعومة في بعض نسخ Node: بنسأل DoH بدلها. */
  if (!out.caa.length && caa === null) {
    const viaDoh = await dohJson(apex, "CAA", false, 4000);
    if (viaDoh && Array.isArray(viaDoh.Answer)) {
      out.caa = viaDoh.Answer.filter(function (x) { return x && x.type === DNS_TYPE.CAA; })
        .map(function (x) { return nz(x.data); }).slice(0, 8);
    }
  }

  out.dnssec = await dnssecState(apex);
  return out;
}

async function dkimOf(apex, hasMail, ms) {
  if (!hasMail) {
    return { checked: false, found: [], text: "مش بيتفحص (النطاق مش معلن استقبال بريد على MX)", selectors: [] };
  }
  const results = await Promise.all(DKIM_SELECTORS.slice(0, 6).map(function (sel) {
    const name = sel + "._domainkey." + apex;
    return withTimeout(dns.resolveTxt(name).catch(function (e) {
      const code = nz(e && e.code);
      if (/ENODATA|ENOTFOUND|ENODOMAIN|ENOTIMP/i.test(code)) return [];
      return [];
    }), ms || 3000, []).then(function (recs) {
      const txts = txtStrings(recs);
      const hit = txts.filter(function (t) { return /v=DKIM1|(?:^|;)\s*k=rsa|(?:^|;)\s*p=/i.test(t); });
      return hit.length ? sel : null;
    });
  }));
  const found = results.filter(Boolean);
  return {
    checked: true,
    found: found,
    selectors: DKIM_SELECTORS.slice(0, 6),
    text: found.length
      ? "معلن في: " + found.join("، ")
      : "مفيش سيلكتور من الشائعة معلن (" + DKIM_SELECTORS.slice(0, 6).join("، ") + "). لو بتستخدم سيلكتور مختلف ده طبيعي، فالبند للمراجعة مش إنذار."
  };
}

/* ------------------------------ معلومات IP ------------------------------ */

function isPublicIp(ip) {
  const s = nz(ip);
  if (/^\d+\.\d+\.\d+\.\d+$/.test(s)) {
    const p = s.split(".").map(Number);
    if (p[0] === 10 || p[0] === 127 || p[0] === 0) return false;
    if (p[0] === 192 && p[1] === 168) return false;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return false;
    if (p[0] === 169 && p[1] === 254) return false;
    if (p[0] >= 224) return false;
    return true;
  }
  if (s.indexOf(":") !== -1) return !/^(?:fe80|fc|fd|::1|::)/i.test(s);
  return false;
}

async function ipInfo(ip, ms) {
  if (!isPublicIp(ip)) return { ok: false, error: "العنوان مش عام، فمفيش بيانات جغرافية" };
  const endpoints = [
    "https://ipwho.is/" + encodeURIComponent(ip) + "?fields=success,country,country_code,region,city,connection",
    "https://ipapi.co/" + encodeURIComponent(ip) + "/json/"
  ];
  for (const url of endpoints) {
    const ctrl = typeof AbortController === "function" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(function () { ctrl.abort(); }, ms || 4000) : null;
    try {
      const r = await fetch(url, { headers: { accept: "application/json" }, signal: ctrl ? ctrl.signal : undefined });
      if (!r.ok) continue;
      const j = await r.json();
      if (j && j.success === true && j.country) {
        return {
          ok: true, ip: ip, country: nz(j.country), countryCode: nz(j.country_code),
          city: nz(j.city), region: nz(j.region),
          asn: nz(j.connection && j.connection.asn), org: nz(j.connection && (j.connection.org || j.connection.isp)),
          source: "ipwho.is"
        };
      }
      if (j && j.country_name && !j.error) {
        return {
          ok: true, ip: ip, country: nz(j.country_name), countryCode: nz(j.country_code),
          city: nz(j.city), region: nz(j.region), asn: nz(j.asn), org: nz(j.org), source: "ipapi.co"
        };
      }
    } catch (e) {
      /* بنجرّب اللي بعده */
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
  return { ok: false, ip: ip, error: "مش قادر أتحقق من بلد العنوان دلوقتي" };
}

/* ----------------------------- تجميع النطاق ----------------------------- */

async function gatherDomain(host, opts) {
  opts = opts || {};
  const ms = opts.dnsMs || 4000;
  const apex = apexOf(host);
  const hasMail = false;

  const dnsOut = await withTimeout(dnsBlock(host, apex, ms), ms + 3000, {
    host: host, apex: apex, a: [], aaaa: [], cname: [], mx: [], txt: [], ns: [], caa: [],
    dnssec: { status: "unknown", text: "مش قادر أتحقق", signed: null, validated: null },
    errors: [{ field: "all", code: "timeout" }]
  });

  const [tlsOut, rdapOut] = await Promise.all([
    withTimeout(tlsProbe(host, opts.tlsMs || 6000), (opts.tlsMs || 6000) + 1000, { ok: false, error: "timeout" }),
    withTimeout(whoisLookup(apex, opts.rdapMs || 7000), (opts.rdapMs || 7000) + 1500, { ok: false, source: "RDAP/WHOIS", error: "مش قادر أتحقق (مهلة)" })
  ]);

  const mail = dnsOut.mx.length > 0;
  const [dmarcTxt, dkim] = await Promise.all([
    withTimeout(dns.resolveTxt("_dmarc." + apex).catch(function () { return null; }), 3000, null),
    dkimOf(apex, mail, 3000)
  ]);

  const spf = spfOf(dnsOut.txt);
  const dmarc = dmarcOf(txtStrings(dmarcTxt));

  const serverHeaders = opts.headers || {};
  const ip = dnsOut.a[0] || "";
  const geo = ip ? await withTimeout(ipInfo(ip, 4000), 5000, { ok: false, ip: ip, error: "مش قادر أتحقق (مهلة)" }) : { ok: false, error: "مفيش عنوان IPv4" };

  return {
    host: host,
    apex: apex,
    dns: dnsOut,
    tls: tlsOut,
    whois: rdapOut,
    email: { spf: spf, dmarc: dmarc, dkim: dkim, hasMail: mail },
    server: {
      server: nz(serverHeaders.server),
      poweredBy: nz(serverHeaders["x-powered-by"]),
      via: nz(serverHeaders.via),
      ip: ip,
      geoOk: !!geo.ok,
      country: geo.ok ? geo.country : "",
      countryCode: geo.ok ? geo.countryCode : "",
      city: geo.ok ? geo.city : "",
      asn: geo.ok ? geo.asn : "",
      org: geo.ok ? geo.org : "",
      geoError: geo.ok ? null : nz(geo.error || "")
    }
  };
}

module.exports = {
  gatherDomain, apexOf, isPublicIp, ipInfo, txtStrings, withTimeout,
  dnsBlock, dnssecState, dohJson, dkimOf
};
