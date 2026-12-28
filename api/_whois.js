// فاحص — بيانات تسجيل النطاق: RDAP الرسمي (HTTPS) أولًا، ولو مش متاح WHOIS على
// المنفذ 43 كبديل. الملف ده بيقرا ردود بس: مفيش أي بيانات بتتبعت للسيرفر غير
// اسم النطاق.

"use strict";

const net = require("net");

const MAX_BYTES = 60000;

function nz(s) { return String(s == null ? "" : s); }

/* ------------------------------- WHOIS ------------------------------- */

function rdapEvent(events, action) {
  const list = Array.isArray(events) ? events : [];
  for (const ev of list) {
    if (nz(ev.eventAction).toLowerCase() === action && ev.eventDate) return nz(ev.eventDate);
  }
  return "";
}

function vcardFn(entity) {
  const v = entity && Array.isArray(entity.vcardArray) ? entity.vcardArray[1] : null;
  if (!Array.isArray(v)) return "";
  for (const row of v) {
    if (Array.isArray(row) && row[0] === "fn" && row[3]) return nz(row[3]);
  }
  return "";
}

function parseRdap(json, domain) {
  const out = {
    ok: true, source: "RDAP", registrar: "", created: "", expires: "", updated: "",
    status: [], nameservers: [], ageDays: null, ageText: "", domain: domain
  };
  if (!json || typeof json !== "object") return { ok: false, source: "RDAP", error: "الرد مش مقروء" };

  const entities = Array.isArray(json.entities) ? json.entities : [];
  for (const e of entities) {
    const roles = Array.isArray(e.roles) ? e.roles : [];
    if (roles.indexOf("registrar") !== -1) {
      out.registrar = vcardFn(e) || nz(e.handle);
      break;
    }
  }
  out.created = rdapEvent(json.events, "registration");
  out.expires = rdapEvent(json.events, "expiration");
  out.updated = rdapEvent(json.events, "last changed");
  out.status = (Array.isArray(json.status) ? json.status : []).slice(0, 4).map(nz);
  out.nameservers = (Array.isArray(json.nameservers) ? json.nameservers : [])
    .map(function (n) { return nz(n && n.ldhName).toLowerCase().replace(/\.$/, ""); }).filter(Boolean).slice(0, 6);

  const created = Date.parse(out.created);
  if (isFinite(created)) {
    out.ageDays = Math.floor((Date.now() - created) / 86400000);
    const years = Math.floor(out.ageDays / 365);
    const restDays = out.ageDays % 365;
    out.ageText = years >= 1 ? (years + " سنة" + (restDays ? " و" + restDays + " يوم" : "")) : (out.ageDays + " يوم");
  }
  return out;
}

/* WHOIS على المنفذ 43: اتصال واحد لكل سيرفر، بيتقفل بعد القراءة. */
function whoisQuery(server, query, ms) {
  return new Promise(function (resolve) {
    let done = false, buf = "";
    const socket = net.connect({ host: server, port: 43, timeout: ms || 6000 });
    function finish(value) {
      if (done) return;
      done = true;
      try { socket.destroy(); } catch (e) { /* المقبس اتقفل خلاص */ }
      resolve(value);
    }
    socket.setEncoding("utf8");
    socket.on("connect", function () { socket.write(query + "\r\n"); });
    socket.on("data", function (chunk) {
      buf += chunk;
      if (buf.length > MAX_BYTES) finish(buf);
    });
    socket.on("end", function () { finish(buf); });
    socket.on("timeout", function () { finish(""); });
    socket.on("error", function () { finish(""); });
  });
}

function parseWhois(text, domain) {
  const out = {
    ok: true, source: "WHOIS", domain: domain, registrar: "", created: "", expires: "", updated: "",
    status: [], nameservers: [], ageDays: null, ageText: ""
  };
  const t = nz(text);
  if (!t.trim()) return { ok: false, source: "WHOIS", error: "رد فاضي" };

  function grab(names) {
    for (const n of names) {
      const re = new RegExp("^\\s*" + n + "\\s*:\\s*(.+)$", "im");
      const m = re.exec(t);
      if (m && m[1].trim()) return m[1].trim();
    }
    return "";
  }
  out.registrar = grab(["Registrar", "Registrar Name", "Sponsoring Registrar", "registrar"]);
  out.created = grab(["Creation Date", "Created On", "Created Date", "created", "Registration Time"]);
  out.expires = grab(["Registry Expiry Date", "Registrar Registration Expiration Date", "Expiration Date", "Expiry Date", "paid-till", "expires"]);
  out.updated = grab(["Updated Date", "Last Updated On", "last-modified", "changed"]);
  const statuses = [];
  const stRe = /^\s*(?:Domain Status|status)\s*:\s*(.+)$/gim;
  let m;
  while ((m = stRe.exec(t)) && statuses.length < 4) statuses.push(m[1].trim());
  out.status = statuses;
  const nsRe = /^\s*(?:Name Server|nserver|nameserver)\s*:\s*(\S+)/gim;
  const ns = [];
  while ((m = nsRe.exec(t)) && ns.length < 6) ns.push(m[1].toLowerCase().replace(/\.$/, ""));
  out.nameservers = ns;

  const created = Date.parse(out.created);
  if (isFinite(created)) {
    out.ageDays = Math.floor((Date.now() - created) / 86400000);
    const years = Math.floor(out.ageDays / 365);
    out.ageText = years >= 1 ? (years + " سنة") : (out.ageDays + " يوم");
  }
  if (!out.registrar && !out.created && !out.expires) return { ok: false, source: "WHOIS", error: "الرد مش فيه بيانات مسجل مفهومة" };
  return out;
}

async function whoisLookup(domain, ms) {
  /* RDAP الأول: HTTPS ورد منظم. */
  const endpoints = ["https://rdap.org/domain/" + encodeURIComponent(domain)];
  if (/\.(com|net)$/i.test(domain)) endpoints.push("https://rdap.verisign.com/" + (/(\.net)$/i.test(domain) ? "net" : "com") + "/v1/domain/" + encodeURIComponent(domain));

  for (const url of endpoints) {
    const ctrl = typeof AbortController === "function" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(function () { ctrl.abort(); }, ms || 7000) : null;
    try {
      const r = await fetch(url, { headers: { accept: "application/rdap+json, application/json" }, signal: ctrl ? ctrl.signal : undefined });
      if (!r.ok) continue;
      const j = await r.json();
      const parsed = parseRdap(j, domain);
      if (parsed.ok) return parsed;
    } catch (e) {
      /* بنجرّب المسار اللي بعده */
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /* بعد كده WHOIS على المنفذ 43 مع الإحالة من iana. */
  try {
    const iana = await whoisQuery("whois.iana.org", domain, 5000);
    const ref = /^\s*refer\s*:\s*(\S+)/im.exec(iana || "");
    const server = ref ? ref[1].trim() : "";
    if (server) {
      const raw = await whoisQuery(server, domain, 6000);
      const parsed = parseWhois(raw, domain);
      if (parsed.ok) return parsed;
    }
  } catch (e) {
    /* الفشل بيتحوّل لسطر «مش قادر أتحقق» بره */
  }

  return {
    ok: false, source: "RDAP/WHOIS",
    error: "مش قادر أتحقق من بيانات التسجيل دلوقتي (RDAP مش متاح، وWHOIS مش راد)"
  };
}

module.exports = { whoisLookup, parseRdap, parseWhois, whoisQuery, rdapEvent, vcardFn };
