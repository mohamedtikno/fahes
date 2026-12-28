// فاحص — تحليل صفحة الويب على نفس rules.json (هيدرز، كوكيز، ملفات، فورمز، تقنيات)
const RULES = require("../rules.json");
const U = RULES.urlRules || {};

const SEV = { high: "عالي", medium: "متوسط", low: "منخفض" };
const LOW = (s, n) => String(s || "").toLowerCase().slice(0, n || 300);

function issue(rule, extra) {
  const merged = Object.assign({
    id: rule.id,
    rule: rule.id,
    source: "url",
    severity: SEV[rule.severity] || "متوسط",
    category: rule.category || "security",
    problem: rule.problem,
    why: rule.why,
    fix: rule.fix,
    owasp: rule.owasp || "",
    asvs: rule.asvs || ""
  }, extra || {});
  if (!merged.confidence) {
    merged.confidence = rule.confidence || "confirmed";
    merged.confidenceLabel = merged.confidence === "review" ? "مراجعة" : merged.confidence === "likely" ? "مرجّح" : "مؤكد";
  }
  if (!merged.evidence) {
    merged.evidence = {
      line: 0,
      snippet: LOW(merged.where || "", 200),
      reason: rule.evidenceText || "الفحص ده مبني على رد السيرفر أو محتوى الصفحة زي ما وصل."
    };
  }
  return merged;
}

/* ------------------------------- الهيدرز ------------------------------- */

function headerIssues(headers, isHttps) {
  const out = [];
  (U.headers || []).forEach((rule) => {
    const name = LOW(rule.header);
    const val = headers[name];
    const present = typeof val === "string" && val.trim() !== "";

    if (rule.presentIsProblem) {
      if (present) {
        out.push(issue(rule, { id: rule.id, problem: rule.problem + " (" + val.slice(0, 40) + ")" }));
      }
      return;
    }

    if (rule.requireHttps && !isHttps) return;

    if (!present) {
      out.push(issue(rule, { id: rule.id }));
      return;
    }

    (rule.checks || []).forEach((c) => {
      if (c.kind === "maxAgeAtLeast") {
        const m = /max-age\s*=\s*(\d+)/i.exec(val);
        if (!m || parseInt(m[1], 10) < c.value) {
          out.push(issue(rule, { id: rule.id + ":maxage", severity: SEV[c.severity] || "منخفض", problem: c.problem + (m ? " (" + m[1] + " ثانية)" : ""), why: c.why, fix: c.fix }));
        }
      } else if (c.kind === "equals") {
        const first = val.split(";")[0].trim().toLowerCase();
        if (first !== LOW(c.value)) {
          out.push(issue(rule, { id: rule.id + ":value", severity: SEV[c.severity] || "منخفض", problem: c.problem, why: c.why, fix: c.fix }));
        }
      } else if (c.kind === "missingDirective") {
        const re = new RegExp("(^|[;\\s])" + c.value + "\\s", "i");
        if (!re.test(" " + val + " ")) {
          out.push(issue(rule, { id: rule.id + ":" + LOW(c.value, 30), severity: SEV[c.severity] || "منخفض", problem: c.problem, why: c.why, fix: c.fix }));
        }
      }
    });

    (rule.weak || []).forEach((w, idx) => {
      const re = new RegExp(w.pattern, "i");
      if (!re.test(val)) return;
      out.push(issue(rule, {
        id: rule.id + ":weak" + idx,
        severity: SEV[w.severity] || "منخفض",
        problem: w.problem,
        why: w.why,
        fix: w.fix
      }));
    });
  });
  return out;
}

/* ------------------------------- الكوكيز ------------------------------- */

function parseCookie(raw) {
  const parts = String(raw || "").split(";");
  const first = parts.shift() || "";
  const eq = first.indexOf("=");
  const name = (eq === -1 ? first : first.slice(0, eq)).trim();
  const attrs = {};
  parts.forEach((p) => {
    const i = p.indexOf("=");
    const k = (i === -1 ? p : p.slice(0, i)).trim().toLowerCase();
    const v = i === -1 ? "" : p.slice(i + 1).trim();
    if (k) attrs[k] = v || true;
  });
  return { name, value: eq === -1 ? "" : first.slice(eq + 1), attrs, raw: String(raw || "") };
}

function cookieIssues(setCookies) {
  const out = [];
  const cookies = (setCookies || []).filter(Boolean).map(parseCookie);
  cookies.forEach((c) => {
    (U.cookies || []).forEach((rule) => {
      if (rule.check === "missingAttribute") {
        if (c.attrs[LOW(rule.attribute)] == null) {
          out.push(issue(rule, { id: rule.id + "|" + c.name, problem: rule.problem + " (" + c.name + ")" }));
        }
      } else if (rule.check === "noneWithoutSecure") {
        const ss = c.attrs["samesite"];
        if (String(ss).toLowerCase() === "none" && c.attrs["secure"] == null) {
          out.push(issue(rule, { id: rule.id + "|" + c.name, problem: rule.problem + " (" + c.name + ")" }));
        }
      } else if (rule.check === "tooLarge") {
        if (c.raw.length > 4096) {
          out.push(issue(rule, { id: rule.id + "|" + c.name, problem: rule.problem + " (" + c.name + ")" }));
        }
      }
    });
  });
  return out;
}

/* ------------------------ الملفات الحساسة والخرايط ------------------------ */

function pathIssues(probes) {
  const out = [];
  (probes || []).forEach((p) => {
    if (!p || p.status !== 200) return;
    const text = String(p.body || "");
    let hit = false;
    try {
      hit = new RegExp(p.rule.marker, "im").test(text);
    } catch (e) {
      hit = false;
    }
    if (!hit && p.rule.marker == null) hit = true;
    if (!hit) return;
    out.push(issue(p.rule, { id: p.rule.id, rule: p.rule.id }));
  });
  return out;
}

function mapIssues(probes) {
  const sm = U.sourceMaps || {};
  if (!sm.enabled) return [];
  const out = [];
  (probes || []).forEach((p) => {
    if (!p || p.status !== 200) return;
    const body = String(p.body || "");
    if (/"mappings"\s*:/.test(body) || /"version"\s*:\s*3/.test(body) && /"sources"\s*:/.test(body)) {
      out.push({
        id: (sm.id || "sourcemap") + "|" + p.url,
        rule: sm.id || "sourcemap",
        source: "url",
        severity: SEV[sm.severity] || "متوسط",
        category: "security",
        problem: (sm.problem || "source map منشور") + ": " + p.url.replace(/^https?:\/\/[^/]+/, ""),
        why: sm.why,
        fix: sm.fix,
        owasp: sm.owasp || "",
        asvs: sm.asvs || ""
      });
    }
  });
  return out;
}

/* -------------------------------- الفورمز -------------------------------- */

function formsOf(html) {
  const out = [];
  const re = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let m;
  while ((m = re.exec(html)) && out.length < 40) {
    out.push({ attrs: m[1] || "", inner: m[2] || "", raw: m[0] });
  }
  return out;
}

function attrOf(attrs, name) {
  const re = new RegExp("\\b" + name + "\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))", "i");
  const m = re.exec(" " + attrs);
  return m ? (m[1] || m[2] || m[3] || "") : "";
}

function formIssues(html) {
  const out = [];
  const forms = formsOf(html);
  const ruleById = {};
  (U.forms || []).forEach((r) => { ruleById[r.check] = r; });

  forms.forEach((f, idx) => {
    const method = LOW(attrOf(f.attrs, "method") || "get") || "get";
    const action = attrOf(f.attrs, "action");

    if (ruleById.postWithoutToken && method === "post") {
      const hasToken = /<input[^>]*name\s*=\s*["']?[^"'>]*(?:csrf|token|authenticity)/i.test(f.inner) ||
        /name\s*=\s*["']?_token/i.test(f.inner);
      // فورم بحث أو فلتر من غير حقول حساسة مش هدف CSRF الكلاسيكي، فمانزعّجش بيه
      const sensitive = /type\s*=\s*["']?password/i.test(f.inner) ||
        /name\s*=\s*["']?[^"'>]*(?:email|user|login|pass|account|card|address)/i.test(f.inner) ||
        /(?:login|signin|signup|register|checkout|account|profile|admin)/i.test(action + " " + f.attrs);
      if (!hasToken && sensitive) {
        out.push(issue(ruleById.postWithoutToken, {
          id: ruleById.postWithoutToken.id + "#" + idx,
          problem: ruleById.postWithoutToken.problem + (action ? " (action: " + action.slice(0, 60) + ")" : "")
        }));
      }
    }

    if (ruleById.passwordInGet && method === "get" && /type\s*=\s*["']?password/i.test(f.inner)) {
      out.push(issue(ruleById.passwordInGet, { id: ruleById.passwordInGet.id + "#" + idx }));
    }

    if (ruleById.actionHttp && /^http:\/\//i.test(action)) {
      out.push(issue(ruleById.actionHttp, { id: ruleById.actionHttp.id + "#" + idx, problem: ruleById.actionHttp.problem + ": " + action.slice(0, 80) }));
    }

    if (ruleById.passwordNoAutocomplete) {
      const pw = /<input\b[^>]*type\s*=\s*["']?password[^>]*>/gi;
      let pm;
      while ((pm = pw.exec(f.inner))) {
        const ac = attrOf(pm[0], "autocomplete");
        if (!ac || LOW(ac) === "off") {
          out.push(issue(ruleById.passwordNoAutocomplete, { id: ruleById.passwordNoAutocomplete.id + "#" + idx }));
          break;
        }
      }
    }
  });

  if (ruleById.targetBlankNoOpener) {
    const re = /<a\b([^>]*target\s*=\s*["']?_blank[^>]*)>/gi;
    let m;
    while ((m = re.exec(html))) {
      if (!/rel\s*=\s*["'][^"']*noopener/i.test(m[1])) {
        out.push(issue(ruleById.targetBlankNoOpener, { id: ruleById.targetBlankNoOpener.id + "#first" }));
        break;
      }
    }
  }

  return out;
}

/* ------------------------------ النقل والتقنية ------------------------------ */

function transportIssues(ctx) {
  const out = [];
  const ruleById = {};
  (U.transport || []).forEach((r) => { ruleById[r.check] = r; });

  const pageUrl = String(ctx.pageUrl || "");
  const finalUrl = String(ctx.finalUrl || "");
  const html = String(ctx.html || "");
  const isHttps = /^https:/i.test(finalUrl);

  if (ruleById.schemeHttp && /^http:/i.test(finalUrl || pageUrl)) {
    out.push(issue(ruleById.schemeHttp, { id: ruleById.schemeHttp.id }));
  }

  if (ruleById.noHttpsRedirect && ctx.httpProbe) {
    const p = ctx.httpProbe;
    const ok = p.status >= 300 && p.status < 400 && /^https:/i.test(String(p.location || ""));
    if (!ok) out.push(issue(ruleById.noHttpsRedirect, { id: ruleById.noHttpsRedirect.id, problem: ruleById.noHttpsRedirect.problem + (p.status ? " (HTTP " + p.status + ")" : "") }));
  }

  if (ruleById.mixedContent && isHttps) {
    const re = /(?:src|href)\s*=\s*["'](http:\/\/[^"']+)["']/gi;
    const seen = {};
    let m;
    while ((m = re.exec(html))) {
      const host = m[1].replace(/^http:\/\//i, "").split("/")[0].toLowerCase();
      if (/^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])/.test(host)) continue;
      if (seen[host]) continue;
      seen[host] = true;
      out.push(issue(ruleById.mixedContent, {
        id: ruleById.mixedContent.id + "|" + host,
        problem: ruleById.mixedContent.problem + ": " + host
      }));
    }
  }

  return out;
}

function techOf(ctx) {
  const headers = ctx.headers || {};
  const body = String(ctx.body || "").slice(0, 300000);
  const cookieNames = (ctx.setCookies || []).map((c) => LOW(String(c).split("=")[0]));
  const found = [];

  (U.tech || []).forEach((t) => {
    try {
      if (t.test === "header") {
        const v = String(headers[LOW(t.header)] || "");
        if (v && new RegExp(t.pattern, "i").test(v) && found.indexOf(t.name) === -1) found.push(t.name);
      } else if (t.test === "body") {
        if (new RegExp(t.pattern, "i").test(body) && found.indexOf(t.name) === -1) found.push(t.name);
      } else if (t.test === "cookie") {
        if (cookieNames.some((n) => n.indexOf(t.pattern.toLowerCase()) !== -1) && found.indexOf(t.name) === -1) found.push(t.name);
      }
    } catch (e) { /* تجاهل بصمة مكسورة */ }
  });

  return found;
}

function analyzeAll(ctx) {
  const headers = ctx.headers || {};
  const isHttps = /^https:/i.test(String(ctx.finalUrl || ctx.pageUrl || ""));
  const issues = []
    .concat(headerIssues(headers, isHttps))
    .concat(cookieIssues(ctx.setCookies))
    .concat(pathIssues(ctx.pathProbes))
    .concat(mapIssues(ctx.mapProbes))
    .concat(formIssues(String(ctx.body || "")))
    .concat(transportIssues(ctx));

  const order = { "عالي": 0, "متوسط": 1, "منخفض": 2 };
  issues.sort((a, b) => (order[a.severity] == null ? 9 : order[a.severity]) - (order[b.severity] == null ? 9 : order[b.severity]));

  return { issues, tech: techOf(ctx) };
}

module.exports = { analyzeAll, headerIssues, cookieIssues, pathIssues, formIssues, transportIssues, techOf, mapIssues, parseCookie, issue };
