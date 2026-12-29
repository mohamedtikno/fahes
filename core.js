/* فاحص — core.js
   محرّك الفحص كله. كل القواعد بتتقرا من rules.json (ملف واحد)،
   والمحرك ده مش بيعرف أي قاعدة بالاسم. فيه كمان: تطبيق الإصلاح،
   التحقق التلقائي بعده، الفرق بين النسختين، zip من غير مكتبات، والتقرير. */
(function (root, factory) {
  var api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.FahesCore = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  var RULES = null;
  var SEV_HIGH = "عالي", SEV_MED = "متوسط", SEV_LOW = "منخفض";
  var SEV_RANK = { "عالي": 0, "متوسط": 1, "منخفض": 2 };
  var STATUS_LABEL = {
    open: "مفتوحة",
    fix_ready: "مقترح إصلاح جاهز",
    fixed_verified: "مقفولة ومتأكد منها",
    fixed_unverified: "اتعدلت بس محتاجة مراجعة"
  };
  var SEV_KEY = { "عالي": "high", "متوسط": "medium", "منخفض": "low" };

  /* ------------------------------- أدوات ------------------------------- */

  function nz(s) { return String(s == null ? "" : s); }
  function splitLines(s) { return nz(s).replace(/\r\n?/g, "\n").split("\n"); }

  function lineAt(content, n) {
    var lines = splitLines(content);
    n = parseInt(n, 10);
    if (!isFinite(n) || n < 1 || n > lines.length) return "";
    return lines[n - 1];
  }

  function normalizeSeverity(v, fallback) {
    var s = nz(v).trim().toLowerCase();
    if (/عالي|عالى|high|critical|crit|خطير|مرتفع|حرج|severe/.test(s)) return SEV_HIGH;
    if (/متوسط|medium|moderate|med|warning/.test(s)) return SEV_MED;
    if (/منخفض|low|minor|info|بسيط|ضعيف/.test(s)) return SEV_LOW;
    return fallback || SEV_MED;
  }

  function normalizeCategory(v) {
    var s = nz(v).trim().toLowerCase();
    return /أمان|امان|security|sec|vuln|ثغرة/.test(s) ? "security" : "quality";
  }

  /* قوالب الأسرار المعروفة بس — المقارنة على القيمة كلها مش على "فيها كلمة".
     قبل كده أي قيمة فيها secret/password/token كانت بتتفوت، فكلمة مرور حقيقية
     زي MySecretPass123 كانت بتعدّي من غير إنذار. */
  var PLACEHOLDER_WORDS = {
    yourtokenhere: 1, yourpasswordhere: 1, yourapikeyhere: 1, yoursecrethere: 1, yourkeyhere: 1,
    yourtoken: 1, yourpassword: 1, yourapikey: 1, yoursecret: 1, yourkey: 1, yourvalue: 1,
    yourtokenvalue: 1, yourpasswordvalue: 1, yourapisecret: 1,
    changeme: 1, changeit: 1, changethis: 1, placeholder: 1, placeholdervalue: 1,
    replaceme: 1, insertyourkeyhere: 1, addyourkeyhere: 1, putyourkeyhere: 1,
    example: 1, sample: 1, dummy: 1, todo: 1, fixme: 1, none: 1, null: 1, undefined: 1,
    password: 1, passwd: 1, pwd: 1, secret: 1, token: 1, apikey: 1, key: 1, secretvalue: 1
  };

  function isPlaceholder(v) {
    var s = nz(v).trim();
    if (!s) return true;                                                  /* قيمة فاضية */
    if (/^(?:<[^<>]*>|\[[^\[\]]*\]|\{[^{}]*\})$/.test(s)) return true;    /* <YOUR_TOKEN_HERE> */
    if (/^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv)\b/.test(s)) return true;
    /* Dart/Flutter: قراءة القيمة من البيئة مش سر مكتوب في الكود */
    if (/^(?:const\s+)?String\.fromEnvironment\b|^(?:Platform|platform)\.environment\b/.test(s)) return true;
    if (/^(?:env|process|window)\s*[[.]/.test(s)) return true;             /* env.X / env['X'] */
    if (/^(?:\$\{[^}]*\}|\{\{[^{}]*\}\}|%[A-Za-z_][A-Za-z0-9_]*%|\$[A-Za-z_][A-Za-z0-9_]*)$/.test(s)) return true;
    if (/^YOUR_[A-Za-z0-9_]+$/.test(s)) return true;                       /* YOUR_TOKEN_HERE */
    var compact = s.replace(/[\s_\-.]/g, "").toLowerCase();
    if (PLACEHOLDER_WORDS[compact]) return true;
    if (/^(?:x{3,}|\*{3,}|\.{3,}|_{3,}|-{3,}|0{6,})$/i.test(s)) return true;
    return false;
  }

  /* قيمة شكلها سر حقيقي: طول معقول + تنوّع حروف/أرقام، مش جملة ومش كلمة عادية. */
  function looksRandomValue(v) {
    var s = nz(v).trim();
    if (!s || /\s/.test(s)) return false;
    if (/^\d+$/.test(s)) return s.length >= 12;
    var digit = /\d/.test(s), upper = /[A-Z]/.test(s), lower = /[a-z]/.test(s), sym = /[^A-Za-z0-9]/.test(s);
    var classes = (digit ? 1 : 0) + (upper ? 1 : 0) + (lower ? 1 : 0) + (sym ? 1 : 0);
    if (s.length >= 10 && digit && (upper || lower)) return true;
    if (s.length >= 16 && classes >= 2) return true;
    if (s.length >= 20 && classes >= 1) return true;
    return false;
  }

  function maskSecret(v) {
    var s = nz(v);
    if (s.length <= 6) return "***";
    return s.slice(0, 3) + "…" + "***";
  }

  function looksLikeCode(t) {
    var s = nz(t);
    if (!s.trim()) return false;
    if (/\n/.test(s)) return true;
    return /[;{}()=<>]|\b(?:const|let|var|function|return|if|for|class|def|import|from|try|catch|echo|print)\b/.test(s);
  }

  function uid(prefix) {
    return (prefix || "i") + Math.random().toString(36).slice(2, 9) + Date.now().toString(36).slice(-3);
  }

  function isMinified(content, lines) {
    if (!lines.length) return false;
    var max = 0, sum = 0;
    for (var i = 0; i < lines.length; i++) {
      sum += lines[i].length;
      if (lines[i].length > max) max = lines[i].length;
    }
    return max > 3000 || (lines.length < 25 && content.length > 8000 && sum / lines.length > 500);
  }

  var COMMENT = /^\s*(?:\/\/|#(?!\s*file:)|\/\*|\*|<!--|--|"""|''')/;

  /* ---------------------- مستوى الثقة في الحكم ---------------------- */
  /* مؤكد: الحكم مبني على دليل واضح في السطر نفسه.
     مرجّح: الشكل بيقول كده، بس فيه احتمال معقول.
     مراجعة: الأداة مش قادرة تحدد، فالبند بيتعرض للمراجعة مش كثغرة. */
  var CONF_LABEL = { confirmed: "مؤكد", likely: "مرجّح", review: "مراجعة" };

  function normalizeConfidence(v, fallback) {
    var s = nz(v).trim().toLowerCase();
    if (/مؤكد|مأكد|confirmed|certain|high/.test(s)) return "confirmed";
    if (/مرجّح|مرجح|likely|probable|medium/.test(s)) return "likely";
    if (/مراجعة|review|unsure|unknown|low/.test(s)) return "review";
    return fallback || "review";
  }

  /* ==================== تحليل شكل القيمة (v1.2) ====================
     المحرك هنا بيفهم القيمة اللي داخلة الـ sink (innerHTML مثلًا):
     نص ثابت؟ متغيرات كلها مهرّبة بدالة معروفة؟ ولا فيه متغير خام؟
     وده اللي بيحوّل الإنذار لملاحظة، أو بيسيبه ثغرة بإصلاح.
     وكمان بيربط نداء الشبكة بالـ try/catch اللي حواليه. */

  function isWordCh(c) { return !!c && /[A-Za-z0-9_$]/.test(c); }

  /* نهاية نص/قالب بيبدأ عند i (s[i] هو علامة التنصيص) */
  function skipStringAt(s, i) {
    var q = s.charAt(i), j = i + 1;
    while (j < s.length) {
      var c = s.charAt(j);
      if (c === "\\") { j += 2; continue; }
      if (q === "`" && c === "$" && s.charAt(j + 1) === "{") { j = skipBalancedAt(s, j + 1); continue; }
      if (c === q) return j + 1;
      j++;
    }
    return s.length;
  }

  /* نهاية قوس بيبدأ عند i، بموازنة الأقواس والنصوص */
  function skipBalancedAt(s, i) {
    var open = s.charAt(i);
    var close = open === "{" ? "}" : (open === "(" ? ")" : "]");
    var depth = 0, j = i;
    while (j < s.length) {
      var c = s.charAt(j);
      if (c === '"' || c === "'" || c === "`") { j = skipStringAt(s, j); continue; }
      if (c === "/" && s.charAt(j + 1) === "/") { var nl = s.indexOf("\n", j); j = nl === -1 ? s.length : nl; continue; }
      if (c === "/" && s.charAt(j + 1) === "*") { var e = s.indexOf("*/", j + 2); j = e === -1 ? s.length : e + 2; continue; }
      if (c === open) depth++;
      else if (c === close) { depth--; if (depth === 0) return j + 1; }
      j++;
    }
    return s.length;
  }

  function matchingParenIndex(s, i) {
    if (s.charAt(i) !== "(") return -1;
    return skipBalancedAt(s, i) - 1;
  }

  function isRegexStart(s, i) {
    var j = i - 1;
    while (j >= 0 && /[ \t]/.test(s.charAt(j))) j--;
    if (j < 0) return true;
    return "(,=:[!&|?{};+-*%~^<>".indexOf(s.charAt(j)) !== -1;
  }

  function skipRegexAt(s, i) {
    var j = i + 1, cls = false;
    while (j < s.length) {
      var c = s.charAt(j);
      if (c === "\\") { j += 2; continue; }
      if (c === "[") { cls = true; j++; continue; }
      if (c === "]") { cls = false; j++; continue; }
      if (c === "/" && !cls) return j + 1;
      if (c === "\n") return i + 1;
      j++;
    }
    return s.length;
  }

  function lastMeaningful(s, from, to) {
    for (var i = to - 1; i >= from; i--) if (!/\s/.test(s.charAt(i))) return s.charAt(i);
    return "";
  }

  /* نهاية التعبير: ; على عمق صفر، أو نهاية سطر لو اللي بعده مش مكمّل */
  function expressionEnd(s, start) {
    var i = start, depth = 0;
    while (i < s.length) {
      var c = s.charAt(i);
      if (c === '"' || c === "'" || c === "`") { i = skipStringAt(s, i); continue; }
      if (c === "/" && s.charAt(i + 1) === "/") { var nl = s.indexOf("\n", i); i = nl === -1 ? s.length : nl; continue; }
      if (c === "/" && s.charAt(i + 1) === "*") { var e = s.indexOf("*/", i + 2); i = e === -1 ? s.length : e + 2; continue; }
      if (c === "/" && isRegexStart(s, i)) { i = skipRegexAt(s, i); continue; }
      if (c === "(" || c === "[" || c === "{") { depth++; i++; continue; }
      if (c === ")" || c === "]" || c === "}") { if (depth === 0) return i; depth--; i++; continue; }
      if (c === ";" && depth === 0) return i;
      if (c === "\n" && depth === 0) {
        var j = i + 1;
        while (j < s.length && (s.charAt(j) === " " || s.charAt(j) === "\t")) j++;
        var nxt = s.charAt(j);
        var prev = lastMeaningful(s, start, i);
        if (/[.+,?&|:)\]}]/.test(nxt) || /[+\-*/%&|^?:,=\[(.]/.test(prev)) { i++; continue; }
        return i;
      }
      i++;
    }
    return s.length;
  }

  function splitTop(expr, op) {
    var out = [], depth = 0, last = 0, i = 0;
    while (i < expr.length) {
      var c = expr.charAt(i);
      if (c === '"' || c === "'" || c === "`") { i = skipStringAt(expr, i); continue; }
      if (c === "/" && expr.charAt(i + 1) === "/") { var nl = expr.indexOf("\n", i); i = nl === -1 ? expr.length : nl; continue; }
      if (c === "/" && expr.charAt(i + 1) === "*") { var e = expr.indexOf("*/", i + 2); i = e === -1 ? expr.length : e + 2; continue; }
      if (c === "/" && isRegexStart(expr, i)) { i = skipRegexAt(expr, i); continue; }
      if (c === "(" || c === "[" || c === "{") { depth++; i++; continue; }
      if (c === ")" || c === "]" || c === "}") { depth--; i++; continue; }
      if (depth === 0 && c === op) { out.push(expr.slice(last, i)); last = i + 1; }
      i++;
    }
    out.push(expr.slice(last));
    return out;
  }

  function templateExprs(tpl) {
    var out = [], i = 1;
    while (i < tpl.length) {
      var c = tpl.charAt(i);
      if (c === "\\") { i += 2; continue; }
      if (c === "`") break;
      if (c === "$" && tpl.charAt(i + 1) === "{") {
        var end = skipBalancedAt(tpl, i + 1);
        out.push(tpl.slice(i + 2, end - 1));
        i = end;
        continue;
      }
      i++;
    }
    return out;
  }

  /* الدوال المعروفة اللي بتهرّب HTML. esc/escapeHtml المحلية بتتضاف
     لو تعريفها في نفس الملف بيستبدل & و <. */
  var SANITIZERS = {
    "DOMPurify.sanitize": 1, "_.escape": 1, "he.encode": 1, "he.escape": 1, "validator.escape": 1,
    sanitize: 1, sanitizeHtml: 1, sanitizeHTML: 1, sanitizeText: 1, "sanitizer.sanitize": 1,
    escapeHtml: 1, escapeHTML: 1, escape_html: 1, htmlEscape: 1, encodeHTML: 1, encodeHtml: 1,
    escapeText: 1, filterXSS: 1, purify: 1, esc: 1
  };

  function detectLocalEscapers(content) {
    var found = {};
    var re = /function\s+([A-Za-z_$][\w$]*)\s*\(|(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\b|function\b|\()/g;
    var m;
    while ((m = re.exec(content))) {
      var name = m[1] || m[2];
      if (!name || found[name]) continue;
      var from = m.index + m[0].length;
      var brace = content.indexOf("{", from);
      var body = (brace !== -1 && brace - from < 120)
        ? content.slice(brace, skipBalancedAt(content, brace))
        : content.slice(from, from + 300);
      if (body.length > 2400) body = body.slice(0, 2400);
      if (/\.replace\s*\(/.test(body) && /&lt;|&#0*60;|&#x0*3c;/i.test(body) && /&amp;|&#0*38;|&#x0*26;/i.test(body)) found[name] = 1;
    }
    return found;
  }

  var CALLEE_RE = /^([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\(/;

  function calleeOf(p) {
    var m = CALLEE_RE.exec(p);
    return m ? m[1].replace(/\s+/g, "") : "";
  }

  function isSanitizer(name, ctx) {
    if (!name) return false;
    if (SANITIZERS[name]) return true;
    if (ctx.escapers && ctx.escapers[name]) return true;
    var last = name.split(".").pop();
    return !!(SANITIZERS[last] || (ctx.escapers && ctx.escapers[last]));
  }

  var TAINT = /\b(?:req|request|res|resp|params|query|body|form|payload|input|user|args|argv|event|window|document|location|localStorage|sessionStorage|cookie|headers|url|search|hash|value|values|data|item|row|obj|json|options)\b\s*(?:\.|\[)|\b(?:location|localStorage|sessionStorage|document\.(?:URL|referrer|cookie|documentElement|location))\b|\.value\b|\bJSON\.parse\s*\(/;

  function shortText(s, n) {
    var t = nz(s).replace(/\s+/g, " ").trim();
    return t.length > (n || 60) ? t.slice(0, (n || 60)) + "…" : t;
  }

  function findLocalDecl(ctx, name, before) {
    if (ctx.declCache && ctx.declCache[name] !== undefined) return ctx.declCache[name];
    var re = new RegExp("(?:^|[^\\w$.])(?:var|let|const)\\s+" + name + "\\s*=(?!=)", "g");
    var best = null, m;
    while ((m = re.exec(ctx.content))) {
      if (m.index >= before) break;
      best = m;
    }
    var out = null;
    if (best) {
      var start = best.index + best[0].length;
      out = { rhs: ctx.content.slice(start, expressionEnd(ctx.content, start)), start: start };
    }
    if (ctx.declCache) ctx.declCache[name] = out;
    return out;
  }

  /* تصنيف مرجع (متغير/خاصية): مهرّب، ثابت، خام، ولا محتاج مراجعة */
  function classifyRef(ctx, name, full, depth) {
    depth = depth || 0;
    if (!/^[A-Za-z_$][\w$]*$/.test(name)) return { kind: "unknown", why: "تعبير مش قادر أقراه" };
    var decl = findLocalDecl(ctx, name, ctx.offset);
    if (!decl) {
      var dotted = /\./.test(full);
      return {
        kind: "dynamic", ref: name, confirmed: dotted,
        why: "«" + name + "» مش معرّفة في الملف، يعني جاية من برّه (باراميتر أو مصدر خارجي) ومفيش تهريب قبل الإسناد"
      };
    }
    if (depth > 2) return { kind: "review", ref: name, why: "«" + name + "» متسلسلة في أكتر من إسناد، مش قادر أتبّعها" };
    var an = analyzeExpr(ctx, decl.rhs, depth + 1);
    if (an.kind === "literal") return { kind: "literal", ref: name, why: "«" + name + "» قيمتها نص ثابت في الملف" };
    if (an.kind === "escaped") return { kind: "escaped", ref: name, why: "«" + name + "» قيمتها بتتبني بدالة تهريب في الملف" };

    /* لو القيمة اتبنت على مراحل (جمع نصوص + دوال)، بنحلل كل جزء متجمّع. */
    var audited = auditParts(ctx, decl.rhs, decl.start);
    var ak = audited.length ? combineItems(audited) : null;
    if (ak && (ak.kind === "escaped" || ak.kind === "literal")) {
      return {
        kind: ak.kind, ref: name,
        why: "«" + name + "» قيمتها بتتبني في الملف وكل أجزاها نص ثابت أو خارج من دالة تهريب"
      };
    }
    if (an.kind === "dynamic") {
      return { kind: "dynamic", ref: name, confirmed: an.confirmed, why: "«" + name + "» قيمتها بتتبني في الملف وفيها جزء خام: " + (an.why || "") };
    }
    if (TAINT.test(decl.rhs)) {
      return { kind: "dynamic", ref: name, confirmed: false, why: "«" + name + "» متعرّفة في الملف من مصدر خارجي (" + shortText(decl.rhs, 50) + ") ومش مهرّبة" };
    }
    if (ak && ak.kind === "dynamic") {
      return { kind: "dynamic", ref: name, confirmed: ak.confirmed, why: "«" + name + "» قيمتها بتتبني في الملف وفيه جزء خام: " + (ak.why || "") };
    }
    return { kind: "review", ref: name, why: "«" + name + "» بتتحسب في مكان تاني في الملف، مش قادر أتبّع قيمتها كاملة" };
  }

  function splitTernary(p) {
    var depth = 0, q = -1, i = 0;
    while (i < p.length) {
      var c = p.charAt(i);
      if (c === '"' || c === "'" || c === "`") { i = skipStringAt(p, i); continue; }
      if (c === "(" || c === "[" || c === "{") depth++;
      else if (c === ")" || c === "]" || c === "}") depth--;
      else if (depth === 0 && c === "?") {
        if (p.charAt(i + 1) === "." || p.charAt(i + 1) === "?" || p.charAt(i - 1) === "?") { i++; continue; }
        q = i;
      } else if (depth === 0 && c === ":" && q !== -1) {
        return [p.slice(q + 1, i), p.slice(i + 1)];
      }
      i++;
    }
    return null;
  }

  function analyzeSingle(ctx, p) {
    if (!p) return [];
    if (p.charAt(0) === "(" && matchingParenIndex(p, 0) === p.length - 1) return analyzeExpr(ctx, p.slice(1, -1), 0).items;
    var q = p.charAt(0);
    if (q === '"' || q === "'") return [{ kind: "literal" }];
    if (q === "`") {
      var inner = templateExprs(p);
      if (!inner.length) return [{ kind: "literal" }];
      var acc = [];
      inner.forEach(function (x) { acc = acc.concat(analyzeExpr(ctx, x, 0).items); });
      return acc;
    }
    if (/^-?\d/.test(p)) return [{ kind: "literal" }];
    if (/^(?:true|false|null|undefined|NaN)$/.test(p)) return [{ kind: "literal" }];

    /* ? : بنحكم على الفرعين بس — الشرط نفسه مش جزء من القيمة */
    var tern = splitTernary(p);
    if (tern) {
      var acc2 = [];
      tern.forEach(function (x) { acc2 = acc2.concat(analyzeExpr(ctx, x.trim(), 0).items); });
      return acc2;
    }

    var callee = calleeOf(p);
    if (callee) {
      if (isSanitizer(callee, ctx)) return [{ kind: "escaped", ref: callee }];
      return [{ kind: "dynamic", ref: callee, confirmed: true, why: "«" + callee + "()» بترجّع نص، ومفيش تهريب مؤكد بعدها" }];
    }
    var ref = /^([A-Za-z_$][\w$]*)/.exec(p);
    if (ref) return [classifyRef(ctx, ref[1], p, 0)];
    return [{ kind: "unknown", why: "تعبير مش قادر أقراه: " + shortText(p, 40) }];
  }

  function combineItems(items) {
    if (!items.length) return { kind: "literal", items: items };
    var dynamic = items.filter(function (x) { return x.kind === "dynamic"; });
    var review = items.filter(function (x) { return x.kind === "review" || x.kind === "unknown"; });
    var escaped = items.filter(function (x) { return x.kind === "escaped"; });
    var kind = dynamic.length ? "dynamic" : (review.length ? "review" : (escaped.length ? "escaped" : "literal"));
    var why = dynamic.length ? dynamic[0].why : (review.length ? review[0].why : (escaped.length ? "كل جزء فيه متغير بيمر على دالة تهريب معروفة" : ""));
    return {
      kind: kind, items: items, why: why,
      confirmed: dynamic.length ? dynamic.every(function (x) { return x.confirmed !== false; }) : false,
      raw: dynamic.concat(review).map(function (x) { return x.ref || ""; }).filter(Boolean)
    };
  }

  /* بنلف القوس على النص ونقف عند كل "نص" + تعبير، فنقدر نحكم على القيمة
     اللي اتبنت على مراحل (var html = "<b>" + esc(x) + "</b>"). */
  function auditParts(ctx, text, absStart) {
    var items = [], i = 0;
    while (i < text.length) {
      var c = text.charAt(i);
      if (c === '"' || c === "'" || c === "`") {
        var end = skipStringAt(text, i);
        var j = end;
        while (j < text.length && /[ \t]/.test(text.charAt(j))) j++;
        if (text.charAt(j) === "+") {
          var sub = text.slice(j + 1, expressionEnd(text, j + 1));
          var subCtx = {
            content: ctx.content, offset: absStart + j + 1, escapers: ctx.escapers,
            declCache: ctx.declCache, lineStarts: ctx.lineStarts, blocks: ctx.blocks
          };
          items = items.concat(analyzeExpr(subCtx, sub, 0).items);
        }
        i = end;
        continue;
      }
      if (c === "/" && text.charAt(i + 1) === "/") { var nl = text.indexOf("\n", i); i = nl === -1 ? text.length : nl; continue; }
      if (c === "/" && text.charAt(i + 1) === "*") { var e2 = text.indexOf("*/", i + 2); i = e2 === -1 ? text.length : e2 + 2; continue; }
      i++;
    }
    return items;
  }

  function analyzeExpr(ctx, expr, depth) {
    var parts = splitTop(nz(expr), "+");
    var items = [];
    parts.forEach(function (p) {
      var t = p.trim();
      if (t) items = items.concat(analyzeSingle(ctx, t));
    });
    return combineItems(items);
  }

  /* ------------------------- try/catch حول النداء ------------------------- */

  function headerBefore(content, i) {
    var from = Math.max(0, i - 240);
    return content.slice(from, i).replace(/\s+$/, "");
  }

  function buildBlocks(content) {
    var blocks = [], stack = [], i = 0;
    while (i < content.length) {
      var c = content.charAt(i);
      if (c === '"' || c === "'" || c === "`") { i = skipStringAt(content, i); continue; }
      if (c === "/" && content.charAt(i + 1) === "/") { var nl = content.indexOf("\n", i); i = nl === -1 ? content.length : nl; continue; }
      if (c === "/" && content.charAt(i + 1) === "*") { var e = content.indexOf("*/", i + 2); i = e === -1 ? content.length : e + 2; continue; }
      if (c === "/" && isRegexStart(content, i)) { i = skipRegexAt(content, i); continue; }
      if (c === "{") { stack.push({ open: i, header: headerBefore(content, i) }); i++; continue; }
      if (c === "}") {
        var b = stack.pop();
        if (b) blocks.push({ open: b.open, close: i, header: b.header, kind: blockKind(b.header) });
        i++;
        continue;
      }
      i++;
    }
    stack.forEach(function (b) { blocks.push({ open: b.open, close: content.length, header: b.header, kind: blockKind(b.header) }); });
    return blocks;
  }

  function blockKind(header) {
    var h = nz(header);
    if (/\btry$/.test(h)) return "try";
    if (/\bcatch\s*(?:\([^()]*\))?$/.test(h)) return "catch";
    if (/\bfinally$/.test(h)) return "finally";
    /* Dart: Future<String> f() async { · void main() async { */
    if (/\basync$/.test(h)) return "function";
    if (/(?:^|[^\w$.])(?:async\s+)?function\b[^(]*\([^()]*\)$/.test(h) || /=>$/.test(h) || /\)$/.test(h)) return "function";
    return "other";
  }

  function functionInfo(header) {
    var h = nz(header);
    var named = /(?:^|[^\w$.])(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/.exec(h);
    var assigned = /(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\()?/.exec(h);
    return {
      async: /\basync\b/.test(h),
      name: named ? named[1] : (assigned ? assigned[1] : "")
    };
  }

  function afterBlockHandled(content, block) {
    var j = block.close + 1;
    while (j < content.length && /\s/.test(content.charAt(j))) j++;
    var after = content.slice(j, j + 160);
    if (/^catch\b/.test(after)) return true;
    /* Dart: } on TimeoutException { · } on http.ClientException catch (e) { */
    return /^on\s+[A-Za-z_][^;{}]{0,120}?(?:catch\b|\{)/.test(after);
  }

  function callSitesHandled(ctx, name, depth) {
    if (!name || depth > 2) return false;
    var re = new RegExp("(?:^|[^\\w$.])(?:await\\s+)?" + name + "\\s*\\(", "g");
    var count = 0, m;
    while ((m = re.exec(ctx.content))) {
      var parenAt = m.index + m[0].length - 1;
      var nameAt = parenAt - name.length;
      var before = ctx.content.slice(Math.max(0, nameAt - 40), nameAt);
      if (/(?:function|class)\s*$/.test(before)) continue;   /* ده تعريف الدالة نفسها مش استدعاء */
      count++;
      if (!handledAt(ctx, parenAt, depth + 1)) return false;
    }
    return count > 0;
  }

  /* هل النداء اللي عند offset متحاط بمعالجة أخطاء؟ */
  function handledAt(ctx, offset, depth) {
    depth = depth || 0;
    if (depth > 3) return false;

    var stmtEnd = expressionEnd(ctx.content, offset);
    var tail = ctx.content.slice(offset, stmtEnd + 1);
    if (/\.catch\s*\(/.test(tail)) return "عليه .catch( في نفس الجملة";
    if (/\.catchError\s*\(/.test(tail)) return "عليه .catchError( في نفس الجملة (Dart)";
    if (/\.then\s*\([^)]*,\s*(?:function|\()/.test(tail)) return "عليه معالج خطأ في .then";

    var blocks = ctx.blocks || [];
    for (var i = 0; i < blocks.length; i++) {
      var b = blocks[i];
      if (!(b.open < offset && offset < b.close)) continue;
      if (b.kind === "try" && afterBlockHandled(ctx.content, b)) {
        return "متحاط بـ try/catch جوه نفس الدالة (try في سطر " + lineOfOffset(ctx, b.open) + "، والمعالجة بعده)";
      }
    }

    for (var k = 0; k < blocks.length; k++) {
      var fb = blocks[k];
      if (fb.kind !== "function" || !(fb.open < offset && offset < fb.close)) continue;
      var info = functionInfo(fb.header);
      var body = ctx.content.slice(fb.open, fb.close);
      if (info.async && /\bcatch\s*[\({]/.test(body)) return "الدالة async وجواها catch";
      if (info.name && callSitesHandled(ctx, info.name, depth)) {
        return "الدالة «" + info.name + "» async، وكل استدعاءاتها في الملف جوه try/catch";
      }
      break;
    }
    return false;
  }

  function lineOfOffset(ctx, offset) {
    if (!ctx.lineStarts) return 0;
    var lo = 0, hi = ctx.lineStarts.length - 1;
    while (lo <= hi) {
      var mid = (lo + hi) >> 1;
      if (ctx.lineStarts[mid] <= offset) lo = mid + 1;
      else hi = mid - 1;
    }
    return hi + 1;
  }

  /* --------------------- ملفات البيانات والإعدادات --------------------- */

  var DATA_EXT = /\/(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/i;
  var DATA_EXT2 = /\.(?:json|jsonc|lock|ya?ml|toml|ini|conf|cfg|env|csv|tsv|xml|plist|properties)$/i;
  var MINIFIED = /\.min\.(?:js|css)$/i;

  function isDataFile(p) {
    var path = nz(p).replace(/\\/g, "/").toLowerCase();
    if (!path) return false;
    if (DATA_EXT.test("/" + path.split("/").pop())) return true;
    if (MINIFIED.test(path)) return true;
    if (path.replace(/\.$/, "") === "rules.json") return true;
    return DATA_EXT2.test(path);
  }

  /* ملفات الأسرار المتوقعة: قواعد الأسرار بتفضل شغالة عليها */
  var SECRET_FILE = /(?:^|\/)\.env(?:\.[\w-]+)?$|(?:^|\/)\.npmrc$|id_rsa|\.pem$|credentials|secrets?\./i;

  function isSecretFile(p) { return SECRET_FILE.test(nz(p)); }
  /* ---------------------------- تحميل القواعد ---------------------------- */

  var MIN_FRIENDLY = ["secret-private-key", "secret-google-api-key", "secret-openai-key", "secret-aws-key",
    "secret-github-token", "secret-telegram-bot", "secret-bearer", "secret-jwt", "secret-assign",
    "secret-password-literal", "http-url", "long-file-lines", "long-file-bytes"];

  function compileRule(r) {
    var rule = {};
    for (var k in r) if (Object.prototype.hasOwnProperty.call(r, k)) rule[k] = r[k];
    rule.severityLabel = normalizeSeverity(r.severity, SEV_MED);
    rule.confidenceLabel = normalizeConfidence(r.confidence, "review");
    rule.re = null;
    rule.broken = "";
    if (r.pattern) {
      try { rule.re = new RegExp(r.pattern, r.flags || ""); }
      catch (e) { rule.broken = e.message; }
    }
    rule.notRe = r.notPattern ? new RegExp(r.notPattern, "") : null;
    rule.skipRe = r.skipPaths ? new RegExp(r.skipPaths, "") : null;
    /* القاعدة تشتغل على مسارات معينة بس (مثلاً ملفات Dart) */
    rule.onlyRe = r.onlyPaths ? new RegExp(r.onlyPaths, "i") : null;
    /* مطابقة على النص كله مش سطر بس، عشان النداء اللي مقسوم على أسطر */
    rule.multiLine = !!r.multiLine;
    /* قواعد YAML: تشتغل جوه أقسام معينة بس (dependencies مثلاً) */
    rule.yamlSections = r.yamlSections || null;
    /* حد مختلف لمسارات معينة (مثلاً 800 سطر لـ .dart) */
    rule.overByPath = (r.overByPath || []).map(function (o) {
      return { re: new RegExp(o.match, "i"), over: o.over };
    });
    rule.rewrites = (r.rewrite || []).map(function (w) {
      return { re: new RegExp(w.pattern, "g"), to: w.replacement };
    });
    rule.weakCompiled = (r.weak || []).map(function (w) {
      return { re: new RegExp(w.pattern, ""), sev: normalizeSeverity(w.severity, SEV_LOW), w: w };
    });
    return rule;
  }

  function init(json) {
    if (!json || !json.codeRules) throw new Error("rules.json مش مقروء");
    RULES = {
      meta: json.meta || {},
      code: json.codeRules.map(compileRule),
      files: (json.fileChecks || []).map(compileRule),
      projects: (json.projectRules || []).map(function (r) {
        var rule = compileRule(r);
        rule.triggerRe = (r.trigger || []).map(function (p) { return new RegExp(p, p.indexOf("(?") === 0 ? "" : "i"); });
        rule.unlessRe = (r.unless || []).map(function (p) { return new RegExp(p, "i"); });
        rule.extra = r.extraPatterns || [];
        rule.patternsRe = (r.patterns || []).map(function (p) { return new RegExp(p, "i"); });
        return rule;
      }),
      url: json.urlRules || {},
      byId: {}
    };
    RULES.warnings = [];
    RULES.code.concat(RULES.files, RULES.projects).forEach(function (r) {
      RULES.byId[r.id] = r;
      if (r.broken) RULES.warnings.push(r.id + ": " + r.broken);
    });
    RULES.needsBlocks = RULES.code.some(function (r) { return !!r.checkTry; });
    return RULES.meta;
  }

  function getRules() { return RULES; }

  function getWarnings() { return (RULES && RULES.warnings) ? RULES.warnings.slice() : []; }

  function ruleById(id) { return RULES && RULES.byId[id] ? RULES.byId[id] : null; }

  function ruleLabel(id) {
    var r = ruleById(id);
    if (r) return r.title || id;
    if (id === "ai") return "مراجعة الـ AI";
    return id || "فحص";
  }

  function listChecks() {
    if (!RULES) return { meta: {}, groups: [] };
    return {
      meta: RULES.meta,
      groups: [
        { key: "code", title: "أسطر في الكود", items: RULES.code.map(pick) },
        { key: "files", title: "خصائص الملفات", items: RULES.files.map(pick) },
        { key: "projects", title: "على مستوى المشروع", items: RULES.projects.map(pick) },
        { key: "url", title: "على مستوى الرابط", items: urlList() }
      ]
    };
    function pick(r) {
      return {
        id: r.id, title: r.title, category: r.category, severity: r.severityLabel,
        owasp: r.owasp || "", asvs: r.asvs || "",
        confidence: r.confidenceLabel, confidenceLabel: CONF_LABEL[r.confidenceLabel] || CONF_LABEL.review
      };
    }
    function urlList() {
      var u = RULES.url || {}, out = [];
      (u.headers || []).forEach(function (h) {
        out.push({ id: h.id, title: h.title || h.header, category: "security", severity: normalizeSeverity(h.severity, SEV_LOW), owasp: h.owasp || "", asvs: h.asvs || "", confidence: "confirmed", confidenceLabel: CONF_LABEL.confirmed });
      });
      (u.paths || []).forEach(function (p) {
        out.push({ id: p.id, title: p.path, category: "security", severity: normalizeSeverity(p.severity, SEV_LOW), owasp: p.owasp || "", asvs: p.asvs || "" });
      });
      (u.cookies || []).forEach(function (c) {
        out.push({ id: c.id, title: c.problem, category: "security", severity: normalizeSeverity(c.severity, SEV_LOW), owasp: c.owasp || "", asvs: c.asvs || "" });
      });
      (u.forms || []).forEach(function (f) {
        out.push({ id: f.id, title: f.problem, category: "security", severity: normalizeSeverity(f.severity, SEV_LOW), owasp: f.owasp || "", asvs: f.asvs || "" });
      });
      (u.transport || []).forEach(function (t) {
        out.push({ id: t.id, title: t.problem, category: "security", severity: normalizeSeverity(t.severity, SEV_LOW), owasp: t.owasp || "", asvs: t.asvs || "" });
      });
      ["tls", "domain", "email", "http"].forEach(function (group) {
        (u[group] || []).forEach(function (r) {
          if (!r || !r.id) return;
          out.push({
            id: r.id, title: r.title || r.problem, category: "security",
            severity: normalizeSeverity(r.severity, SEV_LOW), owasp: r.owasp || "", asvs: r.asvs || "",
            confidence: r.confidence || "confirmed", note: !!r.note
          });
        });
      });
      return out;
    }
  }

  /* ---------------------------- قراءة اللصق ---------------------------- */

  var HEADER_RES = [
    /^\s*#{2,4}\s+(.+?)\s*$/,
    /^\s*={3,}\s*(.+?)\s*={3,}\s*$/,
    /^\s*-{3,}\s*(?:file:\s*)?(.+?)\s*-{3,}\s*$/i,
    /^\s*\/\/\s*file:\s*(.+?)\s*$/i,
    /^\s*#\s*file:\s*(.+?)\s*$/i,
    /^\s*;;\s*file:\s*(.+?)\s*$/i
  ];

  function headerName(line) {
    if (!line || line.length > 200) return null;
    for (var i = 0; i < HEADER_RES.length; i++) {
      var m = HEADER_RES[i].exec(line);
      if (!m) continue;
      var n = m[1].trim().replace(/^["'`]|["'`]$/g, "");
      if (!n || n.length > 140) continue;
      if (!/[.\/]/.test(n)) continue;
      if (/\s{2,}/.test(n)) continue;
      if (!/^[\w\u0600-\u06FF.\-\/@ ]+$/.test(n)) continue;
      return n;
    }
    return null;
  }

  function safePath(p) {
    var s = nz(p).replace(/\\/g, "/").replace(/^\/+/, "").trim();
    s = s.replace(/\.\.(\/|$)/g, "");
    if (!s) s = "code.txt";
    return s.slice(0, 160);
  }

  function parsePaste(text, defaultName) {
    var src = nz(text).replace(/\r\n?/g, "\n");
    var lines = src.split("\n");
    var blocks = [], cur = null, preamble = [], warnings = [];

    for (var i = 0; i < lines.length; i++) {
      var name = headerName(lines[i]);
      if (name) {
        if (cur) blocks.push(cur);
        cur = { path: safePath(name), lines: [] };
      } else if (cur) {
        cur.lines.push(lines[i]);
      } else {
        preamble.push(lines[i]);
      }
    }
    if (cur) blocks.push(cur);

    var files = [];
    if (!blocks.length) {
      if (src.trim()) files.push({ path: safePath(defaultName || "code.txt"), content: src.replace(/\s+$/, "") });
      return { files: files, warnings: warnings };
    }

    var pre = preamble.join("\n").replace(/\s+$/, "");
    if (pre.trim()) {
      files.push({ path: safePath(defaultName || "code.txt"), content: pre });
      warnings.push("كان فيه كود قبل أول اسم ملف، اتسجّل باسم " + safePath(defaultName || "code.txt"));
    }

    blocks.forEach(function (b) {
      var body = b.lines.join("\n").replace(/^\s*\n/, "").replace(/\s+$/, "");
      if (!body.trim()) { warnings.push("الملف " + b.path + " كان فاضي واتجاهل"); return; }
      files.push({ path: b.path, content: body });
    });

    var seen = {};
    files.forEach(function (f) {
      if (seen[f.path] == null) { seen[f.path] = 1; return; }
      seen[f.path] += 1;
      f.path = f.path.replace(/(\.[A-Za-z0-9]+)$/, "") + "-" + seen[f.path] + (/(\.[A-Za-z0-9]+)$/.exec(f.path) || ["", ""])[1];
      warnings.push("كان فيه ملفين بنفس الاسم، التاني اتسمى " + f.path);
    });

    return { files: files, warnings: warnings };
  }

  /* ------------------------------ الفحص ------------------------------ */

  function makeIssue(rule, path, hit) {
    var conf = normalizeConfidence(hit.confidence, rule.confidenceLabel || "review");
    return {
      id: uid("f"),
      path: path,
      line: parseInt(hit.line, 10) || 0,
      severity: hit.severity ? normalizeSeverity(hit.severity, rule.severityLabel) : (rule.severityLabel || normalizeSeverity(hit.severity, SEV_MED)),
      category: hit.category || rule.category || "quality",
      note: !!hit.note,
      confidence: conf,
      confidenceLabel: CONF_LABEL[conf] || CONF_LABEL.review,
      evidence: hit.evidence || null,
      owasp: hit.note ? "" : (rule.owasp || ""),
      asvs: hit.note ? "" : (rule.asvs || ""),
      rule: rule.id,
      ruleTitle: rule.title || rule.id,
      problem: nz(hit.problem),
      why: nz(hit.why || rule.why),
      /* hit.fix == "" معناها "مفيش إصلاح" (ملاحظة)، مش "خُد إصلاح القاعدة" */
      fix: hit.fix === "" ? "" : nz(hit.fix || rule.fix),
      before: nz(hit.before),
      after: nz(hit.after),
      source: "local",
      status: "open",
      verification: null
    };
  }

  function fillTemplate(tpl, m, value, rule) {
    var v = nz(value);
    if (rule.maskMatch) v = maskSecret(v);
    return nz(tpl)
      .replace(/\{value\}/g, v)
      .replace(/\{match\}/g, rule.maskMatch ? maskSecret(m ? m[0] : "") : nz(m ? m[0] : ""))
      .replace(/\{(\d+)\}/g, function (_, n) { return nz(m ? m[+n] : ""); });
  }

  function rewriteLine(rule, line) {
    if (!rule.rewrites || !rule.rewrites.length) return "";
    var out = line;
    rule.rewrites.forEach(function (w) { out = out.replace(w.re, w.to); });
    out = out.replace(/\s+$/, "");
    return out !== line.replace(/\s+$/, "") ? out : "";
  }

  function evidenceSnippet(rule, line, m) {
    var s = nz(line).replace(/\s+$/, "");
    if (rule.maskMatch) {
      if (rule.capture && m && m[rule.capture]) s = s.split(m[rule.capture]).join(maskSecret(m[rule.capture]));
      else if (m && m[0]) s = s.replace(m[0], maskSecret(m[0]));
    }
    return s.length > 240 ? s.slice(0, 240) + "…" : s;
  }

  /* شكل القيمة الداخلة للـ sink: ثابتة، مهرّبة، ولا خام؟ */
  function analyzeSinkValue(rule, ctx, lineIndex, m, at) {
    var line = ctx.lines[lineIndex];
    var sub = {
      content: ctx.content, offset: at, escapers: ctx.escapers || {},
      declCache: {}, lineStarts: ctx.lineStarts, blocks: ctx.blocks
    };
    var expr = "";

    if (rule.valueCheck === "assign") {
      var eq = line.indexOf("=", m.index);
      if (eq === -1) return null;
      var rhsStart = ctx.lineStarts[lineIndex] + eq + 1;
      expr = ctx.content.slice(rhsStart, expressionEnd(ctx.content, rhsStart));
    } else {
      var p = line.indexOf("(", m.index);
      if (p === -1) return null;
      var open = ctx.lineStarts[lineIndex] + p;
      var close = matchingParenIndex(ctx.content, open);
      expr = close > open ? ctx.content.slice(open + 1, close) : "";
      /* كل وسيط لوحده: document.write(a, b) و insertAdjacentHTML("pos", html) */
      if (expr && splitTop(expr, ",").length > 1) expr = splitTop(expr, ",").join(" + ");
    }

    expr = nz(expr).trim();
    if (!expr) return { kind: "review", confirmed: false, why: "القيمة فاضية أو مش مقروءة" };

    var an = analyzeExpr(sub, expr, 0);
    an.expression = expr;
    return an;
  }

  function valueNoteText(rule, kind, an) {
    var title = rule.title || rule.id;
    if (kind === "literal") {
      return {
        problem: rule.literalProblem || ("«" + title + "» بقيمة نصية ثابتة (مش ثغرة)"),
        why: rule.literalWhy || "القيمة اللي بتتحط هنا نص حرفي من الكود نفسه، مش جاية من مستخدم ولا من API، فمفيش مجال لحقن. سايبينها ملاحظة تنظيمية بس."
      };
    }
    if (kind === "escaped") {
      return {
        problem: rule.escapedProblem || ("«" + title + "» بقيمة مهرّبة بالكامل (مش ثغرة)"),
        why: rule.escapedWhy || "كل أجزاء القيمة إما نص ثابت أو متغير بيمر على دالة تهريب معروفة قبل الإسناد، فالوسوم بتظهر كنص مش كـ HTML. مفيش إصلاح جاهز لأنه مش محتاج."
      };
    }
    return {
      problem: rule.reviewProblem || ("«" + title + "» محتاج مراجعة: مش قادر أحدد لو القيمة مهرّبة"),
      why: rule.reviewWhy || "الصورة مش كاملة للأداة، ومش هنقول ثغرة من غير دليل."
    };
  }

  /* مطابقات سطر بسطر. لو القاعدة عليها yamlSections، بنتتبّع القسم الحالي
     (مفتاح على أول السطر) وبنفحص السطور اللي جوه الأقسام المطلوبة بس. */
  function collectLineMatches(rule, ctx, cap) {
    var out = [], section = "";
    for (var i = 0; i < ctx.lines.length && out.length < cap; i++) {
      var line = ctx.lines[i];
      if (!line) continue;
      if (rule.yamlSections) {
        var top = /^([A-Za-z_][\w.-]*)\s*:/.exec(line);
        if (top) section = top[1];
        if (rule.yamlSections.indexOf(section) === -1) continue;
        if (!/^\s+\S/.test(line)) continue;
      }
      if (rule.notRe && rule.notRe.test(line)) continue;
      if (rule.skipComments !== false && COMMENT.test(line)) continue;
      var m = rule.re.exec(line);
      if (!m) continue;
      out.push({ line: i, at: (ctx.lineStarts ? ctx.lineStarts[i] : 0) + m.index, m: m, text: line });
    }
    return out;
  }

  /* مطابقات على النص كله: النداء اللي مقسوم على أسطر (_client في سطر،
     .post( في اللي بعده) بيتلقط مرة واحدة، والسطر بيتحسب من مكان المطابقة. */
  function collectContentMatches(rule, ctx, cap) {
    var out = [], flags = rule.flags || "";
    var re = new RegExp(rule.re.source, flags.indexOf("g") === -1 ? flags + "g" : flags);
    var m;
    while ((m = re.exec(ctx.content)) && out.length < cap) {
      if (!m[0]) { re.lastIndex++; continue; }
      var li = lineOfOffset(ctx, m.index) - 1;
      var line = ctx.lines[li] || "";
      if (rule.notRe && rule.notRe.test(line)) continue;
      if (rule.skipComments !== false && COMMENT.test(line)) continue;
      out.push({ line: li, at: m.index, m: m, text: line, span: m[0] });
    }
    return out;
  }

  function runCodeRule(rule, ctx) {
    var hits = [];
    if (rule.skipRe && rule.skipRe.test(ctx.path)) return hits;
    if (rule.onlyRe && !rule.onlyRe.test(ctx.path)) return hits;
    if (!rule.re) return hits;
    var cap = rule.maxPerFile || 20;
    var cands = rule.multiLine ? collectContentMatches(rule, ctx, cap) : collectLineMatches(rule, ctx, cap);

    for (var c = 0; c < cands.length && hits.length < cap; c++) {
      var cand = cands[c];
      var line = cand.text, i = cand.line, at = cand.at, m = cand.m;

      /* معالجة الأخطاء: نداء متحاط بـ try/catch أو عليه .catch( أو
         الدالة async ومعالجة في المستدعي — مش إنذار. */
      if (rule.checkTry && handledAt(ctx, at, 0)) continue;

      var value = rule.capture ? nz(m && m[rule.capture]) : nz(cand.span || (m && m[0]));
      if (rule.ignorePlaceholder && isPlaceholder(value)) continue;
      if (rule.minLength && value.trim().length < rule.minLength) continue;
      if (rule.looksRandom && !looksRandomValue(value)) continue;

      var hit = {
        line: i + 1,
        problem: fillTemplate(rule.problem, m, value, rule),
        why: rule.why,
        fix: rule.fix,
        before: line.replace(/\s+$/, ""),
        after: rewriteLine(rule, line),
        evidence: {
          line: i + 1,
          snippet: evidenceSnippet(rule, line, m),
          reason: rule.evidenceText || ("السطر ده بيطابق نمط القاعدة «" + (rule.title || rule.id) + "» ومفيش استثناء متطبق عليه.")
        }
      };

      /* النداء المقسم على أسطر: الدليل يوضّح النداء كله مش أول كلمة منه */
      if (cand.span) {
        var full = cand.span;
        var paren = ctx.content.indexOf("(", at + cand.span.length - 1);
        if (paren !== -1) {
          var close = matchingParenIndex(ctx.content, paren);
          if (close > paren) full = ctx.content.slice(at, close + 1);
        }
        var flat = shortText(full.replace(/\s+/g, " "), 160);
        if (flat && flat.length > line.trim().length) hit.evidence.snippet = flat;
      }

      /* تحليل شكل القيمة: نص ثابت أو مهرّب = ملاحظة، مش ثغرة. */
      if (rule.valueCheck) {
        var an = analyzeSinkValue(rule, ctx, i, m, at);
        if (an) {
          if (an.kind === "dynamic") {
            hit.confidence = an.confirmed ? "confirmed" : "likely";
            hit.evidence.reason = an.why || hit.evidence.reason;
          } else {
            var txt = valueNoteText(rule, an.kind, an);
            hit.severity = SEV_LOW;
            hit.category = an.kind === "review" ? (rule.category || "security") : "quality";
            hit.note = true;
            hit.fix = "";
            hit.after = "";
            hit.problem = txt.problem;
            hit.why = txt.why;
            hit.confidence = an.kind === "review" ? "review" : "confirmed";
            hit.evidence.reason = (an.kind === "review" ? "مش قادر أحدد: " : "القيمة ") +
              (an.why || (an.kind === "literal" ? "نص ثابت بالكامل" : "كل أجزاءها مهرّبة أو ثابتة")) +
              (an.expression ? " · القيمة: " + shortText(an.expression, 120) : "");
          }
        }
      } else if (rule.literalCheck === "assignment" && assignmentValueKind(line, m) === "static") {
        /* مسار قديم (متوافق للخلف): قيمة ثابتة مش ثغرة */
        hit.severity = rule.literalSeverity || SEV_LOW;
        hit.category = rule.literalCategory || "quality";
        hit.problem = fillTemplate(rule.literalProblem || rule.problem, m, value, rule);
        hit.why = rule.literalWhy || rule.why;
        hit.fix = rule.literalFix || "";
        hit.after = "";
        hit.note = true;
        hit.confidence = "confirmed";
      }

      hits.push(hit);
    }
    return hits;
  }

  /* قيمة الإسناد بعد علامة = في نفس السطر: نص حرفي (ثابت) ولا متغير/تعبير؟ */
  function assignmentValueKind(line, m) {
    var from = m && typeof m.index === "number" ? m.index : 0;
    var i = line.indexOf("=", from);
    while (i !== -1) {
      var prev = line.charAt(i - 1), next = line.charAt(i + 1);
      if (next === "=" || next === ">") { i = line.indexOf("=", i + 2); continue; }
      if (prev === "=" || prev === "!" || prev === "<" || prev === ">") { i = line.indexOf("=", i + 1); continue; }
      return literalKind(line.slice(i + 1));
    }
    return "other";
  }

  function literalKind(rhs) {
    var s = nz(rhs).replace(/^\s+/, "");
    if (!s) return "other";
    var q = s.charAt(0), mm;
    if (q === '"' || q === "'") {
      mm = q === '"' ? /^"(?:[^"\\]|\\.)*"/.exec(s) : /^'(?:[^'\\]|\\.)*'/.exec(s);
      if (!mm) return "other";
      return tailEndsExpression(s.slice(mm[0].length)) ? "static" : "dynamic";
    }
    if (q === "`") {
      mm = /^`(?:[^`\\]|\\.)*`/.exec(s);
      if (!mm) return "dynamic";                     /* قالب مفتوح على أكتر من سطر: مش ثابت */
      if (/\$\{/.test(mm[0])) return "dynamic";      /* فيه متغير جوه القالب */
      return tailEndsExpression(s.slice(mm[0].length)) ? "static" : "dynamic";
    }
    return "other";
  }

  function tailEndsExpression(rest) {
    var t = nz(rest).replace(/^\s+/, "");
    return !t || /^(?:[;,\)\}\]]|\/\/|\/\*)/.test(t);
  }

  /* حد القاعدة على الملف: ممكن يختلف بمسار الملف (شاشات Dart طويلة طبيعي) */
  function overFor(rule, path) {
    var over = rule.over;
    for (var i = 0; i < (rule.overByPath || []).length; i++) {
      if (rule.overByPath[i].re.test(path)) return rule.overByPath[i].over;
    }
    return over;
  }

  /* كيلوبايت برقم عشري واحد: 32.2 أحسن من إن 33 ك.ب تظهر «32» وتلخبط. */
  function kbText(n) {
    var v = Math.round((n / 1024) * 10) / 10;
    return v % 1 === 0 ? String(v) : v.toFixed(1);
  }

  function runFileChecks(ruleList, ctx) {
    var out = [];
    var lines = ctx.lines.length;
    var bytes = ctx.content.length;
    ruleList.forEach(function (rule) {
      if (rule.skipRe && rule.skipRe.test(ctx.path)) return;
      var over = overFor(rule, ctx.path);
      var actual = rule.metric === "bytes" ? bytes : lines;
      if (actual <= over) return;
      var shown = rule.metric === "bytes" ? kbText(bytes) : lines;
      out.push(makeIssue(rule, ctx.path, {
        line: 0,
        problem: fillTemplate(rule.problem, null, shown, rule),
        why: rule.why,
        fix: rule.fix,
        evidence: {
          line: 0,
          snippet: "",
          reason: (rule.evidenceText || "الملف أكبر من حد القاعدة") +
            " (القياس: " + (rule.metric === "bytes" ? kbText(bytes) + " كيلوبايت" : lines + " سطر") +
            "، والحد " + (rule.metric === "bytes" ? kbText(over) + " كيلوبايت" : over + " سطر") + ")"
        }
      }));
    });
    return out;
  }

  function baseName(p) {
    var s = nz(p).replace(/\\/g, "/");
    return s.split("/").pop() || s;
  }

  function dataFileNote(path, ctx) {
    var first = "";
    for (var i = 0; i < ctx.lines.length; i++) {
      if (nz(ctx.lines[i]).trim()) { first = ctx.lines[i].trim(); break; }
    }
    return {
      id: uid("f"),
      path: path,
      line: 0,
      severity: SEV_LOW,
      category: "quality",
      note: true,
      confidence: "review",
      confidenceLabel: CONF_LABEL.review,
      evidence: {
        line: 0,
        snippet: first.slice(0, 160),
        reason: "ملف بيانات/إعدادات، فقواعد فحص الكود مش بتنطبق عليه — ومش بنطلع منه إنذار عشان مفيش إنذار كاذب."
      },
      rule: "data-file-skip",
      ruleTitle: "ملف بيانات/إعدادات",
      problem: "«" + baseName(path) + "» ملف بيانات/إعدادات، مش متأكد منه: قواعد الكود مش بتتطبق عليه",
      why: "ملفات زي rules.json وpackage-lock.json و*.min.js بتشيل نمطات وقيم جاهزة، فقواعد الكود بتطلع عليها إنذارات كاذبة. عشان كده فاحص بيسيبها سطر «مش متأكد» بدل إنذار — ولو الملف فيه مفاتيح حقيقية، قواعد الأسرار لسه بتشتغل على ملفات الأسرار زي .env.",
      fix: "",
      before: "",
      after: "",
      owasp: "",
      asvs: "",
      source: "local",
      status: "open",
      verification: null
    };
  }

  function scanFile(file, onlyRuleId) {
    if (!RULES) return [];
    var content = nz(file.content == null ? file.current : file.content);
    var lines = splitLines(content);
    var lineStarts = [0];
    for (var li = 0; li < content.length; li++) if (content.charAt(li) === "\n") lineStarts.push(li + 1);
    var ctx = { path: file.path, content: content, lines: lines, lineStarts: lineStarts, escapers: null, blocks: null };
    var minified = isMinified(content, lines);
    var out = [];
    var dataFile = isDataFile(file.path);

    if (!minified) {
      ctx.escapers = detectLocalEscapers(content);
      if (RULES.needsBlocks) ctx.blocks = buildBlocks(content);
    }

    RULES.code.forEach(function (rule) {
      if (onlyRuleId && rule.id !== onlyRuleId) return;
      /* ملفات البيانات: قواعد الكود مابتشتغلش عليها، وبيفضل بس قواعد
         الأسرار (مفتاح حقيقي في ملف إعدادات لازم يتلقط). */
      if (dataFile && !(rule.dataFile || rule.id.indexOf("secret-") === 0)) return;
      if (minified && MIN_FRIENDLY.indexOf(rule.id) === -1) return;
      try {
        runCodeRule(rule, ctx).forEach(function (hit) { out.push(makeIssue(rule, file.path, hit)); });
      } catch (e) { /* قاعدة غلط في rules.json ما تكسرش الفحص */ }
    });

    /* ملف الاعتماديات بيتقرا في محلل الاعتماديات (الاسم والإصدار)، فمش محتاج
       سطر «ملف بيانات مش متأكد»: ده بيبقى تكرار، والقواعد الكود مش بتتطبق
       عليه زي باقي ملفات البيانات. قواعد الأسرار لسه شغالة عليه. */
    if (dataFile && !isDepFile(file.path) && !onlyRuleId && !out.length) out.push(dataFileNote(file.path, ctx));

    if (!onlyRuleId) out = out.concat(runFileChecks(RULES.files, ctx));
    else out = out.concat(runFileChecks(RULES.files.filter(function (r) { return r.id === onlyRuleId; }), ctx));

    if (dataFile) return out.filter(function (i) {
      if (i.rule === "data-file-skip" || i.rule.indexOf("secret-") === 0) return true;
      var dr = ruleById(i.rule);
      return !!(dr && dr.dataFile);
    });

    // قاعدة سر واحدة لكل سطر: لو أكتر من قاعدة أسرار لقطت نفس السطر، نسيب الأخص بس
    var seenSecret = {};
    out = out.filter(function (i) {
      if (i.rule.indexOf("secret-") !== 0) return true;
      var k = i.line;
      if (seenSecret[k]) return false;
      seenSecret[k] = true;
      return true;
    });

    return out;
  }

  /* مشروع حقيقي = أكتر من ملف. ملف واحد ملصوق (حتى لو اسمه فيه مسار) مقتطف،
     فمفيش "مفيش اختبارات" عليه. */
  function isProjectLike(files) {
    /* ملفات البيانات (rules.json، package-lock…) مش كود، فمابتخليش الملفات
       "مشروع" ومابتولّدش تنبيه «مفيش اختبارات» لوحدها. */
    var withContent = (files || []).filter(function (f) {
      return nz(f.content != null ? f.content : f.current).trim() && !isDataFile(f.path);
    });
    return withContent.length > 1;
  }

  function projectScan(files) {
    if (!RULES) return [];
    var out = [];
    var any = (files || []).filter(function (f) { return nz(f.content != null ? f.content : f.current).trim(); });
    if (!any.length) return out;

    RULES.projects.forEach(function (rule) {
      try {
        if (rule.requiresProject && !isProjectLike(files)) return;
        if (rule.mode === "no-file-matching") {
          var pathRe = new RegExp(rule.pathPattern, "i");
          var found = files.some(function (f) { return pathRe.test(f.path); });
          if (found) return;
          out.push(makeIssue(rule, "(المشروع)", {
            line: 0, problem: rule.problem, why: rule.why, fix: rule.fix,
            evidence: { line: 0, snippet: "", reason: rule.evidenceText || "القاعدة على مستوى المشروع، ومفيش استثناء متطبق." }
          }));
          return;
        }

        if (rule.mode === "no-content-matching") {
          /* المشروع كله (مسارات + محتوى) لازم يطابق واحد من الأنماط، وإلا التنبيه */
          var blob = files.map(function (f) {
            return f.path + "\n" + nz(f.content != null ? f.content : f.current);
          }).join("\n");
          var matched = false;
          for (var pi = 0; pi < (rule.patternsRe || []).length && !matched; pi++) {
            if (rule.patternsRe[pi].test(blob)) matched = true;
          }
          if (matched) return;
          out.push(makeIssue(rule, "(المشروع)", {
            line: 0, problem: rule.problem, why: rule.why, fix: rule.fix,
            evidence: { line: 0, snippet: "", reason: rule.evidenceText || "القاعدة على مستوى المشروع، ومفيش استثناء متطبق." }
          }));
          return;
        }

        if (rule.mode === "trigger-without-guard") {
          var anchor = null;
          for (var i = 0; i < files.length && !anchor; i++) {
            var content = nz(files[i].content != null ? files[i].content : files[i].current);
            if (!content) continue;
            var lines = splitLines(content);
            for (var j = 0; j < lines.length && !anchor; j++) {
              for (var k = 0; k < rule.triggerRe.length; k++) {
                if (rule.triggerRe[k].test(lines[j])) {
                  anchor = { path: files[i].path, line: j + 1, text: lines[j].trim() };
                  break;
                }
              }
            }
          }
          if (!anchor) return;

          var guard = false;
          var all = files.map(function (f) { return nz(f.content != null ? f.content : f.current); }).join("\n");
          for (var u = 0; u < rule.unlessRe.length && !guard; u++) {
            if (rule.unlessRe[u].test(all)) guard = true;
          }
          if (guard) return;

          out.push(makeIssue(rule, anchor.path, {
            line: anchor.line, problem: rule.problem, why: rule.why, fix: rule.fix, before: anchor.text,
            evidence: {
              line: anchor.line,
              snippet: anchor.text,
              reason: (rule.evidenceText || "القاعدة على مستوى المشروع، ومفيش استثناء متطبق.")
            }
          }));
        }
      } catch (e) { /* تجاهل قاعدة مكسورة */ }
    });

    return out;
  }

  function localScan(files) {
    var issues = [];
    (files || []).forEach(function (f) { issues = issues.concat(scanFile(f)); });
    issues = issues.concat(projectScan(files || []));
    return { issues: issues, stats: statsOf(files, issues) };
  }

  function statsOf(files, issues) {
    var lines = 0, bytes = 0;
    (files || []).forEach(function (f) {
      var c = nz(f.content == null ? f.current : f.content);
      bytes += c.length;
      lines += splitLines(c).length;
    });
    var s = {
      files: (files || []).length, lines: lines, bytes: bytes, total: 0,
      high: 0, med: 0, low: 0, security: 0, quality: 0,
      verified: 0, unverified: 0, notes: 0, review: 0
    };
    (issues || []).forEach(function (i) {
      s.total++;
      if (i.note) s.notes++;
      if (i.confidence === "review") s.review++;
      if (!i.note) {
        if (i.severity === SEV_HIGH) s.high++;
        else if (i.severity === SEV_MED) s.med++;
        else s.low++;
        if (i.category === "security") s.security++; else s.quality++;
      }
      if (i.status === "fixed_verified") s.verified++;
      if (i.status === "fixed_unverified") s.unverified++;
    });
    return s;
  }

  /* ======================= v1.6: الاعتماديات (SCA) ======================= */

  /* بندأ بقراءة ملفات الاعتماديات محليًا في المتصفح (اسم + إصدار + نظام)،
     وبعدها اللي عايز يتأكد من الثغرات المعروفة بيتبعت لـ /api/sca. القراءة
     المحلية مابتحتاجش نت، والتحقق من OSV هو اللي بيحتاجه. */

  var DEP_LIMIT = 400;

  function depKindOf(path) {
    var base = baseName(path).toLowerCase();
    if (base === "package.json") return "npm-manifest";
    if (base === "package-lock.json" || base === "npm-shrinkwrap.json") return "npm-lock";
    if (/^requirements[\w.-]*\.txt$/.test(base) || base === "constraints.txt") return "pypi";
    if (base === "composer.json") return "composer-manifest";
    if (base === "composer.lock") return "composer-lock";
    if (base === "pubspec.yaml") return "pub-manifest";
    if (base === "pubspec.lock") return "pub-lock";
    if (base === "go.mod") return "go";
    return "";
  }

  function isDepFile(path) { return !!depKindOf(path); }

  /* إصدار مثبت = رقم كامل. أي حاجة تانية (^، ~، >، *، git، path، any) مفتوحة،
     ومابنستعلمش بيها من OSV: الاستعلام بإصدار مفتوح بيبقى حكم على حاجة مش
     مثبتة، وده اختراع. بتظهر كملاحظة منفصلة بدل كده. */
  function specVersion(spec) {
    var s = nz(spec).trim().replace(/^["']|["']$/g, "").trim();
    if (!s) return { pinned: false, version: "", why: "مفيش إصدار" };
    if (/^(?:\*|latest|any|x|stable)$/i.test(s)) return { pinned: false, version: "", why: "إصدار مفتوح" };
    if (/^(?:git|github|gitlab|bitbucket|https?|ssh):/i.test(s) || /\.git(?:#|$)/i.test(s)) return { pinned: false, version: "", why: "مصدر git مش إصدار منشور" };
    if (/^(?:file|path|link):/i.test(s)) return { pinned: false, version: "", why: "مسار محلي" };
    if (/^workspace:/i.test(s)) return { pinned: false, version: "", why: "حزمة داخل نفس المشروع" };
    if (/^(?:sdk|flutter|flutter_test|cupertino_icons):/i.test(s)) return { pinned: false, version: "", why: "حزمة SDK" };
    var v = s.replace(/^[\^~<>=!v\s]+/i, "").trim();
    if (/^\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?$/.test(v) && v === s) {
      return { pinned: true, version: v, why: "" };
    }
    if (/^\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?$/.test(v)) {
      return { pinned: false, version: v, why: "مدى إصدارات (" + s + ")" };
    }
    return { pinned: false, version: "", why: "شكل إصدار غير قياسي (" + s.slice(0, 40) + ")" };
  }

  function parsePackageJson(text, path) {
    var out = { packages: [], unpinned: [], error: "" };
    var j;
    try { j = JSON.parse(text); } catch (e) { out.error = "الملف مش JSON صالح"; return out; }
    if (!j || typeof j !== "object") { out.error = "الملف مش كائن JSON"; return out; }
    ["dependencies", "devDependencies", "optionalDependencies"].forEach(function (section) {
      var obj = j[section];
      if (!obj || typeof obj !== "object") return;
      Object.keys(obj).forEach(function (name) {
        if (!name || name.length > 120) return;
        var info = specVersion(obj[name]);
        var rec = {
          name: name, version: info.version, ecosystem: "npm", manifest: path,
          dev: section === "devDependencies", direct: true, pinned: info.pinned,
          spec: nz(obj[name]).slice(0, 60), fromLock: false
        };
        if (info.pinned) out.packages.push(rec);
        else out.unpinned.push(Object.assign({}, rec, { why: info.why }));
      });
    });
    return out;
  }

  function parsePackageLock(text, path) {
    var out = { packages: [], unpinned: [], error: "" };
    var j;
    try { j = JSON.parse(text); } catch (e) { out.error = "ملف القفل مش JSON صالح"; return out; }
    if (!j || typeof j !== "object") { out.error = "ملف القفل مش كائن JSON"; return out; }

    function push(name, version, dev, direct) {
      if (!name || !version) return;
      if (!/^\d+\.\d+/.test(String(version))) return;
      out.packages.push({
        name: name, version: String(version), ecosystem: "npm", manifest: path,
        dev: !!dev, direct: !!direct, pinned: true, spec: "", fromLock: true
      });
    }

    if (j.packages && typeof j.packages === "object") {
      Object.keys(j.packages).forEach(function (key) {
        var meta = j.packages[key];
        if (!meta || typeof meta !== "object" || !meta.version) return;
        if (!key) return;                       // "" = المشروع نفسه
        var parts = key.split("node_modules/").filter(Boolean);
        if (!parts.length) return;
        var name = parts[parts.length - 1];
        push(name, meta.version, meta.dev || meta.optional === true && meta.dev, parts.length === 1);
      });
    } else if (j.dependencies && typeof j.dependencies === "object") {
      (function walk(tree, depth) {
        Object.keys(tree).forEach(function (name) {
          var meta = tree[name];
          if (!meta || typeof meta !== "object") return;
          push(name, meta.version, meta.dev, depth === 0);
          if (meta.dependencies && depth < 3) walk(meta.dependencies, depth + 1);
        });
      })(j.dependencies, 0);
    } else {
      out.error = "ملف القفل مفيهوش قائمة حزم مفهومة";
    }
    return out;
  }

  function parseRequirements(text, path) {
    var out = { packages: [], unpinned: [], error: "" };
    splitLines(text).forEach(function (line) {
      var raw = nz(line).split("#")[0].trim();
      if (!raw) return;
      if (/^(-r|-c|--requirement|--constraint|--index-url|--extra-index-url|--find-links|--no-|--hash|-e\s)/i.test(raw)) return;
      if (/^(?:git|https?|file):/i.test(raw)) {
        out.unpinned.push({ name: raw.slice(0, 60), version: "", ecosystem: "PyPI", manifest: path, dev: false, direct: true, pinned: false, spec: raw.slice(0, 60), why: "مصدر مباشر مش حزمة بإصدار", fromLock: false });
        return;
      }
      var m = /^([A-Za-z0-9._-]+)(\[[^\]]+\])?\s*(.*)$/.exec(raw);
      if (!m) return;
      var name = m[1];
      var rest = nz(m[3]).split(";")[0].trim();
      var exact = /^==\s*([0-9][0-9A-Za-z.+!-]*)$/.exec(rest);
      if (exact && !/\*/.test(exact[1])) {
        out.packages.push({ name: name, version: exact[1], ecosystem: "PyPI", manifest: path, dev: false, direct: true, pinned: true, spec: raw.slice(0, 60), fromLock: false });
      } else {
        out.unpinned.push({ name: name, version: "", ecosystem: "PyPI", manifest: path, dev: false, direct: true, pinned: false, spec: (rest || "من غير إصدار").slice(0, 40), why: rest ? "مدى إصدارات (" + rest.slice(0, 30) + ")" : "من غير إصدار", fromLock: false });
      }
    });
    return out;
  }

  function parseComposerJson(text, path) {
    var out = { packages: [], unpinned: [], error: "" };
    var j;
    try { j = JSON.parse(text); } catch (e) { out.error = "الملف مش JSON صالح"; return out; }
    ["require", "require-dev"].forEach(function (section) {
      var obj = j && j[section];
      if (!obj || typeof obj !== "object") return;
      Object.keys(obj).forEach(function (name) {
        if (/^(?:php|hhvm|ext-|lib-|composer-)/i.test(name)) return;
        var info = specVersion(obj[name]);
        var rec = { name: name, version: info.version, ecosystem: "Packagist", manifest: path, dev: section === "require-dev", direct: true, pinned: info.pinned, spec: nz(obj[name]).slice(0, 60), fromLock: false };
        if (info.pinned) out.packages.push(rec);
        else out.unpinned.push(Object.assign({}, rec, { why: info.why }));
      });
    });
    return out;
  }

  function parseComposerLock(text, path) {
    var out = { packages: [], unpinned: [], error: "" };
    var j;
    try { j = JSON.parse(text); } catch (e) { out.error = "ملف القفل مش JSON صالح"; return out; }
    ["packages", "packages-dev"].forEach(function (section) {
      var list = j && j[section];
      if (!Array.isArray(list)) return;
      list.forEach(function (p) {
        if (!p || !p.name || !p.version) return;
        var v = String(p.version).replace(/^v/i, "");
        if (!/^\d/.test(v)) return;
        out.packages.push({ name: p.name, version: v, ecosystem: "Packagist", manifest: path, dev: section === "packages-dev", direct: false, pinned: true, spec: "", fromLock: true });
      });
    });
    return out;
  }

  /* pubspec: بلوك اعتماديات بمسافات. بنقرا الاسم والإصدار من السطر نفسه أو
     من خريطة تحته (version: ^4.1.0). */
  function parsePubspec(text, path) {
    var out = { packages: [], unpinned: [], error: "" };
    var lines = splitLines(text);
    var inBlock = false, blockDev = false, indent = 0;
    var pending = null;

    function flushPending() {
      if (!pending) return;
      var rec = pending;
      pending = null;
      if (rec.skip) return;
      if (rec.pinned) out.packages.push(rec);
      else out.unpinned.push(Object.assign({}, rec, { why: rec.why || "مدى إصدارات" }));
    }

    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      var stripped = nz(line).replace(/\r$/, "");
      if (!stripped.trim()) continue;
      var lead = stripped.length - stripped.replace(/^\s+/, "").length;
      var body = stripped.trim();

      if (!inBlock) {
        var top = /^(dependencies|dev_dependencies|dependency_overrides):\s*$/.exec(body);
        if (top && lead === 0) {
          inBlock = true;
          blockDev = top[1] === "dev_dependencies";
          indent = -1;
        }
        continue;
      }

      if (lead === 0) { flushPending(); inBlock = false; i--; continue; }
      if (indent === -1) indent = lead;
      if (lead < indent) { flushPending(); inBlock = false; i--; continue; }

      if (lead === indent) {
        flushPending();
        var m = /^([A-Za-z0-9_]+)\s*:\s*(.*)$/.exec(body);
        if (!m) continue;
        var name = m[1];
        var rest = nz(m[2]).trim();
        if (!rest) { pending = { name: name, version: "", ecosystem: "Pub", manifest: path, dev: blockDev, direct: true, pinned: false, spec: "", why: "الإصدار في خريطة تحت السطر", fromLock: false }; continue; }
        if (/^(?:sdk|flutter)\s*:/.test(rest)) continue;
        var info = specVersion(rest);
        pending = { name: name, version: info.version, ecosystem: "Pub", manifest: path, dev: blockDev, direct: true, pinned: info.pinned, spec: rest.slice(0, 60), why: info.why, fromLock: false };
        if (/^(?:git|path|hosted)\s*:/.test(rest) || !info.pinned) { /* هيتحسب عند flush */ }
        flushPending();
        continue;
      }

      if (pending && lead > indent) {
        var vm = /^version\s*:\s*(.+)$/.exec(body);
        if (vm) {
          var vinfo = specVersion(vm[1]);
          pending.version = vinfo.version;
          pending.pinned = vinfo.pinned;
          pending.spec = nz(vm[1]).trim().slice(0, 60);
          pending.why = vinfo.why;
        } else if (/^sdk\s*:/.test(body)) {
          pending.skip = true;              // flutter / dart sdk: مش حزمة منشورة
        } else if (/^(git|path|hosted)\s*:/.test(body)) {
          pending.pinned = false;
          pending.why = "مصدر من git/مسار مش إصدار منشور";
        }
      }
    }
    flushPending();
    return out;
  }

  function parsePubspecLock(text, path) {
    var out = { packages: [], unpinned: [], error: "" };
    var lines = splitLines(text);
    var inPackages = false, indent = -1, current = null;

    function flush() {
      if (current && current.version) {
        out.packages.push({
          name: current.name, version: current.version, ecosystem: "Pub", manifest: path,
          dev: /dev/i.test(current.dep || ""), direct: /direct/i.test(current.dep || ""),
          pinned: true, spec: "", fromLock: true
        });
      }
      current = null;
    }

    lines.forEach(function (raw) {
      var line = nz(raw).replace(/\r$/, "");
      if (!line.trim()) return;
      var lead = line.length - line.replace(/^\s+/, "").length;
      var body = line.trim();
      if (!inPackages) {
        if (/^packages:\s*$/.test(body) && lead === 0) { inPackages = true; indent = -1; }
        return;
      }
      if (lead === 0 && !/^packages:/.test(body)) { flush(); inPackages = false; return; }
      if (indent === -1) indent = lead;
      if (lead === indent) {
        flush();
        var m = /^([A-Za-z0-9_]+)\s*:\s*$/.exec(body);
        if (m) current = { name: m[1], version: "", dep: "" };
        return;
      }
      if (current && lead > indent) {
        var v = /^version\s*:\s*["']?([^"'\s]+)["']?/.exec(body);
        if (v) current.version = v[1];
        var d = /^dependency\s*:\s*["']?([^"']+)["']?/.exec(body);
        if (d) current.dep = d[1];
      }
    });
    flush();
    if (!out.packages.length) out.error = "ملف القفل مفيهوش حزم بإصدار";
    return out;
  }

  function parseGoMod(text, path) {
    var out = { packages: [], unpinned: [], error: "" };
    var inBlock = false;
    splitLines(text).forEach(function (raw) {
      var line = nz(raw).split("//")[0].trim();
      if (!line) return;
      if (/^require\s*\(\s*$/.test(line)) { inBlock = true; return; }
      if (inBlock && line === ")") { inBlock = false; return; }
      var m;
      if (inBlock) m = /^(\S+)\s+(v?\S+)$/.exec(line);
      else m = /^require\s+(\S+)\s+(v?\S+)$/.exec(line);
      if (!m) return;
      var v = m[2].replace(/^v/i, "");
      if (!/^\d/.test(v)) {
        out.unpinned.push({ name: m[1], version: "", ecosystem: "Go", manifest: path, dev: false, direct: !/indirect/.test(nz(raw)), pinned: false, spec: m[2].slice(0, 40), why: "إصدار pseudo/غير قياسي", fromLock: false });
        return;
      }
      out.packages.push({ name: m[1], version: v, ecosystem: "Go", manifest: path, dev: false, direct: !/indirect/.test(nz(raw)), pinned: true, spec: m[2].slice(0, 40), fromLock: false });
    });
    return out;
  }

  function parseDependencyFile(kind, content, path) {
    if (kind === "npm-manifest") return parsePackageJson(content, path);
    if (kind === "npm-lock") return parsePackageLock(content, path);
    if (kind === "pypi") return parseRequirements(content, path);
    if (kind === "composer-manifest") return parseComposerJson(content, path);
    if (kind === "composer-lock") return parseComposerLock(content, path);
    if (kind === "pub-manifest") return parsePubspec(content, path);
    if (kind === "pub-lock") return parsePubspecLock(content, path);
    if (kind === "go") return parseGoMod(content, path);
    return { packages: [], unpinned: [], error: "" };
  }

  /* قراءة كل ملفات الاعتماديات في قائمة الملفات ودمجها:
     الإصدار المثبت بيكسب على المدى، والقفل بيكسب على المانيفست. */
  function scanDependencies(files) {
    var acc = {};
    var order = [];
    var manifests = [];
    var errors = [];
    var unpinned = [];
    var counts = { npm: 0, PyPI: 0, Packagist: 0, Pub: 0, Go: 0 };

    function addPkg(rec) {
      var key = rec.ecosystem + "|" + rec.name.toLowerCase();
      var cur = acc[key];
      if (!cur) {
        acc[key] = rec;
        order.push(key);
        return;
      }
      if (!cur.pinned && rec.pinned) { rec.specs = (cur.specs || []).concat(cur.spec || []); acc[key] = rec; return; }
      if (cur.pinned && !rec.pinned) { cur.specs = (cur.specs || []).concat(rec.spec || []); cur.dev = cur.dev && rec.dev; return; }
      if (!cur.fromLock && rec.fromLock) { rec.specs = cur.specs || []; acc[key] = rec; return; }
      cur.dev = cur.dev && rec.dev;
      cur.direct = cur.direct || rec.direct;
    }

    (files || []).forEach(function (f) {
      var content = nz(f.content == null ? f.current : f.content);
      if (!content.trim()) return;
      var kind = depKindOf(f.path);
      if (!kind) return;
      var res;
      try { res = parseDependencyFile(kind, content, f.path); }
      catch (e) { errors.push({ path: f.path, error: "مش قادر أقرا الملف" }); return; }

      if (res.error) errors.push({ path: f.path, error: res.error });
      if (!res.packages.length && !res.unpinned.length) return;

      manifests.push({ path: f.path, kind: kind, pinned: res.packages.length, unpinned: res.unpinned.length });
      res.packages.forEach(function (p) { addPkg(p); counts[p.ecosystem] = (counts[p.ecosystem] || 0) + 1; });
      res.unpinned.forEach(function (p) { unpinned.push(p); });
    });

    var packages = order.map(function (k) { return acc[k]; });

    /* لو الحزمة معلنة مباشرة في مانيفست، فهي مباشرة حتى لو القفل مالوش بيها
       علامة مباشرة (التجميع بيضيّع العلامة دي). */
    var directSet = {};
    unpinned.forEach(function (u) { directSet[u.ecosystem + "|" + u.name.toLowerCase()] = true; });
    packages.forEach(function (p) {
      if (directSet[p.ecosystem + "|" + p.name.toLowerCase()]) p.direct = true;
    });

    var capped = packages.length > DEP_LIMIT;
    if (capped) packages = packages.slice(0, DEP_LIMIT);

    var byEco = {};
    packages.forEach(function (p) { byEco[p.ecosystem] = (byEco[p.ecosystem] || 0) + 1; });

    var line = "";
    if (!manifests.length && !errors.length) line = "مفيش ملف اعتماديات في الملفات اللي فحصتها (package.json، package-lock.json، requirements.txt، composer.json/lock، pubspec.yaml/lock، go.mod).";
    else if (!packages.length && unpinned.length) line = "فيه " + arCount(unpinned.length, "library") + " بإصدار مفتوح ومفيش إصدار مثبت، فمفيش حاجة تتفحص على OSV لحد ما تثبّت الإصدارات.";
    else if (packages.length) line = "قرأت " + arCount(manifests.length, "file") + " اعتماديات: " + arCount(packages.length, "library") + " بإصدار مثبت" + (unpinned.length ? "، و" + arCount(unpinned.length, "library") + " بإصدار مفتوح" : "") + (capped ? " (فوق السقف، عرضنا أول " + DEP_LIMIT + ")" : "") + ".";

    return {
      packages: packages,
      unpinned: unpinned,
      manifests: manifests,
      errors: errors,
      capped: capped,
      limit: DEP_LIMIT,
      counts: { total: packages.length, unpinned: unpinned.length, byEcosystem: byEco, manifests: manifests.length },
      line: line
    };
  }

  /* ملاحظات الاعتماديات: إصدار مفتوح أو ملف مش مقروء. دول ملاحظات منفصلة
     عن الثغرات، وكل واحدة سببها مكتوب. */
  function dependencyIssues(deps) {
    var out = [];
    if (!deps) return out;

    (deps.errors || []).forEach(function (e) {
      out.push({
        id: uid("dep") + "|err|" + nz(e.path),
        rule: "dep-unreadable", ruleTitle: "ملف اعتماديات مش مقروء",
        path: nz(e.path), line: 0, severity: SEV_LOW, category: "quality",
        note: true, confidence: "review", confidenceLabel: CONF_LABEL.review,
        problem: "«" + baseName(e.path) + "» مش مقروء: " + nz(e.error),
        why: "ملف الاعتماديات اللي مش مقروء معناه إن المكتبات اللي جواه مش داخلة في الفحص، ومش بنخترع نتيجة بدل اللي مش مقروء.",
        fix: "اتأكد إن الملف JSON/YAML صالح وبعدها أعد الفحص.",
        before: "", after: "", owasp: "A06:2021 Vulnerable and Outdated Components", asvs: "V14.2",
        evidence: { line: 0, snippet: baseName(e.path), reason: nz(e.error) },
        source: "sca", status: "open", verification: null
      });
    });

    (deps.manifests || []).forEach(function (m) {
      var list = (deps.unpinned || []).filter(function (u) { return u.manifest === m.path; });
      if (!list.length) return;
      var names = list.slice(0, 6).map(function (u) { return u.name + (u.spec ? " " + u.spec : ""); });
      out.push({
        id: uid("dep") + "|open|" + nz(m.path),
        rule: "dep-unpinned", ruleTitle: "مكتبة بإصدار مفتوح",
        path: nz(m.path), line: 0, severity: SEV_LOW, category: "quality",
        note: true, confidence: "review", confidenceLabel: CONF_LABEL.review,
        problem: "«" + baseName(m.path) + "» فيه " + arCount(list.length, "library") + " بإصدار مفتوح/غير مثبت: " + names.join("، ") + (list.length > names.length ? " وغيرهم" : ""),
        why: "المكتبة اللي إصدارها مدى (زي ^4.17.0) مش مثبتة، فمينفعش نقول إن الإصدار المعين فيها مصاب أو سليم. لازم تثبيت الأول (ملف قفل أو إصدار رقمه كامل) عشان الفحص يبقى حقيقي مش تخمين.",
        fix: "ثبّت الإصدارات: npm/yarn/composer بيتولّد ملف قفل مع first install، وFlutter بيتولّد pubspec.lock مع flutter pub get. أو اكتب إصدار رقمه كامل بدل ^/~.",
        before: "", after: "", owasp: "A06:2021 Vulnerable and Outdated Components", asvs: "V14.2",
        evidence: {
          line: 0,
          snippet: names.slice(0, 4).join("\n"),
          reason: "الإصدارات دي مدى مش رقم مثبت، فمابنستعلمش بيها من قاعدة OSV. ملاحظة منفصلة عن الثغرات."
        },
        source: "sca", status: "open", verification: null
      });
    });

    return out;
  }

  /* ====================== v1.6: أولويات الإصلاح ====================== */

  /* ترتيب واحد لكل النتايج (كود + مكتبات + رابط): أول حاجة «مؤكد وعالي»،
     وبعدها المتوسط، وبعدها المنخفض، والملاحظات آخر القائمة. الترتيب ده
     مش ذوق: كل درجة ليها سبب مكتوب، وأول عنصر بيتعرض كـ«ابدأ من هنا». */

  var PRIORITY_BANDS = [
    { key: "high", label: "خطورة عالية" },
    { key: "medium", label: "خطورة متوسطة" },
    { key: "low", label: "خطورة منخفضة" },
    { key: "note", label: "ملاحظات (مش ثغرات)" }
  ];

  function confRank(conf) {
    if (conf === "confirmed") return 0;
    if (conf === "likely") return 1;
    return 2;
  }

  function sourceRank(src) {
    if (src === "local") return 0;
    if (src === "sca") return 1;
    if (src === "apk") return 2;
    if (src === "url") return 3;
    if (src === "ai") return 4;
    return 5;
  }

  function priorityReasonOf(band, issue) {
    var conf = issue.confidenceLabel || CONF_LABEL[issue.confidence] || CONF_LABEL.review;
    if (band === 3) return "ملاحظة، مش ثغرة (" + conf + ")، فبتتنقل لآخر القائمة.";
    var sev = band === 0 ? "عالية" : band === 1 ? "متوسطة" : "منخفضة";
    var src = issue.source === "sca" ? "مكتبة معروفة الثغرة (OSV)"
      : issue.source === "apk" ? "من فحص APK"
      : issue.source === "url" ? "من فحص الرابط"
      : issue.source === "ai" ? "من مراجعة الـ AI"
      : "من الكود";
    return "خطورة " + sev + " · " + conf + " · " + src + "، وترتيبها جاي من الخطورة ثم الثقة.";
  }

  function priorities(issues) {
    var open = (issues || []).filter(function (i) {
      return i && i.status !== "fixed_verified" && i.status !== "fixed_unverified";
    });

    var rows = open.map(function (i) {
      var band = i.note ? 3 : (i.severity === SEV_HIGH ? 0 : i.severity === SEV_MED ? 1 : 2);
      return {
        issue: i,
        band: band,
        bandKey: PRIORITY_BANDS[band].key,
        bandLabel: PRIORITY_BANDS[band].label,
        conf: confRank(i.confidence),
        src: sourceRank(i.source),
        reason: priorityReasonOf(band, i)
      };
    });

    rows.sort(function (a, b) {
      if (a.band !== b.band) return a.band - b.band;
      if (a.conf !== b.conf) return a.conf - b.conf;
      if (a.src !== b.src) return a.src - b.src;
      var pa = nz(a.issue.path), pb = nz(b.issue.path);
      if (pa !== pb) return pa < pb ? -1 : 1;
      return (a.issue.line || 0) - (b.issue.line || 0);
    });

    rows.forEach(function (r, i) { r.rank = i + 1; });

    var counts = { high: 0, medium: 0, low: 0, notes: 0 };
    rows.forEach(function (r) {
      if (r.band === 0) counts.high++;
      else if (r.band === 1) counts.medium++;
      else if (r.band === 2) counts.low++;
      else counts.notes++;
    });

    return { list: rows, counts: counts, startHere: startHereOf(rows) };
  }

  function startHereOf(rows) {
    if (!rows.length) {
      return { rank: 0, issue: null, line: "مفيش نتايج لسه، فمفيش أولوية." };
    }
    var first = rows.filter(function (r) { return r.band < 3; })[0];
    if (!first) {
      return {
        rank: 0,
        issue: null,
        line: "مفيش ثغرة مفتوحة تستاهل البدء بيها: القائمة كلها " + arCount(rows.length, "note") + " ملاحظة/بند مراجعة."
      };
    }
    var i = first.issue;
    return {
      rank: first.rank,
      issue: i,
      line: "ابدأ من هنا: " + nz(i.problem) + " · " + nz(i.path) + (i.line ? ":" + i.line : "") +
        " (" + first.reason.replace(/\.$/, "") + ")"
    };
  }

  /* --------------------------- ردود الـ AI --------------------------- */

  function extractJsonArray(text) {
    var t = nz(text).trim();
    t = t.replace(/^```(?:json|JSON)?\s*/i, "").replace(/```\s*$/, "").trim();
    var start = t.indexOf("["), end = t.lastIndexOf("]");
    if (start === -1 || end === -1 || end < start) return null;
    try { return JSON.parse(t.slice(start, end + 1)); } catch (e) { return null; }
  }

  function validateAiIssues(raw, fallbackPath) {
    if (!Array.isArray(raw)) return { issues: [], rejected: 0, invalid: true };
    var out = [], rejected = 0;
    raw.forEach(function (it) {
      if (!it || typeof it !== "object") { rejected++; return; }
      var problem = typeof it.problem === "string" ? it.problem.trim() : "";
      var fix = typeof it.fix === "string" ? it.fix.trim() : "";
      var why = typeof it.why === "string" ? it.why.trim() : "";
      if (!problem || !fix) { rejected++; return; }
      var line = parseInt(it.line, 10);
      if (!isFinite(line) || line < 0) line = 0;
      var rid = typeof it.rule === "string" ? it.rule.trim() : "";
      var known = rid && ruleById(rid);
      out.push({
        id: uid("a"),
        path: typeof it.file === "string" && it.file.trim() ? safePath(it.file.trim()) : fallbackPath,
        line: line,
        severity: normalizeSeverity(it.severity),
        category: known ? known.category : normalizeCategory(it.category),
        rule: known ? known.id : "ai",
        ruleTitle: known ? known.title : "مراجعة الـ AI",
        owasp: typeof it.owasp === "string" && it.owasp.trim() ? it.owasp.trim().slice(0, 80) : (known ? known.owasp || "" : ""),
        asvs: known ? known.asvs || "" : "",
        problem: problem.slice(0, 400),
        why: why.slice(0, 1500),
        fix: fix.slice(0, 4000),
        before: typeof it.before === "string" ? it.before.replace(/\s+$/, "") : "",
        after: typeof it.after === "string" ? it.after.replace(/\s+$/, "") : "",
        confidence: "likely",
        confidenceLabel: CONF_LABEL.likely,
        evidence: {
          line: line,
          snippet: (typeof it.before === "string" ? it.before.replace(/\s+$/, "") : "").slice(0, 240),
          reason: why ? why.slice(0, 300) : "مراجعة الـ AI للملف — محتاجة تأكيد بشري قبل ما تعتبرها ثغرة."
        },
        source: "ai",
        status: "open",
        verification: null
      });
    });
    return { issues: out, rejected: rejected, invalid: false };
  }

  /* ------------------------------ الفرق ------------------------------ */

  function diffLines(oldText, newText) {
    var a = splitLines(oldText), b = splitLines(newText);
    var n = a.length, m = b.length;

    if (n * m > 400000) {
      var quick = [];
      for (var i = 0; i < n; i++) quick.push({ type: "-", text: a[i], aLine: i + 1, bLine: 0 });
      for (var j = 0; j < m; j++) quick.push({ type: "+", text: b[j], aLine: 0, bLine: j + 1 });
      return quick;
    }

    var dp = new Array(n + 1);
    for (var r = 0; r <= n; r++) dp[r] = new Uint32Array(m + 1);
    for (var x = n - 1; x >= 0; x--) {
      for (var y = m - 1; y >= 0; y--) {
        dp[x][y] = a[x] === b[y] ? dp[x + 1][y + 1] + 1 : Math.max(dp[x + 1][y], dp[x][y + 1]);
      }
    }

    var ops = [], p = 0, q = 0;
    while (p < n && q < m) {
      if (a[p] === b[q]) { ops.push({ type: " ", text: a[p], aLine: p + 1, bLine: q + 1 }); p++; q++; }
      else if (dp[p + 1][q] >= dp[p][q + 1]) { ops.push({ type: "-", text: a[p], aLine: p + 1, bLine: 0 }); p++; }
      else { ops.push({ type: "+", text: b[q], aLine: 0, bLine: q + 1 }); q++; }
    }
    while (p < n) { ops.push({ type: "-", text: a[p], aLine: p + 1, bLine: 0 }); p++; }
    while (q < m) { ops.push({ type: "+", text: b[q], aLine: 0, bLine: q + 1 }); q++; }
    return ops;
  }

  /* --------------------------- تطبيق + تحقق --------------------------- */

  function targetText(issue, file) {
    var before = nz(issue.before).replace(/\s+$/, "");
    if (before.trim()) return before;
    var src = nz(file && (file.original != null ? file.original : file.current));
    return lineAt(src, issue.line).replace(/\s+$/, "");
  }

  function applyFix(issue, file, newText) {
    var cur = nz(file.current);
    var target = targetText(issue, file);
    if (!target.trim()) {
      return { ok: false, reason: "مش قادر أحدد الكود الأصلي اللي هيتغير. افتح خيار التعديل اليدوي واكتب السطر بنفسك." };
    }
    var idx = cur.indexOf(target);
    if (idx === -1) {
      return { ok: false, reason: "مش لاقي نفس الكود في النسخة الحالية من الملف (يمكن اتعدّل قبل كده أو المسافات مختلفة)." };
    }
    var content = cur.slice(0, idx) + nz(newText) + cur.slice(idx + target.length);
    return {
      ok: true,
      content: content,
      line: cur.slice(0, idx).split("\n").length,
      ambiguous: cur.indexOf(target, idx + 1) !== -1,
      previous: cur
    };
  }

  function findingsForRule(issue, files) {
    var projectish = false;
    if (RULES) RULES.projects.forEach(function (r) { if (r.id === issue.rule) projectish = true; });
    if (projectish) {
      return projectScan(files || []).filter(function (x) { return x.rule === issue.rule; });
    }
    var f = null;
    (files || []).forEach(function (x) { if (x.path === issue.path) f = x; });
    if (!f) return [];
    return scanFile({ path: f.path, content: nz(f.current) }, issue.rule);
  }

  function securityRulesOf(file) {
    var set = {};
    scanFile({ path: file.path, content: nz(file.current) }).forEach(function (i) {
      if (i.category === "security") set[i.rule] = true;
    });
    return Object.keys(set);
  }

  function similarProblem(a, b) {
    function words(s) {
      return nz(s).toLowerCase()
        .replace(/[\u064B-\u0652]/g, "")
        .replace(/[^\p{L}\p{N}\s]/gu, " ")
        .split(/\s+/)
        .filter(function (w) { return w.length > 2; });
    }
    var wa = words(a), wb = words(b);
    if (!wa.length || !wb.length) return false;
    var setB = {};
    wb.forEach(function (w) { setB[w] = true; });
    var common = 0;
    wa.forEach(function (w) { if (setB[w]) common++; });
    return common / Math.min(wa.length, wb.length) >= 0.45;
  }

  async function verifyFix(issue, files, opts) {
    opts = opts || {};
    var steps = [];
    var file = null;
    (files || []).forEach(function (x) { if (x.path === issue.path) file = x; });
    var cur = file ? nz(file.current) : "";
    var after = nz(issue.appliedAfter).replace(/\s+$/, "");

    var previous = nz(opts.previousContent);
    var changed = !!file && cur !== previous;
    var placed = after ? cur.indexOf(after) !== -1 : changed;
    steps.push({
      id: "place",
      label: "الكود اتغير في المكان الصح",
      ok: changed && placed,
      detail: !file ? "الملف مش موجود."
        : !changed ? "الملف ما اتغيرش."
          : placed ? ("الإصلاح الجديد موجود في الملف عند نطاق التعديل." + (opts.ambiguous ? " (نفس السطر كان متكرر، واتعدل أول موضع بس)" : ""))
            : "الكود الجديد مش ظاهر في الملف."
    });

    var win = 4 + after.split("\n").length;

    if (issue.source === "ai") {
      var aiStep = { id: "same", label: "إعادة مراجعة بالـ AI للنسخة المعدلة", ok: null, detail: "الـ AI مش متاح، التحقق المحلي هو اللي اتعمل." };
      if (typeof opts.aiReview === "function" && file) {
        try {
          var aiIssues = await opts.aiReview(file);
          var still = (aiIssues || []).filter(function (x) {
            return similarProblem(x.problem, issue.problem) && (Math.abs((x.line || 0) - (issue.line || 0)) <= win || !x.line);
          });
          aiStep.ok = still.length === 0;
          aiStep.detail = still.length
            ? "الـ AI لسه شايف نفس المشكلة: " + nz(still[0].problem).slice(0, 120)
            : "الـ AI راجع الملف المعدل ومشافش نفس المشكلة تاني.";
        } catch (e) {
          aiStep.ok = null;
          aiStep.detail = "مراجعة الـ AI ما تمتش (" + friendlyError(e, "السبب مش واضح") + ")، والتحقق المحلي هو اللي اتعمل.";
        }
      }
      steps.push(aiStep);

      var localNear = file ? scanFile({ path: issue.path, content: cur }).filter(function (x) {
        return x.category === "security" && Math.abs((x.line || 0) - (issue.line || 0)) <= win;
      }) : [];
      steps.push({
        id: "local-cross",
        label: "فحص محلي لنفس المكان بعد التعديل",
        ok: localNear.length === 0,
        detail: localNear.length
          ? "فيه " + arCount(localNear.length, "note") + " أمنية قريبة: " + nz(localNear[0].problem).slice(0, 90)
          : "مفيش أي ملاحظة أمنية محلية في نطاق التعديل."
      });
    } else {
      var again = findingsForRule(issue, files);
      var near = again.filter(function (h) { return Math.abs((h.line || 0) - (issue.line || 0)) <= win; });
      var elsewhere = again.filter(function (h) { return Math.abs((h.line || 0) - (issue.line || 0)) > win; });
      steps.push({
        id: "same",
        label: "الثغرة نفسها (" + ruleLabel(issue.rule) + ") اتفحصت تاني",
        ok: near.length === 0,
        detail: near.length
          ? "لسه موجودة عند سطر " + near[0].line + ": " + nz(near[0].problem).slice(0, 90)
          : "مفيش أي أثر ليها في نطاق التعديل." + (elsewhere.length ? " فيه نفس النوع في مكان تاني في الملف (سطر " + elsewhere[0].line + ")، ومش جزء من التعديل ده." : "")
      });
    }

    var baseline = opts.baselineRules || [];
    var current = securityRulesOf(file || { path: issue.path, current: cur });
    var fresh = current.filter(function (k) { return baseline.indexOf(k) === -1 && k !== issue.rule; });
    steps.push({
      id: "new",
      label: "مفيش ثغرة جديدة اتولدت من الإصلاح",
      ok: fresh.length === 0,
      detail: fresh.length
        ? "ظهرت أنواع أمان جديدة في الملف: " + fresh.map(ruleLabel).join("، ")
        : "قواعد الأمان في الملف زي ما كانت، مفيش نوع جديد ظهر."
    });

    var failed = steps.filter(function (s) { return s.ok === false; });
    var inconclusive = steps.some(function (s) { return s.ok === null; });
    var status = failed.length || inconclusive ? "fixed_unverified" : "fixed_verified";
    var summary = failed.length
      ? "اتعدل الملف، بس التحقق先生说 لأ: " + failed.map(function (s) { return s.label; }).join(" + ")
      : inconclusive
        ? "اتعدل الملف، والفحص المحلي مش لاقي الثغرة في مكان التعديل، بس خطوة مراجعة الـ AI ما تمتش، فمحتاج مراجعة بشرية قبل ما تعتبرها مقفولة."
        : "اتعدل الملف، وأعدت فحص " + (issue.category === "security" ? "الثغرة" : "المشكلة") + " على النسخة الجديدة: اختفت، والكود اتغير في المكان الصح، ومفيش نوع جديد ظهر.";

    return { status: status, steps: steps, summary: summary, at: new Date().toISOString() };
  }

  /* -------------------------------- zip -------------------------------- */

  var CRC_TABLE = (function () {
    var t = new Uint32Array(256);
    for (var n = 0; n < 256; n++) {
      var c = n;
      for (var k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      t[n] = c >>> 0;
    }
    return t;
  })();

  function crc32(bytes) {
    var c = 0xFFFFFFFF;
    for (var i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
  }

  function dosTime(d) {
    return {
      time: ((d.getHours() & 31) << 11) | ((d.getMinutes() & 63) << 5) | ((d.getSeconds() / 2) & 31),
      date: (((d.getFullYear() - 1980) & 127) << 9) | (((d.getMonth() + 1) & 15) << 5) | (d.getDate() & 31)
    };
  }

  function toZip(files, when) {
    var dt = dosTime(when || new Date());
    var enc = new TextEncoder();
    var chunks = [], central = [], offset = 0;

    (files || []).forEach(function (f) {
      var name = enc.encode(safePath(f.path));
      var data = enc.encode(nz(f.content));
      var crc = crc32(data);

      var lh = new Uint8Array(30 + name.length);
      var lv = new DataView(lh.buffer);
      lv.setUint32(0, 0x04034b50, true);
      lv.setUint16(4, 20, true);
      lv.setUint16(6, 0x0800, true);
      lv.setUint16(8, 0, true);
      lv.setUint16(10, dt.time, true);
      lv.setUint16(12, dt.date, true);
      lv.setUint32(14, crc, true);
      lv.setUint32(18, data.length, true);
      lv.setUint32(22, data.length, true);
      lv.setUint16(26, name.length, true);
      lv.setUint16(28, 0, true);
      lh.set(name, 30);
      chunks.push(lh, data);

      var ch = new Uint8Array(46 + name.length);
      var cv = new DataView(ch.buffer);
      cv.setUint32(0, 0x02014b50, true);
      cv.setUint16(4, 20, true);
      cv.setUint16(6, 20, true);
      cv.setUint16(8, 0x0800, true);
      cv.setUint16(10, 0, true);
      cv.setUint16(12, dt.time, true);
      cv.setUint16(14, dt.date, true);
      cv.setUint32(16, crc, true);
      cv.setUint32(20, data.length, true);
      cv.setUint32(24, data.length, true);
      cv.setUint16(28, name.length, true);
      cv.setUint32(42, offset, true);
      ch.set(name, 46);
      central.push(ch);

      offset += lh.length + data.length;
    });

    var centralSize = 0;
    central.forEach(function (c) { centralSize += c.length; });

    var eocd = new Uint8Array(22);
    var ev = new DataView(eocd.buffer);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(8, central.length, true);
    ev.setUint16(10, central.length, true);
    ev.setUint32(12, centralSize, true);
    ev.setUint32(16, offset, true);

    var all = chunks.concat(central, [eocd]);
    var total = 0;
    all.forEach(function (p) { total += p.length; });
    var out = new Uint8Array(total);
    var pos = 0;
    all.forEach(function (p) { out.set(p, pos); pos += p.length; });
    return out;
  }

  /* ------------------------------ التقرير ------------------------------ */

  /* جمع عربي للأعداد: 1 مشكلة واحدة، 2 مشكلتين، 3 مشاكل، 11 مشكلة. */
  var AR_UNITS = {
    issue: ["مشكلة واحدة", "مشكلتين", "مشاكل", "مشكلة"],
    note: ["ملاحظة واحدة", "ملاحظتين", "ملاحظات", "ملاحظة"],
    file: ["ملف واحد", "ملفين", "ملفات", "ملف"],
    line: ["سطر واحد", "سطرين", "سطور", "سطر"],
    result: ["نتيجة واحدة", "نتيجتين", "نتائج", "نتيجة"],
    fix: ["إصلاح واحد", "إصلاحين", "إصلاحات", "إصلاح"],
    warning: ["تنبيه واحد", "تنبيهين", "تنبيهات", "تنبيه"],
    error: ["خطأ واحد", "خطأين", "أخطاء", "خطأ"],
    path: ["مسار واحد", "مسارين", "مسارات", "مسار"],
    script: ["سكربت واحد", "سكربتين", "سكربتات", "سكربت"],
    cookie: ["كوكي واحدة", "كوكيتين", "كوكيز", "كوكي"],
    library: ["مكتبة واحدة", "مكتبتين", "مكتبات", "مكتبة"],
    package: ["حزمة واحدة", "حزمتين", "حزم", "حزمة"],
    domain: ["نطاق واحد", "نطاقين", "نطاقات", "نطاق"]
  };

  function arCount(n, unit) {
    var forms = AR_UNITS[unit] || AR_UNITS.issue;
    n = Math.abs(parseInt(n, 10) || 0);
    if (n === 1) return forms[0];
    if (n === 2) return forms[1];
    if (n >= 3 && n <= 10) return n + " " + forms[2];
    return n + " " + forms[3];
  }

  function sourceLabel(src) {
    if (src === "ai") return "مراجعة AI";
    if (src === "url") return "فحص الرابط";
    if (src === "sca") return "فحص المكتبات (OSV)";
    if (src === "apk") return "فحص APK";
    return "فحص محلي";
  }

  function fmtDate(d) {
    var x = d || new Date();
    function two(n) { return n < 10 ? "0" + n : "" + n; }
    return x.getFullYear() + "-" + two(x.getMonth() + 1) + "-" + two(x.getDate()) + " " + two(x.getHours()) + ":" + two(x.getMinutes());
  }

  function buildReport(state) {
    var files = state.files || [];
    var apkIssues = (state.apk && state.apk.issues) ? state.apk.issues : [];
    var issues = (state.issues || []).slice().concat(apkIssues);
    var stats = statsOf(files, issues);
    var verified = issues.filter(function (i) { return i.status === "fixed_verified"; });
    var unverified = issues.filter(function (i) { return i.status === "fixed_unverified"; });
    var rest = issues.filter(function (i) { return i.status !== "fixed_verified" && i.status !== "fixed_unverified"; });
    var sec = rest.filter(function (i) { return i.category === "security" && !i.note; });
    var qual = rest.filter(function (i) { return i.category !== "security" && !i.note; });
    var notes = rest.filter(function (i) { return !!i.note; });
    var meta = RULES ? RULES.meta : {};

    function bySev(list, sev) { return list.filter(function (i) { return i.severity === sev; }).length; }
    function lineOf(i) { return (i.path || i.where || "الرابط") + (i.line ? ":" + i.line : ""); }

    var L = [];
    L.push("# تقرير فاحص");
    L.push("");
    L.push("- التاريخ: " + fmtDate(new Date()));
    L.push("- الملفات المفحوصة: " + stats.files + " ملف، " + stats.lines + " سطر");
    L.push("- قائمة الفحوصات: " + nz(meta.name) + " إصدار " + nz(meta.version) + "، آخر تحديث " + nz(meta.updatedAt));
    L.push("- طرق الفحص: فحص محلي ساكن في المتصفح" + (state.ai && state.ai.status === "done" ? " + مراجعة بالـ AI على نفس القائمة" : " (الـ AI مش راجع في الجلسة دي)") + (state.urlScan ? " + فحص رابط" : "") + (state.apk ? " + فحص APK محلي" : ""));
    L.push("");
    L.push("## الملخص");
    L.push("");
    L.push("- ثغرات أمنية مفتوحة: " + sec.length + " (عالي " + bySev(sec, SEV_HIGH) + "، متوسط " + bySev(sec, SEV_MED) + "، منخفض " + bySev(sec, SEV_LOW) + ")");
    L.push("- مشاكل جودة مفتوحة: " + qual.length);
    L.push("- ملاحظات وبنود محتاجة مراجعة (مش ثغرات): " + notes.length +
      (notes.length ? " — منها " + notes.filter(function (i) { return i.confidence === "review"; }).length + " محتاجة مراجعة بشرية" : ""));
    L.push("- مقفولة ومتأكد منها بعد إعادة الفحص: " + verified.length);
    L.push("- اتعدلت بس محتاجة مراجعة: " + unverified.length);
    L.push("");

    /* أولويات الإصلاح: ترتيب واحد لكل المصادر (كود + مكتبات + رابط) */
    var pr = priorities(issues);
    L.push("## أولويات الإصلاح");
    L.push("");
    L.push(pr.startHere.line);
    L.push("");
    if (pr.list.length) {
      L.push("- الترتيب حسب الأثر: مؤكد-وعالي أولًا، ثم المتوسط، ثم المنخفض، والملاحظات آخر القائمة.");
      L.push("- العدد: عالي " + pr.counts.high + "، متوسط " + pr.counts.medium + "، منخفض " + pr.counts.low + "، ملاحظات " + pr.counts.notes + "");
      L.push("");
      pr.list.slice(0, 12).forEach(function (row) {
        L.push(row.rank + ". [" + row.issue.severity + "] " + lineOf(row.issue) + " - " + row.issue.problem);
        L.push("   السبب: " + row.reason);
      });
      if (pr.list.length > 12) L.push("… و" + (pr.list.length - 12) + " نتيجة تانية تحت في التقرير.");
      L.push("");
    }

    /* فحص المكتبات */
    if (state.deps || state.sca) {
      var deps = state.deps || null;
      var sca = state.sca || null;
      L.push("## فحص المكتبات (SCA)");
      L.push("");
      if (deps) {
        L.push("- ملفات الاعتماديات: " + (deps.manifests || []).map(function (m) { return m.path; }).join("، ") || "مفيش" );
        L.push("- مكتبات بإصدار مثبت: " + ((deps.counts && deps.counts.total) || 0));
        L.push("- مكتبات بإصدار مفتوح (ملاحظة): " + ((deps.counts && deps.counts.unpinned) || 0));
        if (deps.line) L.push("- الخلاصة: " + deps.line);
      }
      if (sca) {
        L.push("- قاعدة البيانات: OSV العامة (api.osv.dev)، وقت التحقق: " + nz(sca.checkedAt));
        L.push("- النتيجة: " + nz(sca.line));
        if (sca.verified === false) L.push("- تحذير: التحقق مش حاصل، فالنتايج هنا مفيش حكم منها على المكتبات.");
      } else {
        L.push("- التحقق من الثغرات المعروفة (OSV) ما اتعملش في الجلسة دي، ففي إيه إلا الملاحظات المحلية (إصدار مفتوح/ملف مش مقروء).");
      }
      L.push("");
    }

    var done = issues.filter(function (i) { return i.verification; });
    L.push("## إعادة الفحص بعد الإصلاح");
    L.push("");
    if (!done.length) {
      L.push("مفيش إصلاحات اتطبقت في الجلسة دي، فمفيش إعادة فحص.");
      L.push("");
    } else {
      done.forEach(function (i) {
        L.push("### " + lineOf(i) + " - " + (STATUS_LABEL[i.status] || i.status));
        L.push("");
        L.push("الناتج: " + nz(i.verification.summary));
        L.push("");
        (i.verification.steps || []).forEach(function (s) {
          var mark = s.ok === true ? "[تم]" : (s.ok === false ? "[فشل]" : "[متعذّر]");
          L.push("- " + mark + " " + s.label + ": " + s.detail);
        });
        L.push("");
      });
    }

    function section(title, list) {
      L.push("## " + title);
      L.push("");
      if (!list.length) { L.push("مفيش نتائج."); L.push(""); return; }
      list.forEach(function (i) {
        L.push("### [" + i.severity + "] " + lineOf(i) + " - " + i.problem);
        L.push("");
        L.push("- النوع: " + (i.category === "security" ? "أمان" : "جودة") + " | المصدر: " + sourceLabel(i.source) + " | الحالة: " + (STATUS_LABEL[i.status] || i.status));
        L.push("- الثقة في الحكم: " + (i.confidenceLabel || CONF_LABEL[i.confidence] || CONF_LABEL.review));
        if (i.evidence) {
          L.push("- الدليل: السطر " + (i.evidence.line || "—") + (i.evidence.snippet ? " · `" + i.evidence.snippet + "`" : ""));
          if (i.evidence.reason) L.push("- سبب الحكم: " + i.evidence.reason);
        }
        if (i.rule && i.rule !== "ai") L.push("- القاعدة: " + i.rule + (i.ruleTitle ? " (" + i.ruleTitle + ")" : ""));
        if (i.owasp) L.push("- OWASP: " + i.owasp);
        if (i.asvs) L.push("- ASVS: " + i.asvs);
        if (i.verification) L.push("- إعادة الفحص: " + i.verification.summary);
        if (i.why) { L.push(""); L.push("**ليه مشكلة:** " + i.why); }
        if (i.fix) { L.push(""); L.push("**الإصلاح المقترح:**"); L.push(""); L.push("```"); L.push(i.fix); L.push("```"); }
        L.push("");
      });
    }

    section("الثغرات الأمنية المفتوحة", sec);
    section("مشاكل الجودة المفتوحة", qual);
    if (notes.length) section("ملاحظات وبنود محتاجة مراجعة (مش ثغرات)", notes);
    if (verified.length || unverified.length) section("الإصلاحات اللي اتطبقت", verified.concat(unverified));

    if (state.urlScan && (state.urlScan.issues || state.urlScan.error)) {
      var us = state.urlScan;
      L.push("## فحص الرابط: " + nz(us.url));
      L.push("");
      L.push("- الحالة: " + (us.ok ? "اتفحص في " + fmtDate(us.scannedAt ? new Date(us.scannedAt) : new Date()) : "متعذّر: " + nz(us.error)));
      if (us.finalUrl && us.finalUrl !== us.url) L.push("- العنوان النهائي بعد التحويل: " + us.finalUrl);
      if (us.tech && us.tech.length) L.push("- التقنيات الظاهرة: " + us.tech.join("، "));
      L.push("");
      if (us.domain) {
        var dm = us.domain;
        function jn(list) { return (list && list.length) ? list.join("، ") : "مفيش"; }
        L.push("### نطاق الموقع (DNS/TLS/WHOIS/بريد)");
        L.push("");
        if (dm.dns) {
          L.push("- DNS: A " + jn(dm.dns.a) + " | AAAA " + jn(dm.dns.aaaa) + " | CNAME " + jn(dm.dns.cname));
          L.push("- MX " + jn(dm.dns.mx) + " | NS " + jn(dm.dns.ns) + " | CAA " + jn(dm.dns.caa));
          L.push("- TXT: " + ((dm.dns.txt || []).length ? dm.dns.txt.length + " سجل" : "مفيش"));
          L.push("- DNSSEC: " + nz(dm.dns.dnssecText || "مش قادر أتحقق"));
        } else {
          L.push("- DNS: مش قادر أتحقق");
        }
        if (dm.tls) {
          L.push("- TLS: " + (dm.tls.ok
            ? (nz(dm.tls.protocol) + " · الجهة: " + nz(dm.tls.issuer) + " · بينتهي: " + nz(dm.tls.validTo) + " · باقي " + nz(dm.tls.daysLeft) + " يوم" + (dm.tls.hostnameMatch === false ? " · الاسم مش مطابق" : ""))
            : "مش قادر أقرا الشهادة: " + nz(dm.tls.error || "سبب غير معروف")));
        }
        if (dm.whois) {
          L.push("- WHOIS: " + (dm.whois.ok
            ? ("المسجل: " + nz(dm.whois.registrar || "مش متاح") + " · التسجيل: " + nz(dm.whois.created || "مش متاح") + " · الانتهاء: " + nz(dm.whois.expires || "مش متاح") + (dm.whois.ageText ? " · العمر: " + dm.whois.ageText : ""))
            : "مش قادر أتحقق: " + nz(dm.whois.error || "السبب غير معروف")));
        }
        if (dm.email) {
          L.push("- SPF: " + nz(dm.email.spfText || "مش متاح"));
          L.push("- DMARC: " + nz(dm.email.dmarcText || "مش متاح"));
          L.push("- DKIM: " + nz(dm.email.dkimText || "مش متاح"));
        }
        if (dm.server) {
          L.push("- السيرفر: " + nz(dm.server.server || "مش معلن") + (dm.server.poweredBy ? " · X-Powered-By: " + dm.server.poweredBy : "") + (dm.server.ip ? " · IP: " + dm.server.ip : "") + (dm.server.country ? " · البلد: " + dm.server.country : ""));
        }
        L.push("");
      }
      (us.issues || []).forEach(function (i) {
        L.push("### [" + i.severity + "] " + i.problem);
        L.push("");
        L.push("- الحالة: " + ((us.statuses && us.statuses[i.id]) || "مفتوحة") + " | المصدر: " + (i.source === "ai" ? "مراجعة AI للـ JS" : "فحص الرابط"));
        if (i.confidenceLabel) L.push("- الثقة في الحكم: " + i.confidenceLabel);
        if (i.owasp) L.push("- OWASP: " + i.owasp);
        if (i.asvs) L.push("- ASVS: " + i.asvs);
        if (i.why) { L.push(""); L.push("**ليه:** " + i.why); }
        if (i.fix) { L.push(""); L.push("**الإصلاح:**"); L.push(""); L.push("```"); L.push(i.fix); L.push("```"); }
        L.push("");
      });
      if (us.verification && us.verification.length) {
        L.push("### إعادة فحص الرابط");
        L.push("");
        us.verification.forEach(function (v) { L.push("- " + v.label + ": " + v.detail); });
        L.push("");
      }
    }

    if (state.apk) {
      var a = state.apk;
      var am = a.manifest || {};
      L.push("## فحص APK");
      L.push("");
      L.push("- الملف: " + nz(a.fileName || "(بدون اسم)") + " · الحجم: " + nz(a.size) + " بايت · مدخلات ZIP: " + nz(a.entryCount));
      L.push("- SHA-256: " + nz(a.sha256));
      if (am.packageName || am.versionName || am.versionCode != null) {
        L.push("- التطبيق: " + nz(am.packageName) + " · الإصدار " + nz(am.versionName || "—") + " (versionCode " + nz(am.versionCode != null ? am.versionCode : "—") + ")");
      }
      L.push("- SDK: min " + nz(am.minSdkVersion != null ? am.minSdkVersion : "—") + " · target " + nz(am.targetSdkVersion != null ? am.targetSdkVersion : "—") + " · compile " + nz(am.compileSdkVersion != null ? am.compileSdkVersion : "—"));
      L.push("- إعدادات: debuggable " + (am.debuggable ? "true" : "false") + " · allowBackup " + (am.allowBackup ? "true" : "false") + " · usesCleartextTraffic " + (am.usesCleartextTraffic ? "true" : "false") + (am.networkSecurityConfig ? " · networkSecurityConfig " + am.networkSecurityConfig : ""));
      if (a.components && a.components.counts) {
        var cc = a.components.counts;
        L.push("- المكوّنات: activities " + cc.activities + " · services " + cc.services + " · receivers " + cc.receivers + " · providers " + cc.providers + " · مصدَّر " + cc.exported + " (منها " + cc.exportedWithoutPermission + " بدون permission)");
      }
      if (a.permissions && a.permissions.length) {
        var dang = a.permissions.filter(function (p) { return p.dangerous; });
        L.push("- الصلاحيات: " + a.permissions.length + " (خطرة: " + (dang.map(function (p) { return p.name; }).join("، ") || "مفيش") + ")");
      }
      if (a.signature) {
        var sg = a.signature;
        L.push("- التوقيع: " + (sg.signed ? ("v1 " + (sg.v1 ? "موجود" : "لأ") + " · v2 " + (sg.v2 ? "موجود" : "لأ") + " · v3 " + (sg.v3 ? "موجود" : "لأ") + (sg.signingBlock ? " · APK Signing Block موجود" : " · مفيش APK Signing Block")) : "مفيش توقيع"));
        L.push("- صحة الشهادة: محتاج مراجعة — فاحص بيكشف وجود التوقيع وبصمة الملف بس، ومابيتحققش من سلسلة الشهادة ولا هوية الموقّع.");
      }
      if (a.libraries && a.libraries.length) L.push("- مكتبات مرصودة: " + a.libraries.map(function (x) { return x.name + " (" + x.category + ")"; }).join("، "));
      if (a.trackers && a.trackers.length) L.push("- متتبعات مرصودة: " + a.trackers.map(function (x) { return x.name + " (" + x.category + ")"; }).join("، "));
      if (a.manifestError) L.push("- المانيفست: " + a.manifestError);
      L.push("");
    }

    L.push("## حدود التقرير");
    L.push("");
    LIMIT_LINES.forEach(function (x) { L.push("- " + x); });
    L.push("");
    return L.join("\n");
  }

  /* ============================== v1.4 ============================== */

  /* حدود الأداة في مكان واحد: بتتطبع في التقريرين وفي صفحة «إزاي بيشتغل». */
  var LIMIT_LINES = [
    "الفحص المحلي ساكن: مفيش تشغيل للكود ولا محاكي ولا بناء APK ولا اختبار سلوك وقت التشغيل.",
    "مراجعة الـ AI بتقترح وممكن تغلط أو تفوّت، ومفيش ضمان إنها لقيت كل حاجة.",
    "فحص الرابط بيقرا الصفحة العامة والملفات المرتبطة بس، ومابيعديش صفحات محتاجة تسجيل دخول، ومش اختبار اختراق.",
    "الأداة مش بتنشر ولا بتعدّل أي حاجة على السيرفر: الإصلاح نسخة معدّلة تنزّلها وتنشرها بنفسك.",
    "حد الحجم: 32 ك.ب لملف .dart (شاشات Flutter أطول بطبيعتها) و24 ك.ب لباقي الملفات — وده إنذار جودة مش ثغرة.",
    "رفع مجلد مشروع بيتخطى node_modules و.git وbuild وdist وملفات القفل والملفات الثنائية تلقائيًا، واللي اتخطى مكتوب بالسبب.",
    "تحليل القيمة خطوة واحدة: اللي المحرك مش قادر يتبعه بيتعرض «مراجعة» مش ثغرة.",
    "فحص المكتبات (SCA) بيقرا اسم الحزمة وإصدارها بس من ملفات الاعتماديات، وبيسأل قاعدة OSV العامة. مفيش رفع لكودك ولا لملفاتك، واللي بيتبعت للحزمة هو اسمها وإصدارها ونظامها فقط.",
    "لو الشبكة أو OSV مش متاح، فحص المكتبات بيرجع سطر «مش قادر أتحقق دلوقتي» ومفيش أي نتيجة مخترعة.",
    "المكتبة اللي إصدارها مفتوح (^ أو ~ أو any) مابنسألش عنها OSV، لأن الاستعلام بإصدار مش مثبت حكم على حاجة غير موجودة. بتظهر كملاحظة منفصلة لحد ما تثبت إصدارها.",
    "مفيش DAST عدائي ومفيش اختبار اختراق: فاحص مابيبعتش payloads ومابيحاولش يستغل أي ثغرة، ومفيش PoC تلقائي. اللي بيحصله على الموقع قراءة عامة (GET) واستعلامات DNS/شهادة/RDAP بس.",
    "مفيش فحص منافذ: الأداة بتفتح اتصال واحد على 443 لقراءة الشهادة (وتقفله فورًا)، ومابتمسحش أي بورت تاني.",
    "DNSSEC وSPF وDMARC وCAA وDKIM بتتعرض من السجلات العامة زي ما هي. غيابها ملاحظة مش ثغرة، ولو مش قادر أقراها بتظهر «مش قادر أتحقق» مش تخمين.",
    "WHOIS بييجي من RDAP (السجل الرسمي) أولًا، ولو مش متاح بيجرّب WHOIS على المنفذ 43. البيانات الغايبة بتتكتب «مش متاحة» مش بتتخمّن.",
    "فحص الـ APK ساكن ومحلي بالكامل: بيقرا ZIP و AndroidManifest.xml و classes.dex والمكتبات جوه المتصفح، ومابيشغّلش التطبيق ومابيتصلش بأي سيرفر، والملف مايترفعش ولا بيتخزن في أي مكان.",
    "فحص الـ APK مايقراش شهادة التوقيع ولا بيتحقق من سلسلتها أو هوية الموقّع؛ بيكشف وجود توقيع v1 و APK Signing Block (v2/v3) وبصمة SHA-256 للـ APK كله بس، وأي حكم عن الشهادة نفسه «محتاج مراجعة».",
    "المكتبات والمتتبعات في الـ APK بتتعرف بأنماط أسماء معروفة في مسارات ZIP ونصوص classes.dex، فممكن تفوت مكتبة مخصصة أو متغلفة (obfuscated)، والنتيجة «مرصود» مش حكم نهائي."
  ];

  /* ------------------- استبعاد ملفات المشروع وقت الرفع ------------------- */

  /* كل سبب استبعاد وليه. الترتيب مهم: مجلد قبل امتداد. */
  var UPLOAD_SKIPS = [
    { id: "deps", label: "مكتبات خارجية", why: "كود مكتبات منزّلة، مش كود مشروعك", re: /(?:^|\/)(?:node_modules|bower_components|jspm_packages|vendor|\.venv|venv|site-packages|Pods)\//i },
    { id: "git", label: "تاريخ الريبو", why: "ملفات إدارة النسخ مش كود", re: /(?:^|\/)(?:\.git|\.hg|\.svn|\.bzr)\//i },
    { id: "build", label: "مخرجات بناء", why: "ناتج البناء، ومصدره هو اللي يتفحص", re: /(?:^|\/)(?:build|dist|out|\.next|\.nuxt|\.dart_tool|\.gradle|\.idea|\.vscode|target|coverage|\.cache|__pycache__|\.pytest_cache)\//i },
    { id: "lock", label: "ملفات قفل", why: "ملف قفل بيتولّد لوحده ومليان ضوضاء", re: /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|pubspec\.lock|composer\.lock|Gemfile\.lock|poetry\.lock|Cargo\.lock)$/i },
    { id: "binary", label: "ملفات ثنائية", why: "مش نص، فمفيش كود يتقرا", re: /\.(?:png|jpe?g|gif|webp|avif|bmp|ico|icns|tiff?|psd|ttf|otf|woff2?|eot|mp[34]|m4a|wav|ogg|flac|webm|mov|avi|mkv|zip|rar|7z|gz|tgz|bz2|xz|tar|jar|war|apk|aab|ipa|exe|dll|so|dylib|bin|pdf|docx?|xlsx?|pptx?|db|sqlite3?|class|pyc|o|a)$/i }
  ];

  function uploadSkipInfo(path) {
    var p = nz(path).replace(/\\/g, "/").replace(/^\.\//, "");
    for (var i = 0; i < UPLOAD_SKIPS.length; i++) {
      if (UPLOAD_SKIPS[i].re.test(p)) return UPLOAD_SKIPS[i];
    }
    return null;
  }

  /* سطر واحد يقول إيه اللي اتخطى وليه، مجموعة بالسبب. */
  function summarizeSkipped(skipped) {
    if (!skipped || !skipped.length) return "";
    var counts = {}, order = [];
    skipped.forEach(function (s) {
      var r = nz(s.reason) || "سبب تاني";
      if (counts[r] == null) { counts[r] = 0; order.push(r); }
      counts[r]++;
    });
    var parts = order.map(function (r) { return r + " " + counts[r]; });
    return "اتخطى " + arCount(skipped.length, "file") + " من غير ما تتفحص: " + parts.join("، ");
  }

  /* فلترة قائمة ملفات مرفوعة (ملف أو مجلد): استبعاد + حدود الحجم.
     بترجع الملفات اللي هتتفحص، واللي اتخطى مع سببه، وسطر ملخص عربي. */
  function filterUploads(list, limits) {
    limits = limits || {};
    var maxFile = limits.maxFile || 300 * 1024;
    var maxTotal = limits.maxTotal || 2 * 1024 * 1024;
    var keep = [], skipped = [], deps = [], total = 0, seen = {};

    (list || []).forEach(function (f) {
      if (!f) return;
      var path = nz(f.path || f.name).replace(/\\/g, "/").replace(/^\.\//, "");
      var content = nz(f.content);
      if (!path) { skipped.push({ path: "(بدون اسم)", reason: "اسم مش واضح" }); return; }
      if (seen[path]) { skipped.push({ path: path, reason: "مكرر" }); return; }

      var skip = uploadSkipInfo(path);
      var depFile = isDepFile(path);
      /* ملفات القفل بندخلها كاعتماديات مش ككود: محلل الاعتماديات بيقرا
         الإصدارات المثبتة، وقواعد الكود مش بتتطبق عليها. */
      if (skip && skip.id === "lock" && depFile) {
        if (content.trim()) { deps.push({ path: path, content: content, source: "deps" }); seen[path] = 1; total += content.length; }
        else skipped.push({ path: path, reason: "ملف فاضي" });
        return;
      }
      if (skip) { skipped.push({ path: path, reason: skip.label, why: skip.why }); return; }
      if (!content.trim()) { skipped.push({ path: path, reason: "ملف فاضي" }); return; }
      if (content.length > (depFile ? maxTotal : maxFile)) {
        skipped.push({ path: path, reason: "أكبر من الحد", why: "الحد " + Math.round((depFile ? maxTotal : maxFile) / 1024) + " ك.ب للملف، وحجمه " + Math.round(content.length / 1024) + " ك.ب" });
        return;
      }
      if (total + content.length > maxTotal) {
        skipped.push({ path: path, reason: "زيادة عن الحجم الكلي", why: "الحد الكلي " + Math.round(maxTotal / 1024 / 1024) + " م.ب" });
        return;
      }
      total += content.length;
      seen[path] = 1;
      keep.push({ path: path, content: content, source: f.source || "upload" });
    });

    return { files: keep, deps: deps, skipped: skipped, summary: summarizeSkipped(skipped) };
  }

  /* ------------------------ إعدادات المشروع (ملف واحد) ------------------------ */

  var SETTINGS_KIND = "fahes-project-settings";
  var SETTINGS_VERSION = 1;

  function buildSettings(state) {
    state = state || {};
    var ai = state.ai || {};
    return {
      kind: SETTINGS_KIND,
      version: SETTINGS_VERSION,
      savedAt: new Date().toISOString(),
      project: nz(state.name).slice(0, 80),
      scan: { aiReview: !!ai.enabled, includeNotes: state.includeNotes !== false },
      limits: {
        maxFileKb: Math.round((state.maxFile || 300 * 1024) / 1024),
        maxTotalMb: Math.round((state.maxTotal || 2 * 1024 * 1024) / 1024 / 1024)
      },
      files: (state.files || []).map(function (f) { return nz(f.path); }).filter(Boolean).slice(0, 2000),
      skipped: (state.skipped || []).map(function (s) { return { path: nz(s.path), reason: nz(s.reason) }; }).slice(0, 200)
    };
  }

  /* بيقرا ملف الإعدادات: JSON واحد بنوع وإصدار معروفين، وأي خطأ بيرجع بالعربي. */
  function parseSettings(text) {
    var obj = null;
    if (text && typeof text === "object") obj = text;
    else {
      try { obj = JSON.parse(nz(text)); }
      catch (e) { return { ok: false, error: "الملف مش JSON صالح، فمش هقدر أقرا الإعدادات منه. اختار الملف اللي نزّلته من فاحص نفسه." }; }
    }
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
      return { ok: false, error: "ملف الإعدادات لازم يبقى كائن JSON واحد من فاحص." };
    }
    if (obj.kind !== SETTINGS_KIND) {
      return { ok: false, error: "الملف ده مش ملف إعدادات فاحص." };
    }
    var v = parseInt(obj.version, 10);
    if (!isFinite(v) || v < 1) return { ok: false, error: "إصدار الإعدادات في الملف مش مقروء." };
    if (v > SETTINGS_VERSION) return { ok: false, error: "الإعدادات دي من إصدار أحدث من الأداة اللي عندك. حدّث الصفحة وجرّب تاني." };

    var scan = obj.scan || {}, limits = obj.limits || {};
    var files = (Array.isArray(obj.files) ? obj.files : []).map(function (p) { return nz(p); }).filter(Boolean).slice(0, 2000);
    var maxFile = (parseInt(limits.maxFileKb, 10) || 300) * 1024;
    var maxTotal = (parseInt(limits.maxTotalMb, 10) || 2) * 1024 * 1024;

    return {
      ok: true,
      settings: {
        name: nz(obj.project).slice(0, 80),
        aiReview: !!scan.aiReview,
        includeNotes: scan.includeNotes !== false,
        maxFile: Math.min(Math.max(maxFile, 16 * 1024), 2 * 1024 * 1024),
        maxTotal: Math.min(Math.max(maxTotal, 64 * 1024), 20 * 1024 * 1024),
        files: files,
        savedAt: nz(obj.savedAt)
      },
      note: scan.aiReview ? "الإعدادات دي بتختار مراجعة الـ AI، ولسه محتاجة موافقتك الصريحة قبل ما تشتغل." : ""
    };
  }

  function settingsFileName(when) {
    var d = when || new Date();
    return "fahes-settings-" + d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) + ".json";
  }

  function pad2(n) { return (n < 10 ? "0" : "") + n; }

  /* ---------------------------- تقرير JSON ---------------------------- */

  function buildJsonReport(state) {
    state = state || {};
    var files = state.files || [];
    var apk = state.apk || null;
    var issues = (state.issues || []).slice().concat(apk && apk.issues ? apk.issues : []);
    var meta = RULES ? RULES.meta : {};
    var us = state.urlScan || null;

    return {
      tool: "fahes",
      rules: { version: nz(meta.version), updatedAt: nz(meta.updatedAt), name: nz(meta.name) },
      generatedAt: new Date().toISOString(),
      stats: statsOf(files, issues),
      files: files.map(function (f) {
        var c = nz(f.current != null ? f.current : f.content);
        return { path: nz(f.path), lines: splitLines(c).length, bytes: c.length };
      }),
      issues: issues.map(function (i) {
        return {
          path: nz(i.path), line: parseInt(i.line, 10) || 0,
          severity: nz(i.severity), severityKey: SEV_KEY[i.severity] || "low",
          category: nz(i.category), note: !!i.note,
          confidence: nz(i.confidence), confidenceLabel: nz(i.confidenceLabel),
          status: nz(i.status), rule: nz(i.rule), ruleTitle: nz(i.ruleTitle),
          problem: nz(i.problem), why: nz(i.why),
          fix: nz(i.fix), before: nz(i.before), after: nz(i.after),
          owasp: nz(i.owasp), asvs: nz(i.asvs), source: nz(i.source) || "local",
          refs: (i.refs || []).map(function (r) { return { type: nz(r.type), url: nz(r.url) }; }),
          evidence: i.evidence ? { line: parseInt(i.evidence.line, 10) || 0, snippet: nz(i.evidence.snippet), reason: nz(i.evidence.reason) } : null,
          verification: i.verification ? {
            status: nz(i.verification.status), summary: nz(i.verification.summary), at: nz(i.verification.at),
            steps: (i.verification.steps || []).map(function (s) { return { id: nz(s.id), label: nz(s.label), ok: s.ok, detail: nz(s.detail) }; })
          } : null
        };
      }),
      priorities: (function () {
        var pr = priorities(issues);
        return {
          startHere: nz(pr.startHere.line),
          counts: pr.counts,
          order: pr.list.slice(0, 50).map(function (r) {
            return { rank: r.rank, band: r.bandKey, reason: nz(r.reason), problem: nz(r.issue.problem), path: nz(r.issue.path), line: parseInt(r.issue.line, 10) || 0, source: nz(r.issue.source) || "local" };
          })
        };
      })(),
      dependencies: state.deps ? {
        line: nz(state.deps.line),
        counts: state.deps.counts || null,
        manifests: (state.deps.manifests || []).map(function (m) { return { path: nz(m.path), kind: nz(m.kind), pinned: m.pinned || 0, unpinned: m.unpinned || 0 }; }),
        packages: (state.deps.packages || []).map(function (p) {
          return { name: nz(p.name), version: nz(p.version), ecosystem: nz(p.ecosystem), manifest: nz(p.manifest), dev: !!p.dev, direct: p.direct !== false };
        }),
        unpinnedList: (state.deps.unpinned || []).map(function (p) { return { name: nz(p.name), spec: nz(p.spec), manifest: nz(p.manifest), why: nz(p.why) }; })
      } : null,
      sca: state.sca ? {
        verified: !!state.sca.verified, line: nz(state.sca.line), source: nz(state.sca.source),
        checkedAt: nz(state.sca.checkedAt), queried: state.sca.queried || 0, summary: state.sca.summary || null
      } : null,
      url: us ? {
        url: nz(us.url), finalUrl: nz(us.finalUrl), ok: !!us.ok, error: nz(us.error),
        scannedAt: nz(us.scannedAt), tech: us.tech || [],
        checked: us.checked || null,
        domain: us.domain || null,
        issues: (us.issues || []).map(function (i) {
          return {
            id: nz(i.id), problem: nz(i.problem), severity: nz(i.severity), why: nz(i.why), fix: nz(i.fix),
            owasp: nz(i.owasp), asvs: nz(i.asvs), source: nz(i.source) || "url",
            confidence: nz(i.confidence), confidenceLabel: nz(i.confidenceLabel), note: !!i.note,
            status: (us.statuses && us.statuses[i.id]) || "open"
          };
        }),
        verification: us.verification || []
      } : null,
      apk: apk ? {
        fileName: nz(apk.fileName), size: apk.size || 0, entryCount: apk.entryCount || 0,
        sha256: nz(apk.sha256), manifestError: nz(apk.manifestError),
        manifest: apk.manifest ? {
          packageName: nz(apk.manifest.packageName), versionName: nz(apk.manifest.versionName),
          versionCode: apk.manifest.versionCode, minSdkVersion: apk.manifest.minSdkVersion,
          targetSdkVersion: apk.manifest.targetSdkVersion, compileSdkVersion: apk.manifest.compileSdkVersion,
          debuggable: !!apk.manifest.debuggable, allowBackup: !!apk.manifest.allowBackup,
          usesCleartextTraffic: !!apk.manifest.usesCleartextTraffic,
          networkSecurityConfig: nz(apk.manifest.networkSecurityConfig),
          dataExtractionRules: nz(apk.manifest.dataExtractionRules)
        } : null,
        components: apk.components && apk.components.counts ? apk.components.counts : null,
        permissions: (apk.permissions || []).map(function (p) {
          return { name: nz(p.name), dangerous: !!p.dangerous, special: !!p.special, label: nz(p.label) };
        }),
        signature: apk.signature ? {
          signed: !!apk.signature.signed, v1: !!apk.signature.v1, v2: !!apk.signature.v2, v3: !!apk.signature.v3,
          signingBlock: !!apk.signature.signingBlock, v1Files: apk.signature.v1Files || [],
          certificateNote: "محتاج مراجعة: فاحص بيكشف وجود التوقيع وبصمة الملف بس، ومابيتحققش من سلسلة الشهادة."
        } : null,
        libraries: (apk.libraries || []).map(function (x) { return { id: nz(x.id), name: nz(x.name), category: nz(x.category), evidence: nz(x.evidence) }; }),
        trackers: (apk.trackers || []).map(function (x) { return { id: nz(x.id), name: nz(x.name), category: nz(x.category), evidence: nz(x.evidence) }; })
      } : null,
      limits: LIMIT_LINES.slice()
    };
  }

  function reportFileName(when, ext) {
    var d = when || new Date();
    return "fahes-report-" + d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) + "." + (ext || "md");
  }

  /* ---------------------- سطر في سجل الفحص المحلي ---------------------- */

  /* سجل المتصفح بيحتفظ بالحصيلة بس (مش الكود): كفاية تعرف إنك فحصت إيه
     وإمتى وطلع كام، من غير ما تتخزن أسطر كود على الجهاز. */
  function historyEntry(state, mode) {
    state = state || {};
    var apply = function (list) {
      var c = { total: 0, high: 0, med: 0, low: 0, notes: 0, verified: 0, unverified: 0 };
      (list || []).forEach(function (i) {
        c.total++;
        if (i.status === "fixed_verified") { c.verified++; return; }
        if (i.status === "fixed_unverified") { c.unverified++; return; }
        if (i.note) { c.notes++; return; }
        if (i.severity === SEV_HIGH) c.high++;
        else if (i.severity === SEV_MED) c.med++;
        else c.low++;
      });
      return c;
    };

    var files = state.files || [];
    var url = state.urlScan || null;
    var apk = state.apk || null;
    var srcList = mode === "url" ? (url && url.issues) : mode === "apk" ? (apk && apk.issues) : state.issues;
    var counts = apply(srcList);
    var top = (srcList || [])
      .filter(function (i) { return !i.note; })
      .slice(0, 3)
      .map(function (i) { return nz(i.problem).slice(0, 90); });

    var lines = 0, bytes = 0;
    files.forEach(function (f) {
      var c = nz(f.current != null ? f.current : f.content);
      lines += splitLines(c).length;
      bytes += c.length;
    });

    return {
      id: uid("h"),
      at: new Date().toISOString(),
      mode: mode === "url" ? "url" : mode === "apk" ? "apk" : "code",
      target: mode === "url" ? nz(url && url.url) : mode === "apk" ? nz(apk && (apk.fileName || (apk.manifest && apk.manifest.packageName))) : (files.length === 1 ? nz(files[0].path) : arCount(files.length, "file")),
      files: files.length, lines: lines, bytes: bytes,
      counts: counts,
      top: top,
      ai: !!(state.ai && state.ai.enabled),
      skipped: (state.skipped || []).length
    };
  }

  /* --------------- رسالة خطأ للمستخدم: عربية دايمًا --------------- */

  /* أي نص تقني جاي من المتصفح أو السيرفر بيتحوّل لجملة عربية قصيرة
     ومعاها الخطوة الجاية — مفيش TypeError ولا HTTP 502 على الشاشة. */
  function friendlyError(e, fallback) {
    var msg = nz(e);
    if (e && typeof e === "object") msg = nz(e.userMessage || e.message || "");

    if (e && typeof e === "object" && e.userMessage) {
      return nz(e.userMessage) + (e.next ? " الخطوة الجاية: " + nz(e.next) : "");
    }
    if (/failed to fetch|networkerror|load failed|network request failed|fetch/i.test(msg)) {
      return "النت قطع أو السيرفر مش راد. الخطوة الجاية: اتأكد من الاتصال وجرّب تاني.";
    }
    if (/abort|timeout|timed out|etimedout/i.test(msg)) {
      return "الطلب أخد وقت أطول من المسموح فاتقفل. الخطوة الجاية: جرّب تاني أو قسّم الملفات.";
    }
    if (/quota|exceeded|too many/i.test(msg)) {
      return "الخدمة رفضت الطلب لأن الحد المسموح وصل. الخطوة الجاية: استنى شوية وجرّب تاني.";
    }
    if (/[؀-ۿ]/.test(msg) && !/^(?:HTTP|TypeError|SyntaxError|ReferenceError|Error:)/.test(msg.trim())) return msg;
    if (/HTTP\s*\d{3}/i.test(msg)) return "السيرفر مش راد دلوقتي. الخطوة الجاية: جرّب تاني بعد شوية.";
    return fallback || "حصلت مشكلة مش متوقعة. الخطوة الجاية: جرّب تاني، ولو اتكررت افحص الكود محليًا.";
  }


  /* ========================= v1.7: فحص APK (محلي بالكامل) ========================= */
  /* قراءة ZIP و AXML وفحص التوقيع والمكتبات في المتصفح من غير أي مكتبة خارجية
     ومن غير أي طلب شبكة. الملف المرفوع مايخرجش من الجهاز ومايتخزنش. */

  var APK_MAX_BYTES = 120 * 1024 * 1024;
  var APK_MAX_ENTRIES = 30000;
  var APK_MAX_MANIFEST_BYTES = 8 * 1024 * 1024;
  var APK_MAX_DEX_BYTES = 24 * 1024 * 1024;
  var APK_PLAY_MIN_TARGET_SDK = 36;
  var APK_SIG_BLOCK_MAGIC = "APK Sig Block 42";

  function apkU16(b, o) { return (b[o] || 0) | ((b[o + 1] || 0) << 8); }
  function apkU32(b, o) {
    return ((b[o] || 0) | ((b[o + 1] || 0) << 8) | ((b[o + 2] || 0) << 16) | ((b[o + 3] || 0) << 24)) >>> 0;
  }
  function apkI32(b, o) {
    return (b[o] || 0) | ((b[o + 1] || 0) << 8) | ((b[o + 2] || 0) << 16) | ((b[o + 3] || 0) << 24);
  }
  function apkU64(b, o) { return apkU32(b, o + 4) * 4294967296 + apkU32(b, o); }

  function apkAsciiAt(b, o, s) {
    if (o < 0 || o + s.length > b.length) return false;
    for (var i = 0; i < s.length; i++) if (b[o + i] !== s.charCodeAt(i)) return false;
    return true;
  }

  function apkBytesToLatin1(b, start, end) {
    var out = "", chunk = 8192;
    for (var i = start; i < end; i += chunk) {
      out += String.fromCharCode.apply(null, b.subarray(i, Math.min(end, i + chunk)));
    }
    return out;
  }

  function apkBytesToUtf8(b, start, end) {
    var view = (start == null) ? b : b.subarray(start, end);
    if (typeof TextDecoder !== "undefined") {
      try { return new TextDecoder("utf-8").decode(view); }
      catch (e) { /* فشل فك UTF-8: نكمل بفك يدوي */ }
    }
    var out = "", i = 0;
    while (i < view.length) {
      var c = view[i++];
      if (c < 0x80) out += String.fromCharCode(c);
      else if ((c & 0xe0) === 0xc0 && i < view.length) out += String.fromCharCode(((c & 0x1f) << 6) | (view[i++] & 0x3f));
      else if ((c & 0xf0) === 0xe0 && i + 1 < view.length) out += String.fromCharCode(((c & 0x0f) << 12) | ((view[i++] & 0x3f) << 6) | (view[i++] & 0x3f));
      else if ((c & 0xf8) === 0xf0 && i + 2 < view.length) {
        var cp = (((c & 0x07) << 18) | ((view[i++] & 0x3f) << 12) | ((view[i++] & 0x3f) << 6) | (view[i++] & 0x3f)) - 0x10000;
        out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
      } else out += "?";
    }
    return out;
  }

  /* --------------------------- قراءة ZIP محليًا --------------------------- */

  function readApkZip(bytes) {
    var len = bytes.length;
    if (len < 22) return { ok: false, error: "الملف صغير جدًا على إنه APK." };
    var min = Math.max(0, len - 65557);
    var eocd = -1;
    for (var i = len - 22; i >= min; i--) {
      if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 0x05 && bytes[i + 3] === 0x06) {
        var commentLen = apkU16(bytes, i + 20);
        if (i + 22 + commentLen <= len) { eocd = i; break; }
      }
    }
    if (eocd < 0) return { ok: false, error: "الملف ده مش APK صالح: مفيش فهرس ZIP جواه (يمكن مش ZIP أصلًا أو الملف تالف)." };
    var total = apkU16(bytes, eocd + 10);
    var cdSize = apkU32(bytes, eocd + 12);
    var cdOffset = apkU32(bytes, eocd + 16);
    if (total === 0xffff || cdOffset === 0xffffffff || cdSize === 0xffffffff) {
      return { ok: false, error: "ملف ZIP بصيغة ZIP64 ومش مدعوم في الفحص المحلي." };
    }
    if (cdOffset + cdSize > len) return { ok: false, error: "فهرس ZIP في الملف ده تالف." };
    var entries = [];
    var p = cdOffset;
    for (var k = 0; k < total; k++) {
      if (p + 46 > len || apkU32(bytes, p) !== 0x02014b50) {
        return { ok: false, error: "فهرس ZIP تالف عند المدخل رقم " + (k + 1) + "." };
      }
      var flags = apkU16(bytes, p + 8);
      var method = apkU16(bytes, p + 10);
      var compSize = apkU32(bytes, p + 20);
      var uncompSize = apkU32(bytes, p + 24);
      var nameLen = apkU16(bytes, p + 28);
      var extraLen = apkU16(bytes, p + 30);
      var cmtLen = apkU16(bytes, p + 32);
      var localOffset = apkU32(bytes, p + 42);
      if (compSize === 0xffffffff || uncompSize === 0xffffffff || localOffset === 0xffffffff) {
        return { ok: false, error: "ملف ZIP فيه مدخل ZIP64 ومش مدعوم." };
      }
      var nameBytes = bytes.subarray(p + 46, p + 46 + nameLen);
      var name = (flags & 0x800) ? apkBytesToUtf8(nameBytes, 0, nameBytes.length) : apkBytesToLatin1(nameBytes, 0, nameBytes.length);
      entries.push({ name: name, flags: flags, method: method, compSize: compSize, uncompSize: uncompSize, localOffset: localOffset });
      p += 46 + nameLen + extraLen + cmtLen;
      if (entries.length >= APK_MAX_ENTRIES) break;
    }
    return { ok: true, entries: entries, total: total, cdOffset: cdOffset, cdSize: cdSize, truncated: total > entries.length };
  }

  async function extractZipEntry(bytes, entry, maxBytes) {
    var lo = entry.localOffset;
    if (lo + 30 > bytes.length || apkU32(bytes, lo) !== 0x04034b50) throw new Error("zip-local-header");
    var nameLen = apkU16(bytes, lo + 26);
    var extraLen = apkU16(bytes, lo + 28);
    var start = lo + 30 + nameLen + extraLen;
    var compEnd = start + entry.compSize;
    if (compEnd > bytes.length) throw new Error("zip-truncated");
    var comp = bytes.subarray(start, compEnd);
    var limit = maxBytes || (64 * 1024 * 1024);
    if (entry.method === 0) {
      if (comp.length > limit) { var e0 = new Error("too-big"); e0.code = "too_big"; throw e0; }
      return comp;
    }
    if (entry.method !== 8) {
      var eu = new Error("zip-method");
      eu.code = "unsupported_method";
      throw eu;
    }
    if (typeof DecompressionStream === "undefined" || typeof Blob === "undefined") {
      var ed = new Error("no-inflate");
      ed.code = "no_inflate";
      throw ed;
    }
    var ds = new DecompressionStream("deflate-raw");
    var stream = new Blob([comp]).stream().pipeThrough(ds);
    var reader = stream.getReader();
    var chunks = [];
    var total = 0;
    while (true) {
      var step = await reader.read();
      if (step.done) break;
      if (step.value && step.value.length) {
        total += step.value.length;
        if (total > limit) {
          try { await reader.cancel(); } catch (e1) { /* قفلنا القراءة بعد تجاوز الحد */ }
          var eb = new Error("too-big");
          eb.code = "too_big";
          throw eb;
        }
        chunks.push(step.value);
      }
    }
    var out = new Uint8Array(total);
    var off = 0;
    chunks.forEach(function (c) { out.set(c, off); off += c.length; });
    return out;
  }

  /* ------------------------ قراءة AndroidManifest (AXML) ------------------------ */

  var AXML_ATTR_IDS = {
    0x01010000: "theme", 0x01010001: "label", 0x01010002: "icon",
    0x01010003: "name", 0x01010006: "permission", 0x01010007: "readPermission",
    0x01010008: "writePermission", 0x01010009: "protectionLevel",
    0x0101000c: "hasCode", 0x0101000e: "enabled", 0x0101000f: "debuggable",
    0x01010010: "exported", 0x01010011: "process", 0x01010012: "taskAffinity",
    0x01010018: "authorities", 0x0101001b: "grantUriPermissions", 0x0101001d: "launchMode",
    0x0101020c: "minSdkVersion", 0x0101021b: "versionCode", 0x0101021c: "versionName",
    0x01010270: "targetSdkVersion", 0x01010271: "maxSdkVersion", 0x01010272: "testOnly",
    0x01010280: "allowBackup", 0x010104ec: "usesCleartextTraffic", 0x01010527: "networkSecurityConfig",
    0x01010572: "compileSdkVersion"
  };

  function axmlReadLen8(b, o) {
    var first = b[o];
    if (first & 0x80) return { len: ((first & 0x7f) << 8) | b[o + 1], next: o + 2 };
    return { len: first, next: o + 1 };
  }

  function axmlReadLen16(b, o) {
    var first = apkU16(b, o);
    if (first & 0x8000) return { len: ((first & 0x7fff) << 16) | apkU16(b, o + 2), next: o + 4 };
    return { len: first, next: o + 2 };
  }

  function parseAxmlStringPool(b, pos, headerSize) {
    var count = apkU32(b, pos + 8);
    var flags = apkU32(b, pos + 16);
    var stringsStart = apkU32(b, pos + 20);
    var offsetsBase = pos + headerSize;
    var dataBase = pos + stringsStart;
    var utf8 = !!(flags & 0x100);
    var out = [];
    for (var i = 0; i < count; i++) {
      var so = dataBase + apkU32(b, offsetsBase + i * 4);
      if (so < 0 || so >= b.length) { out.push(""); continue; }
      if (utf8) {
        var a = axmlReadLen8(b, so);
        var l = axmlReadLen8(b, a.next);
        var st = l.next, en = Math.min(b.length, st + l.len);
        out.push(apkBytesToUtf8(b, st, en));
      } else {
        var a16 = axmlReadLen16(b, so);
        var st16 = a16.next;
        var units = [];
        for (var j = 0; j < a16.len && st16 + j * 2 + 1 < b.length; j++) units.push(apkU16(b, st16 + j * 2));
        var s = "";
        for (var q = 0; q < units.length; q += 4096) s += String.fromCharCode.apply(null, units.slice(q, q + 4096));
        out.push(s);
      }
    }
    return out;
  }

  function axmlValue(b, apos, rawVal, dtype, data, strings) {
    if (rawVal != null) return rawVal;
    switch (dtype) {
      case 0x03: return (data < strings.length) ? strings[data] : "";
      case 0x12: return data !== 0;
      case 0x10: return apkI32(b, apos + 16);
      case 0x11: return data >>> 0;
      case 0x01: return "@0x" + data.toString(16);
      case 0x02: return "?attr/0x" + data.toString(16);
      case 0x04: {
        try { return new DataView(b.buffer, b.byteOffset + apos + 16, 4).getFloat32(0, true); }
        catch (e) { return data; }
      }
      case 0x05: return "dimension:0x" + data.toString(16);
      case 0x06: return "fraction:0x" + data.toString(16);
      default: return data >>> 0;
    }
  }

  function parseAxml(bytes) {
    var b = bytes;
    if (!b || b.length < 8) return { ok: false, error: "ملف AXML صغير جدًا" };
    if (apkU16(b, 0) !== 0x0003) return { ok: false, error: "مش بصيغة Android Binary XML" };
    var headerSize = apkU16(b, 2) || 8;
    var pos = headerSize;
    var strings = [], resourceIds = [];
    var root = null, stack = [], elements = 0;
    while (pos + 8 <= b.length) {
      var type = apkU16(b, pos);
      var hsize = apkU16(b, pos + 2) || 8;
      var size = apkU32(b, pos + 4);
      if (size < 8 || pos + size > b.length) break;
      if (type === 0x0001) {
        strings = parseAxmlStringPool(b, pos, hsize);
      } else if (type === 0x0180) {
        var nres = Math.floor((size - hsize) / 4);
        resourceIds = [];
        for (var r = 0; r < nres; r++) resourceIds.push(apkU32(b, pos + hsize + r * 4));
      } else if (type === 0x0102) {
        var body = pos + hsize;
        if (body + 20 <= pos + size) {
          var line = apkU32(b, pos + 8);
          var nameIdx = apkI32(b, body + 4);
          var attrStart = apkU16(b, body + 8);
          var attrSize = apkU16(b, body + 10) || 20;
          var attrCount = apkU16(b, body + 12);
          var el = { tag: strings[nameIdx] != null ? strings[nameIdx] : "", attrs: {}, list: [], line: line, children: [] };
          var ap = body + attrStart;
          for (var ai = 0; ai < attrCount; ai++) {
            var apos = ap + ai * attrSize;
            if (apos + 20 > pos + size) break;
            var anameIdx = apkI32(b, apos + 4);
            var rawIdx = apkI32(b, apos + 8);
            var dtype = b[apos + 15];
            var data = apkU32(b, apos + 16);
            var aname = (anameIdx >= 0 && strings[anameIdx] != null) ? strings[anameIdx] : "";
            if (!aname && anameIdx >= 0 && resourceIds[anameIdx] && AXML_ATTR_IDS[resourceIds[anameIdx]]) {
              aname = AXML_ATTR_IDS[resourceIds[anameIdx]];
            }
            var rawVal = (rawIdx >= 0 && strings[rawIdx] != null) ? strings[rawIdx] : null;
            var val = axmlValue(b, apos, rawVal, dtype, data, strings);
            if (!aname) aname = "@attr" + ai;
            el.attrs[aname] = val;
            el.list.push({ name: aname, value: val, type: dtype, raw: rawVal });
          }
          if (stack.length) stack[stack.length - 1].children.push(el);
          else if (!root) root = el;
          stack.push(el);
          elements++;
        }
      } else if (type === 0x0103) {
        if (stack.length) stack.pop();
      }
      pos += size;
    }
    if (!root) return { ok: false, error: "AXML من غير عناصر" };
    return { ok: true, root: root, strings: strings, resourceIds: resourceIds, elements: elements };
  }

  function parseTextXmlTree(text) {
    var root = null, stack = [];
    var re = /<(\/?)([A-Za-z_][\w.:-]*)([^<>]*?)(\/?)>/g;
    var m;
    while ((m = re.exec(text))) {
      if (m[1] === "/") { if (stack.length) stack.pop(); continue; }
      var tag = m[2].replace(/^.*:/, "");
      var el = { tag: tag, attrs: {}, list: [], line: 0, children: [] };
      var are = /([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
      var am;
      while ((am = are.exec(m[3]))) {
        var an = am[1].replace(/^.*:/, "");
        if (an === "xmlns") continue;
        var av = am[2] != null ? am[2] : am[3];
        el.attrs[an] = av;
        el.list.push({ name: an, value: av, type: 0x03 });
      }
      if (stack.length) stack[stack.length - 1].children.push(el);
      else if (!root) root = el;
      if (m[4] !== "/") stack.push(el);
    }
    return root;
  }

  function axmlAttr(el, name) {
    if (!el || !el.attrs) return undefined;
    return el.attrs[name];
  }
  function axmlChildren(el, tag) {
    var out = [];
    if (!el || !el.children) return out;
    for (var i = 0; i < el.children.length; i++) if (el.children[i].tag === tag) out.push(el.children[i]);
    return out;
  }
  function axmlChild(el, tag) { return axmlChildren(el, tag)[0] || null; }
  function axmlFindFirst(el, tag) {
    if (!el) return null;
    if (el.tag === tag) return el;
    for (var i = 0; i < (el.children || []).length; i++) {
      var hit = axmlFindFirst(el.children[i], tag);
      if (hit) return hit;
    }
    return null;
  }
  function asBool(v, dflt) {
    if (v === true || v === "true" || v === 1 || v === "1") return true;
    if (v === false || v === "false" || v === 0 || v === "0") return false;
    return dflt;
  }
  function asNum(v) {
    if (typeof v === "number") return isFinite(v) ? v : null;
    if (v == null) return null;
    var n = parseInt(String(v), 10);
    return isFinite(n) ? n : null;
  }

  function extractApkManifest(root) {
    var manifestEl = root && root.tag === "manifest" ? root : (axmlFindFirst(root, "manifest") || root);
    var appEl = axmlChild(manifestEl, "application");
    var sdkEl = axmlChild(manifestEl, "uses-sdk");
    var m = {
      packageName: nz(axmlAttr(manifestEl, "package")),
      versionName: axmlAttr(manifestEl, "versionName") != null ? String(axmlAttr(manifestEl, "versionName")) : "",
      versionCode: asNum(axmlAttr(manifestEl, "versionCode")),
      compileSdkVersion: asNum(axmlAttr(manifestEl, "compileSdkVersion")),
      minSdkVersion: sdkEl ? asNum(axmlAttr(sdkEl, "minSdkVersion")) : asNum(axmlAttr(manifestEl, "minSdkVersion")),
      targetSdkVersion: sdkEl ? asNum(axmlAttr(sdkEl, "targetSdkVersion")) : asNum(axmlAttr(manifestEl, "targetSdkVersion")),
      debuggable: appEl ? asBool(axmlAttr(appEl, "debuggable"), false) : false,
      debuggableExplicit: appEl ? axmlAttr(appEl, "debuggable") !== undefined : false,
      allowBackup: appEl ? asBool(axmlAttr(appEl, "allowBackup"), true) : true,
      allowBackupExplicit: appEl ? axmlAttr(appEl, "allowBackup") !== undefined : false,
      usesCleartextTraffic: false,
      usesCleartextTrafficExplicit: false,
      networkSecurityConfig: appEl ? nz(axmlAttr(appEl, "networkSecurityConfig")) : "",
      dataExtractionRules: appEl ? nz(axmlAttr(appEl, "dataExtractionRules")) : "",
      fullBackupContent: appEl ? nz(axmlAttr(appEl, "fullBackupContent")) : "",
      testOnly: appEl ? asBool(axmlAttr(appEl, "testOnly"), false) : false,
      appPermission: appEl ? nz(axmlAttr(appEl, "permission")) : "",
      label: appEl ? nz(axmlAttr(appEl, "label")) : "",
      hasApplication: !!appEl
    };
    if (m.minSdkVersion == null) m.minSdkVersion = 1;
    if (m.targetSdkVersion == null) m.targetSdkVersion = m.minSdkVersion;
    if (appEl && axmlAttr(appEl, "usesCleartextTraffic") !== undefined) {
      m.usesCleartextTraffic = asBool(axmlAttr(appEl, "usesCleartextTraffic"), false);
      m.usesCleartextTrafficExplicit = true;
    } else {
      m.usesCleartextTraffic = m.targetSdkVersion < 28;
    }
    return m;
  }

  function extractApkComponents(root, manifestData) {
    var out = { activities: [], services: [], receivers: [], providers: [], exported: [], counts: null };
    var manifestEl = root && root.tag === "manifest" ? root : (axmlFindFirst(root, "manifest") || root);
    var appEl = axmlChild(manifestEl, "application");
    if (!appEl) {
      out.counts = { activities: 0, services: 0, receivers: 0, providers: 0, total: 0, exported: 0, exportedWithoutPermission: 0 };
      return out;
    }
    var appPerm = nz(axmlAttr(appEl, "permission"));
    var target = manifestData && manifestData.targetSdkVersion != null ? manifestData.targetSdkVersion : 1;
    ["activity", "service", "receiver", "provider"].forEach(function (tag) {
      axmlChildren(appEl, tag).forEach(function (el) {
        var name = nz(axmlAttr(el, "name"));
        var expAttr = axmlAttr(el, "exported");
        var filters = axmlChildren(el, "intent-filter");
        var hasFilter = filters.length > 0;
        var exported;
        if (expAttr !== undefined) exported = asBool(expAttr, false);
        else if (tag === "provider") exported = target <= 16;
        else exported = hasFilter;
        var perm = nz(axmlAttr(el, "permission")) || nz(axmlAttr(el, "readPermission")) || nz(axmlAttr(el, "writePermission")) || appPerm;
        var launcher = false;
        filters.forEach(function (f) {
          var actions = axmlChildren(f, "action").map(function (a) { return nz(axmlAttr(a, "name")); });
          var cats = axmlChildren(f, "category").map(function (c) { return nz(axmlAttr(c, "name")); });
          if (actions.indexOf("android.intent.action.MAIN") !== -1 && cats.indexOf("android.intent.category.LAUNCHER") !== -1) launcher = true;
        });
        var comp = { type: tag, name: name, exported: exported, exportedExplicit: expAttr !== undefined, permission: perm, hasFilter: hasFilter, launcher: launcher };
        if (tag === "activity") out.activities.push(comp);
        else if (tag === "service") out.services.push(comp);
        else if (tag === "receiver") out.receivers.push(comp);
        else out.providers.push(comp);
        if (exported) out.exported.push(comp);
      });
    });
    out.counts = {
      activities: out.activities.length, services: out.services.length,
      receivers: out.receivers.length, providers: out.providers.length,
      total: out.activities.length + out.services.length + out.receivers.length + out.providers.length,
      exported: out.exported.length,
      exportedWithoutPermission: out.exported.filter(function (c) { return !c.permission && !(c.type === "activity" && c.launcher); }).length
    };
    return out;
  }

  function extractApkPermissions(root) {
    var out = [];
    var manifestEl = root && root.tag === "manifest" ? root : (axmlFindFirst(root, "manifest") || root);
    if (!manifestEl) return out;
    var seen = {};
    manifestEl.children.forEach(function (c) {
      if (c.tag !== "uses-permission" && c.tag !== "uses-permission-sdk-23") return;
      var name = nz(axmlAttr(c, "name"));
      if (!name) return;
      if (name.indexOf(".") === -1) name = "android.permission." + name;
      if (seen[name]) return;
      seen[name] = true;
      out.push({ name: name, sdk23: c.tag === "uses-permission-sdk-23" });
    });
    return out;
  }

  function extractTestArtifacts(root) {
    var out = [];
    var manifestEl = root && root.tag === "manifest" ? root : (axmlFindFirst(root, "manifest") || root);
    if (!manifestEl) return out;
    axmlChildren(manifestEl, "instrumentation").forEach(function (el) {
      out.push("instrumentation " + (nz(axmlAttr(el, "name")) || "(بدون اسم)"));
    });
    var appEl = axmlChild(manifestEl, "application");
    if (appEl) {
      axmlChildren(appEl, "uses-library").forEach(function (el) {
        var n = nz(axmlAttr(el, "name"));
        if (/android\.test\.runner|android\.test\.base/i.test(n)) out.push("uses-library " + n);
      });
    }
    return out;
  }

  /* -------------------- الصلاحيات الخطرة (قائمة أندرويد الرسمية) -------------------- */

  var APK_DANGEROUS_PERMS = {
    "android.permission.CAMERA": ["الكاميرا", "camera"],
    "android.permission.RECORD_AUDIO": ["الميكروفون", "microphone"],
    "android.permission.ACCESS_FINE_LOCATION": ["الموقع الدقيق", "location"],
    "android.permission.ACCESS_COARSE_LOCATION": ["الموقع التقريبي", "location"],
    "android.permission.ACCESS_BACKGROUND_LOCATION": ["الموقع في الخلفية", "location"],
    "android.permission.READ_CONTACTS": ["قراءة جهات الاتصال", "contacts"],
    "android.permission.WRITE_CONTACTS": ["تعديل جهات الاتصال", "contacts"],
    "android.permission.GET_ACCOUNTS": ["قراءة الحسابات", "contacts"],
    "android.permission.READ_CALENDAR": ["قراءة التقويم", "calendar"],
    "android.permission.WRITE_CALENDAR": ["تعديل التقويم", "calendar"],
    "android.permission.READ_PHONE_STATE": ["قراءة حالة الهاتف", "phone"],
    "android.permission.READ_PHONE_NUMBERS": ["قراءة أرقام الهاتف", "phone"],
    "android.permission.CALL_PHONE": ["إجراء مكالمات", "phone"],
    "android.permission.ANSWER_PHONE_CALLS": ["الرد على المكالمات", "phone"],
    "android.permission.READ_CALL_LOG": ["قراءة سجل المكالمات", "phone"],
    "android.permission.WRITE_CALL_LOG": ["تعديل سجل المكالمات", "phone"],
    "android.permission.ADD_VOICEMAIL": ["إضافة بريد صوتي", "phone"],
    "android.permission.USE_SIP": ["استخدام SIP", "phone"],
    "android.permission.PROCESS_OUTGOING_CALLS": ["اعتراض المكالمات الصادرة", "phone"],
    "android.permission.SEND_SMS": ["إرسال رسائل SMS", "sms"],
    "android.permission.RECEIVE_SMS": ["استقبال رسائل SMS", "sms"],
    "android.permission.READ_SMS": ["قراءة رسائل SMS", "sms"],
    "android.permission.RECEIVE_WAP_PUSH": ["استقبال WAP Push", "sms"],
    "android.permission.RECEIVE_MMS": ["استقبال MMS", "sms"],
    "android.permission.READ_EXTERNAL_STORAGE": ["قراءة الملفات", "storage"],
    "android.permission.WRITE_EXTERNAL_STORAGE": ["كتابة الملفات", "storage"],
    "android.permission.READ_MEDIA_IMAGES": ["قراءة الصور", "storage"],
    "android.permission.READ_MEDIA_VIDEO": ["قراءة الفيديو", "storage"],
    "android.permission.READ_MEDIA_AUDIO": ["قراءة الصوت", "storage"],
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED": ["قراءة صور مختارة", "storage"],
    "android.permission.BODY_SENSORS": ["حساسات الجسم", "sensors"],
    "android.permission.BODY_SENSORS_BACKGROUND": ["حساسات الجسم في الخلفية", "sensors"],
    "android.permission.ACTIVITY_RECOGNITION": ["تتبع النشاط", "sensors"],
    "android.permission.BLUETOOTH_SCAN": ["مسح البلوتوث", "bluetooth"],
    "android.permission.BLUETOOTH_CONNECT": ["الاتصال بالبلوتوث", "bluetooth"],
    "android.permission.BLUETOOTH_ADVERTISE": ["الإعلان بالبلوتوث", "bluetooth"],
    "android.permission.NEARBY_WIFI_DEVICES": ["أجهزة الواي فاي القريبة", "wifi"],
    "android.permission.POST_NOTIFICATIONS": ["إرسال إشعارات", "notifications"]
  };

  var APK_SPECIAL_PERMS = {
    "android.permission.SYSTEM_ALERT_WINDOW": "الرسم فوق تطبيقات تانية",
    "android.permission.REQUEST_INSTALL_PACKAGES": "تثبيت تطبيقات تانية",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "خدمة الوصولية (تقرا الشاشة)",
    "android.permission.BIND_DEVICE_ADMIN": "مدير الجهاز",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "إدارة كل الملفات",
    "android.permission.PACKAGE_USAGE_STATS": "مراقبة استخدام التطبيقات",
    "android.permission.WRITE_SETTINGS": "تعديل إعدادات النظام"
  };

  function apkPermissionInfo(name) {
    var full = name.indexOf(".") === -1 ? ("android.permission." + name) : name;
    if (APK_DANGEROUS_PERMS[full]) return { dangerous: true, special: false, label: APK_DANGEROUS_PERMS[full][0], group: APK_DANGEROUS_PERMS[full][1] };
    if (APK_SPECIAL_PERMS[full]) return { dangerous: false, special: true, label: APK_SPECIAL_PERMS[full] };
    return { dangerous: false, special: false, label: "" };
  }

  /* ------------------------------ التوقيع ------------------------------ */

  function analyzeApkSignature(bytes, zip) {
    var cdOffset = zip.cdOffset;
    var block = { present: false, v2: false, v3: false, ids: [], size: 0, malformed: false };
    if (cdOffset >= 32 && apkAsciiAt(bytes, cdOffset - 16, APK_SIG_BLOCK_MAGIC)) {
      var footerSize = apkU64(bytes, cdOffset - 24);
      var blockStart = cdOffset - footerSize - 8;
      if (footerSize > 0 && blockStart >= 0 && blockStart < cdOffset - 24 && blockStart + 8 <= bytes.length) {
        var headSize = apkU64(bytes, blockStart);
        if (headSize === footerSize) {
          block.present = true;
          block.size = footerSize + 8;
          var p = blockStart + 8;
          var guard = 0;
          while (p + 12 <= cdOffset - 24 && guard++ < 1000) {
            var pairLen = apkU64(bytes, p);
            if (!isFinite(pairLen) || pairLen < 4 || p + 8 + pairLen > cdOffset - 24) { block.malformed = true; break; }
            var id = apkU32(bytes, p + 8);
            block.ids.push("0x" + id.toString(16));
            if (id === 0x7109871a) block.v2 = true;
            if (id === 0xf05368c0 || id === 0x1b93ad61) block.v3 = true;
            p += 8 + pairLen;
          }
        } else block.malformed = true;
      } else block.malformed = true;
    }
    var v1Files = [], hasMf = false;
    (zip.entries || []).forEach(function (e) {
      if (/^META-INF\/[^\/]+\.(RSA|EC|DSA)$/i.test(e.name)) v1Files.push(e.name);
      if (/^META-INF\/MANIFEST\.MF$/i.test(e.name)) hasMf = true;
    });
    var v1 = v1Files.length > 0 && hasMf;
    return {
      v1: v1, v1Files: v1Files, manifestMf: hasMf,
      signingBlock: block.present, v2: block.v2, v3: block.v3,
      blockIds: block.ids, blockSize: block.size, malformed: block.malformed,
      signed: v1 || block.present || block.v2 || block.v3
    };
  }

  /* ------------------------------ SHA-256 ------------------------------ */

  var SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function sha256HexPure(bytes) {
    var h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var l = bytes.length;
    var padded = new Uint8Array(((l + 9 + 63) >> 6) << 6);
    padded.set(bytes);
    padded[l] = 0x80;
    var dv = new DataView(padded.buffer);
    dv.setUint32(padded.length - 8, Math.floor(l / 536870912), false);
    dv.setUint32(padded.length - 4, (l << 3) >>> 0, false);
    var w = new Uint32Array(64);
    for (var off = 0; off < padded.length; off += 64) {
      for (var i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (var j = 16; j < 64; j++) {
        var x = w[j - 15], y = w[j - 2];
        var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
      }
      var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
      for (var t = 0; t < 64; t++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var ch = (e & f) ^ (~e & g);
        var t1 = (k + S1 + ch + SHA256_K[t] + w[t]) >>> 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        k = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
      h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + k) >>> 0;
    }
    var hex = "";
    for (var q = 0; q < 8; q++) hex += ("00000000" + h[q].toString(16)).slice(-8);
    return hex;
  }

  async function sha256Hex(bytes) {
    if (typeof crypto !== "undefined" && crypto && crypto.subtle && crypto.subtle.digest) {
      try {
        var buf = await crypto.subtle.digest("SHA-256", bytes);
        var arr = new Uint8Array(buf), hex = "";
        for (var i = 0; i < arr.length; i++) hex += ("0" + arr[i].toString(16)).slice(-2);
        return hex;
      } catch (e) { /* crypto.subtle مش متاح هنا: نحسب يدوي */ }
    }
    return sha256HexPure(bytes);
  }

  /* -------------------- المكتبات والمتتبعات المرصودة -------------------- */

  var APK_LIBS = [
    { id: "flutter", name: "Flutter", category: "إطار", paths: [/^lib\/[^\/]+\/libflutter\.so$/, /^lib\/[^\/]+\/libapp\.so$/, /^assets\/flutter_assets\//] },
    { id: "react-native", name: "React Native", category: "إطار", paths: [/^lib\/[^\/]+\/libreactnativejni\.so$/, /^assets\/index\.android\.bundle$/, /^lib\/[^\/]+\/libhermes\.so$/], strings: ["com/facebook/react/"] },
    { id: "unity", name: "Unity", category: "لعبة/محرك", paths: [/^lib\/[^\/]+\/libunity\.so$/, /^lib\/[^\/]+\/libil2cpp\.so$/, /^assets\/bin\/Data\//], strings: ["com/unity3d/"] },
    { id: "cordova", name: "Apache Cordova", category: "إطار", paths: [/^assets\/www\/cordova\.js$/, /^assets\/www\/cordova_plugins\.js$/] },
    { id: "capacitor", name: "Capacitor", category: "إطار", paths: [/^assets\/capacitor\.config\.json$/, /^assets\/public\//] },
    { id: "xamarin", name: "Xamarin / .NET MAUI", category: "إطار", paths: [/^lib\/[^\/]+\/libmonodroid\.so$/, /^lib\/[^\/]+\/libxamarin-app\.so$/], strings: ["mono/android/"] },
    { id: "exoplayer", name: "ExoPlayer / Media3", category: "وسائط", strings: ["com/google/android/exoplayer2/", "androidx/media3/"] },
    { id: "firebase", name: "Firebase", category: "خدمات جوجل", strings: ["com/google/firebase/"] },
    { id: "facebook-sdk", name: "Facebook SDK", category: "SDK", strings: ["com/facebook/appevents/", "com/facebook/login/", "com/facebook/FacebookSdk"], paths: [/^lib\/[^\/]+\/libfbjni\.so$/] },
    { id: "admob", name: "Google AdMob", category: "إعلانات", strings: ["com/google/android/gms/ads/"] },
    { id: "play-billing", name: "Google Play Billing", category: "دفع", strings: ["com/android/billingclient/"] },
    { id: "okhttp", name: "OkHttp", category: "شبكة", strings: ["okhttp3/"] },
    { id: "retrofit", name: "Retrofit", category: "شبكة", strings: ["retrofit2/"] },
    { id: "glide", name: "Glide", category: "صور", strings: ["com/bumptech/glide/"] }
  ];

  var APK_TRACKERS = [
    { id: "google-analytics", name: "Google Analytics / Firebase Analytics", category: "تحليلات", strings: ["com/google/firebase/analytics/", "com/google/android/gms/analytics/"] },
    { id: "admob-trk", name: "Google AdMob", category: "إعلانات", strings: ["com/google/android/gms/ads/"] },
    { id: "facebook-trk", name: "Meta / Facebook SDK", category: "إعلانات وتتبع", strings: ["com/facebook/appevents/", "com/facebook/ads/"] },
    { id: "crashlytics", name: "Firebase Crashlytics", category: "أعطال", strings: ["com/google/firebase/crashlytics/"] },
    { id: "fcm", name: "Firebase Cloud Messaging", category: "إشعارات", strings: ["com/google/firebase/messaging/"] },
    { id: "appsflyer", name: "AppsFlyer", category: "إسناد تسويقي", strings: ["com/appsflyer/"] },
    { id: "adjust", name: "Adjust", category: "إسناد تسويقي", strings: ["com/adjust/sdk/"] },
    { id: "branch", name: "Branch", category: "إسناد تسويقي", strings: ["io/branch/referral/"] },
    { id: "onesignal", name: "OneSignal", category: "إشعارات", strings: ["com/onesignal/"] },
    { id: "amplitude", name: "Amplitude", category: "تحليلات", strings: ["com/amplitude/api/"] },
    { id: "mixpanel", name: "Mixpanel", category: "تحليلات", strings: ["com/mixpanel/android/"] },
    { id: "segment", name: "Segment", category: "تحليلات", strings: ["com/segment/analytics/"] },
    { id: "sentry", name: "Sentry", category: "أعطال", strings: ["io/sentry/"] },
    { id: "bugsnag", name: "Bugsnag", category: "أعطال", strings: ["com/bugsnag/android/"] },
    { id: "applovin", name: "AppLovin", category: "إعلانات", strings: ["com/applovin/"] },
    { id: "ironsource", name: "ironSource", category: "إعلانات", strings: ["com/ironsource/"] },
    { id: "unity-ads", name: "Unity Ads", category: "إعلانات", strings: ["com/unity3d/ads/"] },
    { id: "vungle", name: "Vungle / Liftoff", category: "إعلانات", strings: ["com/vungle/"] },
    { id: "startio", name: "Start.io", category: "إعلانات", strings: ["com/startapp/"] },
    { id: "appmetrica", name: "Yandex AppMetrica", category: "تحليلات", strings: ["com/yandex/metrica/"] },
    { id: "huawei-analytics", name: "Huawei Analytics", category: "تحليلات", strings: ["com/huawei/hms/analytics/"] },
    { id: "clevertap", name: "CleverTap", category: "تحليلات", strings: ["com/clevertap/android/"] },
    { id: "moengage", name: "MoEngage", category: "تحليلات", strings: ["com/moengage/"] },
    { id: "countly", name: "Countly", category: "تحليلات", strings: ["ly/count/android/"] },
    { id: "flurry", name: "Flurry", category: "تحليلات", strings: ["com/flurry/"] }
  ];

  function apkStringPatterns() {
    var pats = [];
    APK_LIBS.forEach(function (L) {
      (L.strings || []).forEach(function (s) { pats.push({ key: "lib:" + L.id, needle: s }); });
    });
    APK_TRACKERS.forEach(function (T) {
      (T.strings || []).forEach(function (s) { pats.push({ key: "trk:" + T.id, needle: s }); });
    });
    return pats;
  }

  async function scanApkDex(bytes, zip) {
    var dexEntries = (zip.entries || []).filter(function (e) { return /^classes\d*\.dex$/i.test(e.name); });
    dexEntries.sort(function (a, b) { return a.name < b.name ? -1 : 1; });
    var hits = {};
    var scanned = 0, totalBytes = 0, skipped = 0;
    var patterns = apkStringPatterns();
    for (var i = 0; i < dexEntries.length; i++) {
      var e = dexEntries[i];
      if (e.uncompSize > APK_MAX_DEX_BYTES || totalBytes + e.uncompSize > APK_MAX_DEX_BYTES) { skipped++; continue; }
      try {
        var data = await extractZipEntry(bytes, e, APK_MAX_DEX_BYTES);
        var text = apkBytesToLatin1(data, 0, data.length);
        totalBytes += data.length;
        scanned++;
        for (var j = 0; j < patterns.length; j++) {
          var pat = patterns[j];
          if (hits[pat.key]) continue;
          if (text.indexOf(pat.needle) !== -1) hits[pat.key] = e.name + ": " + pat.needle;
        }
      } catch (err) {
        /* مدخل dex مش مقروء أو أكبر من الحد: بنعديه وبنعدّه في skipped */
        skipped++;
      }
    }
    return { hits: hits, scanned: scanned, skipped: skipped, count: dexEntries.length, bytes: totalBytes };
  }

  function detectApkLibs(entries, dex) {
    var names = (entries || []).map(function (e) { return e.name; });
    var libraries = [], trackers = [];
    APK_LIBS.forEach(function (L) {
      var ev = "";
      if (L.paths) {
        for (var i = 0; i < names.length && !ev; i++) {
          for (var j = 0; j < L.paths.length; j++) if (L.paths[j].test(names[i])) { ev = names[i]; break; }
        }
      }
      if (!ev && dex && dex.hits["lib:" + L.id]) ev = dex.hits["lib:" + L.id];
      if (ev) libraries.push({ id: L.id, name: L.name, category: L.category || "مكتبة", evidence: ev });
    });
    APK_TRACKERS.forEach(function (T) {
      var ev = (dex && dex.hits["trk:" + T.id]) || "";
      if (ev) trackers.push({ id: T.id, name: T.name, category: T.category || "متتبع", evidence: ev });
    });
    return { libraries: libraries, trackers: trackers };
  }

  /* ------------------------------ النتائج ------------------------------ */

  function apkIssue(o) {
    var conf = normalizeConfidence(o.confidence, "review");
    return {
      id: uid("f"),
      path: o.path || "AndroidManifest.xml",
      line: 0,
      severity: normalizeSeverity(o.severity, SEV_MED),
      category: o.category || "security",
      note: !!o.note,
      confidence: conf,
      confidenceLabel: CONF_LABEL[conf] || CONF_LABEL.review,
      evidence: o.evidence ? { line: 0, snippet: o.evidence, reason: o.reason || "" } : null,
      owasp: o.note ? "" : (o.owasp || ""),
      asvs: "",
      rule: o.rule,
      ruleTitle: o.title,
      problem: nz(o.problem),
      why: nz(o.why),
      fix: o.fix || "",
      before: "",
      after: "",
      source: "apk",
      status: "open",
      verification: null
    };
  }

  function buildApkIssues(ctx) {
    var issues = [];
    var m = ctx.manifest || {};
    var add = function (o) { issues.push(apkIssue(o)); };

    if (ctx.manifestError) {
      add({
        rule: "apk-manifest-unreadable", title: "مانيفست مش مقروء", severity: SEV_MED, category: "quality",
        note: true, confidence: "review",
        problem: "مش قادر أقرا AndroidManifest.xml جوه الـ APK",
        why: "المانيفست بصيغة Android Binary XML (AXML) والقراءة وقفت: " + ctx.manifestError + ". فحوص الصلاحيات والمكوّنات مش كاملة.",
        fix: "اتأكد إن الـ APK سليم ومش متعدّل، أو افحصه بأداة زي aapt2 dump badging."
      });
    }

    if (!ctx.manifestError && ctx.manifest) {
      if (m.debuggable) {
        add({
          rule: "apk-debuggable", title: "التطبيق قابل للتشخيص (debuggable)", severity: SEV_HIGH, confidence: "confirmed",
          evidence: 'android:debuggable="true"', owasp: "M8:2024",
          problem: "التطبيق مبني بـ debuggable=true",
          why: "أي حد عنده الجهاز أو adb يقدر يتصل بالتطبيق ويقرا بياناته ويعدّل ملفاته ويشغّل كوده. ده إعداد تطوير ومش المفروض يطلع للإنتاج.",
          fix: "في build.gradle (أو build.gradle.kts) اقفل debuggable للإنتاج:\nandroid {\n  buildTypes {\n    release {\n      debuggable false\n      minifyEnabled true\n    }\n  }\n}\nوبعدها ابني نسخة release: ./gradlew assembleRelease"
        });
      }

      if (m.allowBackup && !m.dataExtractionRules && !m.fullBackupContent) {
        add({
          rule: "apk-allowbackup", title: "نسخ احتياطي للتطبيق مفعّل", severity: SEV_MED,
          confidence: m.allowBackupExplicit ? "confirmed" : "likely",
          evidence: m.allowBackupExplicit ? 'android:allowBackup="true"' : "allowBackup مش محدد (الافتراضي true)", owasp: "M9:2024",
          problem: "allowBackup مفعّل من غير dataExtractionRules",
          why: "بيانات التطبيق ممكن تتنسخ بأوامر adb أو النسخ الاحتياطي للسحابة، فأي بيانات داخلية مش مفروض تطلع من الجهاز ممكن تتسرب.",
          fix: 'في AndroidManifest.xml داخل <application>:\nandroid:allowBackup="false"\nأو لو محتاج نسخ احتياطي محدود:\nandroid:dataExtractionRules="@xml/data_extraction_rules"\nandroid:fullBackupContent="@xml/backup_rules"'
        });
      }

      if (m.usesCleartextTraffic) {
        add({
          rule: m.usesCleartextTrafficExplicit ? "apk-cleartext" : "apk-cleartext-old-sdk",
          title: "اتصالات HTTP غير مشفّرة مسموحة", severity: SEV_MED,
          confidence: m.usesCleartextTrafficExplicit ? "confirmed" : "likely", owasp: "M5:2024",
          evidence: m.usesCleartextTrafficExplicit ? 'android:usesCleartextTraffic="true"' : ("targetSdkVersion=" + m.targetSdkVersion + " أقل من 28 (الافتراضي إن HTTP مسموح)"),
          problem: "التطبيق يسمح باتصالات HTTP بدون تشفير",
          why: "أي بيانات بتبعت على HTTP ممكن تتقري أو تتعدّل في الشبكة (زي واي فاي عام). أندرويد 9+ بيقفل ده افتراضيًا، لكن الإعداد ده بيفتحه.",
          fix: 'في AndroidManifest.xml:\nandroid:usesCleartextTraffic="false"\nوفي res/xml/network_security_config.xml:\n<network-security-config>\n  <base-config cleartextTrafficPermitted="false" />\n</network-security-config>\nواضفه: android:networkSecurityConfig="@xml/network_security_config"'
        });
      }

      if (m.targetSdkVersion != null && m.targetSdkVersion < APK_PLAY_MIN_TARGET_SDK) {
        add({
          rule: "apk-target-sdk", title: "targetSdk قديم", severity: SEV_MED, confidence: "confirmed",
          evidence: "targetSdkVersion=" + m.targetSdkVersion + " · minSdkVersion=" + m.minSdkVersion,
          problem: "targetSdkVersion " + m.targetSdkVersion + " أقل من الحد الحالي لجوجل بلاي (" + APK_PLAY_MIN_TARGET_SDK + ")",
          why: "جوجل بلاي مش بيقبل تحديثات تطبيقات targetSdk أقل من " + APK_PLAY_MIN_TARGET_SDK + "، والتطبيق كمان مش بياخد حمايات أندرويد الجديدة اللي بتتفعّل مع targetSdk أعلى.",
          fix: "في build.gradle:\nandroid {\n  compileSdk " + APK_PLAY_MIN_TARGET_SDK + "\n  defaultConfig {\n    targetSdk " + APK_PLAY_MIN_TARGET_SDK + "\n  }\n}\nوبعدها اختبر التغييرات وحل أي تحذيرات."
        });
      }

      if (m.testOnly) {
        add({
          rule: "apk-testonly", title: "نسخة اختبار (testOnly)", severity: SEV_MED, confidence: "confirmed",
          evidence: 'android:testOnly="true"',
          problem: "التطبيق معلّم كنسخة اختبار (testOnly)",
          why: "نسخة testOnly مش بتتثبت بشكل عادي على الأجهزة إلا بأوامر adb، وده دليل إن الـ APK نسخة اختبار مش نسخة نشر.",
          fix: "شيل android:testOnly من مانيفست الإنتاج (أو خليه false) وابني release من غير فلاج --test."
        });
      }

      (ctx.testArtifacts || []).forEach(function (art) {
        add({
          rule: "apk-test-artifacts", title: "أثر اختبار جوه التطبيق", severity: SEV_LOW, category: "quality", confidence: "confirmed",
          evidence: art,
          problem: "فيه مكوّن اختبار جوه الـ APK: " + art,
          why: "instrumentation أو uses-library بتاعة الاختبار معناها نسخة اختبار، ومش المفروض تطلع للإنتاج.",
          fix: "شيل instrumentation و uses-library android.test.runner من مانيفست الإنتاج، واتأكد إن dependencies الاختبار بعلامة androidTest مش release."
        });
      });

      (ctx.components.exported || []).forEach(function (comp) {
        if (comp.permission) return;
        if (comp.type === "activity" && comp.launcher) return;
        var titles = {
          activity: "Activity مصدّرة بدون permission",
          service: "Service مصدّر بدون permission",
          receiver: "Receiver مصدّر بدون permission",
          provider: "Content Provider مصدّر بدون permission"
        };
        var whyExtra = comp.type === "provider" ? "أي تطبيق تاني على الجهاز يقدر يقرا أو يكتب بيانات الـ provider ده."
          : comp.type === "receiver" ? "أي تطبيق تاني يقدر يبعت له Broadcast ويشغّله."
          : comp.type === "service" ? "أي تطبيق تاني يقدر يشغّل الـ service ويبعتله طلبات."
          : "أي تطبيق تاني يقدر يفتح الـ activity دي.";
        add({
          rule: "apk-exported-" + comp.type, title: "مكوّن مصدّر بدون permission",
          severity: comp.type === "provider" ? SEV_HIGH : SEV_MED, confidence: "confirmed", owasp: "M8:2024",
          path: "AndroidManifest.xml",
          evidence: "<" + comp.type + ' android:name="' + comp.name + '"' +
            (comp.exportedExplicit ? ' android:exported="true"' : " (exported افتراضي بسبب intent-filter)") + ">",
          problem: titles[comp.type] + ": " + (comp.name || "(بدون اسم)"),
          why: whyExtra + " من غير ما يطلب صلاحية.",
          fix: "في AndroidManifest.xml اقفل التصدير لو مش محتاجه:\n<" + comp.type +
            '\n  android:name="' + comp.name + '"\n  android:exported="false" />\nولو لازم يبقى متاح لتطبيقات تانية، احميه بصلاحية:\n<' + comp.type +
            '\n  android:name="' + comp.name + '"\n  android:exported="true"\n  android:permission="' + (m.packageName || "com.example") + '.permission.ACCESS" />'
        });
      });

      (ctx.permissions || []).forEach(function (p) {
        if (p.dangerous) {
          add({
            rule: "apk-dangerous-permission", title: "صلاحية خطرة", severity: SEV_MED, confidence: "review",
            evidence: '<uses-permission android:name="' + p.name + '" />',
            problem: "صلاحية خطرة: " + (p.label || p.name) + " (" + p.name + ")",
            why: "صلاحية من مجموعة خطرة في أندرويد. التطبيق بيطلبها، ولازم تتأكد إنها لازمة لشغله فعلًا؛ لو مش لازمة فاستغلال التطبيق بيقدر يستعملها.",
            fix: 'لو الخاصية مش لازمة شيل السطر من AndroidManifest.xml:\n<uses-permission android:name="' + p.name + '" />\nولو لازمة، اطلبها وقت الاستخدام (runtime request) واشرح للمستخدم ليه قبلها.'
          });
        } else if (p.special) {
          add({
            rule: "apk-special-permission", title: "صلاحية خاصة خطيرة", severity: SEV_MED, confidence: "review",
            evidence: '<uses-permission android:name="' + p.name + '" />',
            problem: "صلاحية خاصة: " + (p.label || p.name) + " (" + p.name + ")",
            why: "دي صلاحية خاصة مش من المجموعات الخطرة العادية، لكنها قوية: ممكن تخلي التطبيق يقرا الشاشة أو يثبت تطبيقات أو يعدّل إعدادات النظام. محتاجة مراجعة إن كانت فعلًا جزء من وظيفة التطبيق.",
            fix: 'راجع الاستخدام في الكود، ولو مش ضروري شيلها:\n<uses-permission android:name="' + p.name + '" />'
          });
        }
      });
    }

    var sig = ctx.signature || {};
    if (!sig.signed) {
      add({
        rule: "apk-unsigned", title: "APK غير موقّع", severity: SEV_HIGH, confidence: "confirmed", owasp: "M7:2024",
        path: "APK",
        evidence: "مفيش META-INF/*.RSA|EC|DSA ولا APK Signing Block",
        problem: "الملف مش موقّع رقميًا",
        why: "أندرويد مش بيثبت APK غير موقّع، والتوقيع هو اللي بيضمن إن الملف منك ومحدش عدّله بعد التوقيع.",
        fix: "وقّع الـ APK بمفتاح release:\nkeytool -genkeypair -keystore release.jks -alias app -keyalg RSA -keysize 2048\n./gradlew assembleRelease\nوتأكد إن signingConfig بنفس المفتاح للتطبيق كله."
      });
    } else if (sig.v1 && !sig.v2 && !sig.v3) {
      add({
        rule: "apk-signature-v1-only", title: "توقيع APK بـ v1 فقط", severity: SEV_MED, confidence: "confirmed", owasp: "M7:2024",
        path: "APK",
        evidence: "META-INF: " + (sig.v1Files || []).join("، ") + " · مفيش APK Signing Block",
        problem: "التوقيع v1 (JAR) بس ومفيش APK Signing Block (v2/v3)",
        why: "توقيع v1 بس بيسيب أجزاء من الـ APK خارج تغطية التوقيع الحديثة، وفاحص التوقيع الأقوى في أندرويد 7+ هو v2/v3. ومفيش APK Signing Block يعني أي تعديل على أجزاء الملف مش بيتكشف زي ما لازم.",
        fix: "فعّل v2 وv3 في إعداد التوقيع (Android Gradle Plugin 7+ بيفعّلهم افتراضيًا):\nandroid {\n  signingConfigs {\n    release {\n      enableV1Signing true\n      enableV2Signing true\n      enableV3Signing true\n    }\n  }\n}"
      });
    } else if (sig.signingBlock && !sig.v2 && !sig.v3 && !sig.v1) {
      add({
        rule: "apk-signature-unknown", title: "APK Signing Block من غير v2/v3", severity: SEV_LOW,
        note: true, confidence: "review", path: "APK",
        evidence: "block ids: " + (sig.blockIds || []).join("، "),
        problem: "فيه APK Signing Block بس مفيش v2/v3 معروفين ولا توقيع v1",
        why: "الهيكل بتاع التوقيع موجود، لكن مفيش معرّف v2/v3 معروف جواه. محتاج مراجعة يدوية.",
        fix: ""
      });
    }
    if (sig.malformed) {
      add({
        rule: "apk-signature-malformed", title: "APK Signing Block تالف", severity: SEV_MED,
        note: true, confidence: "review", path: "APK",
        problem: "هيكل APK Signing Block مش سليم",
        why: "الماجيك موجود لكن أحجام البلوكات جواه مش متسقة، فمش قادر أحدد إصدارات التوقيع بثقة.",
        fix: ""
      });
    }
    return issues;
  }

  function emptyApkComponents() {
    return { activities: [], services: [], receivers: [], providers: [], exported: [], counts: { activities: 0, services: 0, receivers: 0, providers: 0, total: 0, exported: 0, exportedWithoutPermission: 0 } };
  }

  function buildApkLine(r) {
    var bits = [];
    var m = r.manifest || {};
    if (m.packageName) bits.push(m.packageName);
    if (m.versionName || m.versionCode != null) bits.push("v" + (m.versionName || "?") + (m.versionCode != null ? " (" + m.versionCode + ")" : ""));
    if (m.targetSdkVersion != null) bits.push("targetSdk " + m.targetSdkVersion);
    bits.push(arCount(r.issues.length, "result"));
    if (r.libraries && r.libraries.length) bits.push(r.libraries.length + " مكتبة");
    if (r.trackers && r.trackers.length) bits.push(r.trackers.length + " متتبع");
    return "APK: " + bits.join(" · ");
  }

  async function analyzeApk(input, opts) {
    opts = opts || {};
    var bytes;
    if (input instanceof Uint8Array) bytes = input;
    else if (input && input.buffer) bytes = new Uint8Array(input.buffer, input.byteOffset || 0, input.byteLength || input.length);
    else return { ok: false, error: "مفيش ملف APK." };
    if (!bytes.length) return { ok: false, error: "الملف فاضي." };
    if (bytes.length > APK_MAX_BYTES) {
      return { ok: false, error: "حجم الملف " + Math.round(bytes.length / 1024 / 1024) + " م.ب أكبر من الحد المحلي (" + Math.round(APK_MAX_BYTES / 1024 / 1024) + " م.ب)." };
    }
    var zip = readApkZip(bytes);
    if (!zip.ok) return { ok: false, error: zip.error };
    var manifestEntry = null;
    for (var i = 0; i < zip.entries.length; i++) if (zip.entries[i].name === "AndroidManifest.xml") { manifestEntry = zip.entries[i]; break; }
    if (!manifestEntry) {
      return { ok: false, error: "الملف ده مش APK أندرويد: مفيش AndroidManifest.xml جواه. لو قصدك ZIP عادي، استخدم فحص الكود." };
    }

    var manifestData = null, manifestError = "", manifestFormat = "", axmlRoot = null;
    try {
      var mbytes = await extractZipEntry(bytes, manifestEntry, APK_MAX_MANIFEST_BYTES);
      if (mbytes.length >= 8 && apkU16(mbytes, 0) === 0x0003) {
        var parsed = parseAxml(mbytes);
        if (parsed.ok) { axmlRoot = parsed.root; manifestFormat = "axml"; }
        else manifestError = parsed.error || "AXML تالف";
      } else {
        var text = apkBytesToUtf8(mbytes, 0, mbytes.length);
        if (/<manifest\b/i.test(text)) {
          axmlRoot = parseTextXmlTree(text);
          manifestFormat = "text";
        } else manifestError = "المانيفست مش AXML ثنائي ومش XML نصي";
      }
    } catch (e) {
      if (e && e.code === "too_big") manifestError = "AndroidManifest.xml أكبر من الحد (8 م.ب)";
      else if (e && e.code === "no_inflate") manifestError = "المتصفح ده مش بيدعم فك ضغط deflate-raw، فمش قادر أفتح ملفات APK المضغوطة.";
      else if (e && e.code === "unsupported_method") manifestError = "AndroidManifest.xml مضغوط بطريقة مش مدعومة";
      else manifestError = "مش قادر أفتح AndroidManifest.xml جوه الـ APK";
    }

    var components = emptyApkComponents();
    var testArtifacts = [];
    var permissions = [];
    if (axmlRoot) {
      manifestData = extractApkManifest(axmlRoot);
      components = extractApkComponents(axmlRoot, manifestData);
      permissions = extractApkPermissions(axmlRoot);
      permissions.forEach(function (p) {
        var info = apkPermissionInfo(p.name);
        p.dangerous = info.dangerous;
        p.special = info.special;
        p.label = info.label || "";
        p.group = info.group || "";
      });
      testArtifacts = extractTestArtifacts(axmlRoot);
    }

    var signature = analyzeApkSignature(bytes, zip);
    var sha256 = await sha256Hex(bytes);
    var dex = await scanApkDex(bytes, zip);
    var libs = detectApkLibs(zip.entries, dex);

    var ctx = {
      manifest: manifestData, manifestError: manifestError,
      components: components, permissions: permissions, testArtifacts: testArtifacts,
      signature: signature
    };
    var issues = buildApkIssues(ctx);

    var result = {
      ok: true, fileName: nz(opts.fileName).slice(0, 200),
      size: bytes.length, entryCount: zip.entries.length, entriesTruncated: !!zip.truncated,
      sha256: sha256,
      manifestFormat: manifestFormat, manifestError: manifestError, manifest: manifestData,
      components: components, permissions: permissions,
      signature: signature, testArtifacts: testArtifacts,
      libraries: libs.libraries, trackers: libs.trackers,
      dex: { count: dex.count, scanned: dex.scanned, skipped: dex.skipped, bytes: dex.bytes },
      issues: issues
    };
    result.line = buildApkLine(result);
    return result;
  }

  return {
    init: init, getRules: getRules, getWarnings: getWarnings, ruleById: ruleById, ruleLabel: ruleLabel, listChecks: listChecks,
    SEV_HIGH: SEV_HIGH, SEV_MED: SEV_MED, SEV_LOW: SEV_LOW, SEV_RANK: SEV_RANK, SEV_KEY: SEV_KEY,
    STATUS_LABEL: STATUS_LABEL,
    parsePaste: parsePaste, safePath: safePath, headerName: headerName,
    scanFile: scanFile, projectScan: projectScan, localScan: localScan, statsOf: statsOf,
    extractJsonArray: extractJsonArray, validateAiIssues: validateAiIssues,
    normalizeSeverity: normalizeSeverity, normalizeCategory: normalizeCategory,
    diffLines: diffLines, lineAt: lineAt, splitLines: splitLines,
    targetText: targetText, applyFix: applyFix, verifyFix: verifyFix,
    findingsForRule: findingsForRule, securityRulesOf: securityRulesOf, similarProblem: similarProblem,
    toZip: toZip, buildReport: buildReport, fmtDate: fmtDate, arCount: arCount, AR_UNITS: AR_UNITS,
    looksLikeCode: looksLikeCode, isPlaceholder: isPlaceholder, looksRandomValue: looksRandomValue,
    isProjectLike: isProjectLike, literalKind: literalKind, assignmentValueKind: assignmentValueKind,
    maskSecret: maskSecret, uid: uid, nz: nz,
    CONF_LABEL: CONF_LABEL, normalizeConfidence: normalizeConfidence,
    isDataFile: isDataFile, isSecretFile: isSecretFile, baseName: baseName,
    analyzeExpr: analyzeExpr, detectLocalEscapers: detectLocalEscapers,
    buildBlocks: buildBlocks, handledAt: handledAt, expressionEnd: expressionEnd, splitTop: splitTop,
    filterUploads: filterUploads, uploadSkipInfo: uploadSkipInfo, summarizeSkipped: summarizeSkipped, UPLOAD_SKIPS: UPLOAD_SKIPS,
    depKindOf: depKindOf, isDepFile: isDepFile, specVersion: specVersion, parseDependencyFile: parseDependencyFile,
    scanDependencies: scanDependencies, dependencyIssues: dependencyIssues, DEP_LIMIT: DEP_LIMIT,
    priorities: priorities, priorityBands: function () { return PRIORITY_BANDS.slice(); },
    buildSettings: buildSettings, parseSettings: parseSettings, settingsFileName: settingsFileName,
    buildJsonReport: buildJsonReport, reportFileName: reportFileName, historyEntry: historyEntry,
    friendlyError: friendlyError, LIMIT_LINES: LIMIT_LINES, SETTINGS_KIND: SETTINGS_KIND, SETTINGS_VERSION: SETTINGS_VERSION,
    analyzeApk: analyzeApk, readApkZip: readApkZip, extractZipEntry: extractZipEntry,
    parseAxml: parseAxml, parseTextXmlTree: parseTextXmlTree,
    sha256Hex: sha256Hex, sha256HexPure: sha256HexPure, analyzeApkSignature: analyzeApkSignature,
    apkPermissionInfo: apkPermissionInfo, APK_PLAY_MIN_TARGET_SDK: APK_PLAY_MIN_TARGET_SDK,
    APK_MAX_BYTES: APK_MAX_BYTES, APK_LIMITS: { maxBytes: APK_MAX_BYTES, maxEntries: APK_MAX_ENTRIES, maxManifestBytes: APK_MAX_MANIFEST_BYTES, maxDexBytes: APK_MAX_DEX_BYTES }
  };
});
