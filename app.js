/* فاحص — app.js: الواجهة. المنطق كله في core.js، والـ API في /api. */
(function () {
  "use strict";

  var C = window.FahesCore;
  var MAX_FILE = 300 * 1024;
  var MAX_TOTAL = 2 * 1024 * 1024;
  var HISTORY_KEY = "fahes.history.v1";
  var HISTORY_MAX = 20;

  var S = {
    files: [],
    depFiles: [],
    deps: null,
    sca: null,
    issues: [],
    ai: { enabled: false, consent: false, status: "off", done: 0, total: 0, model: null, errors: [], reviewed: [] },
    url: null,
    apk: null,
    apkFile: null,
    apkBusy: false,
    verifyLog: [],
    lastMode: "code",
    scanning: false,
    pending: null,
    rulesReady: false
  };

  var D = {};

  /* ------------------------------- أدوات ------------------------------- */

  function $(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function clear(n) { while (n && n.firstChild) n.removeChild(n.firstChild); }

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  /* أقواس عزل اتجاه: المصطلح/الكود الإنجليزي جوه جملة عربية بيتعزل LTR
     عشان الجملة متتقلبش والكود ما يتلخبطش. */
  var LATIN_RUN = /[A-Za-z0-9][A-Za-z0-9_$@.:\/\\\-\[\]{}()<>=+*&|^%#!?,;~`"']*/g;

  function mixed(text) {
    var frag = document.createDocumentFragment();
    var s = String(text == null ? "" : text);
    var last = 0, m;
    LATIN_RUN.lastIndex = 0;
    while ((m = LATIN_RUN.exec(s))) {
      if (m.index > last) frag.appendChild(document.createTextNode(s.slice(last, m.index)));
      if (/[A-Za-z]/.test(m[0])) {
        var b = document.createElement("bdi");
        b.setAttribute("dir", "ltr");
        b.className = "ltr-tok";
        b.textContent = m[0];
        frag.appendChild(b);
      } else {
        frag.appendChild(document.createTextNode(m[0]));
      }
      last = m.index + m[0].length;
    }
    if (last < s.length) frag.appendChild(document.createTextNode(s.slice(last)));
    return frag;
  }

  function setMixed(node, text) { clear(node); node.appendChild(mixed(text)); return node; }

  function n(nb, unit) { return C.arCount ? C.arCount(nb, unit) : String(nb); }

  var toastTimer = null;
  function toast(msg, bad) {
    D.toast.textContent = msg;
    D.toast.className = "toast" + (bad ? " bad" : "");
    D.toast.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { D.toast.hidden = true; }, 4200);
  }

  function apiAvailable() {
    return location.protocol === "http:" || location.protocol === "https:";
  }

  function copyText(t, label) {
    if (!t) return;
    var okMsg = label ? ("اتنسخ: " + label) : "اتنسخ";
    function fallback() {
      var ta = document.createElement("textarea");
      ta.value = t;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); toast(okMsg); } catch (e) { toast("مش قادر أنسخ، علّم على النص وانسخه يدوي", true); }
      document.body.removeChild(ta);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(t).then(function () { toast(okMsg); }, fallback);
    } else fallback();
  }

  function download(name, blob) {
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1500);
  }

  function fmtSize(n) {
    if (n < 1024) return n + " بايت";
    if (n < 1024 * 1024) return Math.round(n / 1024) + " ك.ب";
    return (n / 1024 / 1024).toFixed(1) + " م.ب";
  }

  function switchTab(name) {
    Array.prototype.forEach.call(document.querySelectorAll(".tab"), function (t) {
      t.classList.toggle("is-on", t.getAttribute("data-tab") === name);
    });
    ["code", "url", "apk", "results", "how"].forEach(function (k) {
      var pane = $("pane-" + k);
      if (pane) pane.hidden = k !== name;
    });
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  /* --------------------------- تحميل القواعد --------------------------- */

  function loadRules() {
    return fetch("rules.json", { cache: "no-cache" })
      .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
      .then(function (j) {
        var meta = C.init(j);
        S.rulesReady = true;
        var ch = C.listChecks();
        var count = ch.groups.reduce(function (n, g) { return n + g.items.length; }, 0);
        D.rulesMeta.textContent = "قائمة الفحوصات: " + count + " فحص · آخر تحديث " + (meta.updatedAt || "-");
        renderRules();
        return true;
      })
      .catch(function (e) {
        S.rulesReady = false;
        D.rulesMeta.textContent = "قائمة الفحوصات مش محمّلة";
        toast("مش قادر أحمّل قائمة الفحوصات. الخطوة الجاية: حدّث الصفحة، ولو نفس الحكاية اتأكد إن rules.json موجودة جنب index.html.", true);
        S.rulesError = "rules";
        return false;
      });
  }

  function renderRules() {
    if (!S.rulesReady) return;
    var data = C.listChecks();
    var q = (D.rulesFilter.value || "").trim().toLowerCase();
    var warn = C.getWarnings ? C.getWarnings() : [];
    D.rulesInfo.textContent = "الإصدار " + (data.meta.version || "-") + " · آخر تحديث " + (data.meta.updatedAt || "-") +
      " · المعايير: " + (data.meta.standards || []).map(function (s) { return s.name + " " + s.version; }).join("، ") +
      (warn.length ? " · تنبيه: " + warn.length + " قاعدة نمطها غلط ومش شغالة" : "");

    clear(D.rulesList);
    var shown = 0;
    data.groups.forEach(function (g) {
      var items = g.items.filter(function (it) {
        if (!q) return true;
        return (it.id + " " + it.title + " " + (it.owasp || "") + " " + (it.asvs || "")).toLowerCase().indexOf(q) !== -1;
      });
      if (!items.length) return;
      D.rulesList.appendChild(el("h4", "hint", g.title + " (" + items.length + ")"));
      shown += items.length;
      items.forEach(function (it) {
        var row = el("div", "rule-row");
        row.appendChild(el("span", "rid", it.id));
        row.appendChild(el("span", "rtitle", it.title || ""));
        var ref = [it.owasp, it.asvs].filter(Boolean).join(" · ");
        if (ref) row.appendChild(el("span", "rref", ref));
        row.appendChild(el("span", "chip " + (it.category === "security" ? "kind-sec" : ""), it.severity));
        D.rulesList.appendChild(row);
      });
    });
    if (!shown) D.rulesList.appendChild(el("p", "empty", "مفيش فحص مطابق للبحث."));
  }

  /* ----------------------------- الملفات ----------------------------- */

  function uniquePath(p) {
    var exists = function (x) { return S.files.some(function (f) { return f.path === x; }); };
    if (!exists(p)) return p;
    var m = /(\.[A-Za-z0-9]+)$/.exec(p);
    var base = m ? p.slice(0, -m[1].length) : p;
    var ext = m ? m[1] : "";
    var i = 2;
    while (exists(base + "-" + i + ext)) i++;
    return base + "-" + i + ext;
  }

  function addFiles(list) {
    var added = 0, total = S.files.reduce(function (n, f) { return n + f.current.length; }, 0);
    list.forEach(function (f) {
      var content = String(f.content == null ? "" : f.content);
      if (!content.trim()) return;
      if (content.length > MAX_FILE) { toast("الملف " + f.path + " أكبر من 300 كيلوبايت واتجاهل", true); return; }
      if (total + content.length > MAX_TOTAL) { toast("الحجم الكلي زاد عن 2 ميجابايت، فيه ملفات اتجاهلت", true); return; }
      total += content.length;
      S.files.push({
        id: C.uid("f"),
        path: uniquePath(C.safePath(f.path)),
        original: content,
        current: content,
        source: f.source || "paste"
      });
      added++;
    });
    renderFiles();
    return added;
  }

  function fileOf(path) {
    for (var i = 0; i < S.files.length; i++) if (S.files[i].path === path) return S.files[i];
    return null;
  }

  function renderFiles() {
    clear(D.filesList);
    S.files.forEach(function (f) {
      var row = el("div", "file");
      row.appendChild(el("span", "name", f.path));
      row.appendChild(el("span", "size", n(C.splitLines(f.current).length, "line") + " · " + fmtSize(f.current.length)));
      var view = el("button", "view", "عرض");
      view.type = "button";
      view.addEventListener("click", function () { toggleView(row, f); });
      row.appendChild(view);
      var rm = el("button", "rm", "✕");
      rm.type = "button";
      rm.title = "شيل الملف";
      rm.addEventListener("click", function () {
        S.files = S.files.filter(function (x) { return x.id !== f.id; });
        renderFiles();
      });
      row.appendChild(rm);
      D.filesList.appendChild(row);
    });

    var lines = 0, bytes = 0;
    S.files.forEach(function (f) { lines += C.splitLines(f.current).length; bytes += f.current.length; });
    D.filesCount.textContent = S.files.length ? (n(S.files.length, "file") + " · " + n(lines, "line") + " · " + fmtSize(bytes)) : "مفيش ملفات";
    D.filesEmpty.hidden = S.files.length > 0;
  }

  function toggleView(row, f) {
    var next = row.nextElementSibling;
    if (next && next.classList.contains("fileview")) { next.remove(); return; }
    var pre = el("pre", "fileview", f.current.slice(0, 20000));
    row.parentNode.insertBefore(pre, row.nextSibling);
  }

  function readFileText(file) {
    if (file.text) return file.text();
    return new Promise(function (res, rej) {
      var r = new FileReader();
      r.onload = function () { res(String(r.result || "")); };
      r.onerror = function () { rej(new Error("مش قادر أقرا " + file.name)); };
      r.readAsText(file);
    });
  }

  var TEXT_EXT = /\.(?:js|mjs|cjs|jsx|ts|tsx|html?|css|scss|sass|less|json|jsonc|py|php|rb|go|java|kt|kts|dart|cs|c|cc|cpp|h|hpp|sql|sh|bash|zsh|ps1|bat|cmd|yml|yaml|toml|ini|conf|cfg|env|md|mdx|txt|xml|svg|gradle|properties|plist|vue|svelte|astro|ex|exs|rs|swift|m|mm|scala|clj|lua|pl|r|tf)$/i;

  function isTextFileName(f) {
    var name = String((f && f.name) || "");
    if (/^(?:dockerfile|makefile|procfile|gemfile|rakefile|readme|license|changelog)$/i.test(name)) return true;
    if (/\.env|\.gitignore$|\.gitattributes$|\.editorconfig$|\.npmrc$/i.test(name)) return true;
    if (TEXT_EXT.test(name)) return true;
    if (f && f.type && /^(?:text\/|application\/json|application\/xml|application\/javascript)/i.test(f.type)) return true;
    return false;
  }

  /* بنفلتر المسارات المستبعدة قبل ما نقرا محتواها أصلًا: مجلد زي
     node_modules ممكن يبقى آلاف الملفات، ومفيش داعي نقراها كلها عشان نرميها. */
  function prefilterByPath(fileList) {
    var keep = [], skipped = [];
    Array.prototype.slice.call(fileList || []).forEach(function (f) {
      var p = f.webkitRelativePath || f.relativePath || f.name || "";
      var info = C.uploadSkipInfo ? C.uploadSkipInfo(p) : null;
      if (info) { skipped.push({ path: p, reason: info.label, why: info.why }); return; }
      var base = p.split("/").pop() || p;
      if (/^\./.test(base) && !/^\.env|\.gitignore$|\.gitattributes$|\.editorconfig$|\.npmrc$/i.test(base)) {
        skipped.push({ path: p, reason: "ملف مخفي", why: "ملفات نظام مش كود" });
        return;
      }
      keep.push(f);
    });
    return { keep: keep, skipped: skipped };
  }

  /* سطر «إيه اللي اتخطى وليه» جنب زر الرفع. */
  function renderSkipLine(skipped, added) {
    S.skipped = (skipped || []).slice(0, 200);
    var line = C.summarizeSkipped(skipped || []);
    if (added) line = line ? line + " · اتضاف " + n(added, "file") : "اتضاف " + n(added, "file") + " للفحص";
    D.skipLine.hidden = !line;
    D.skipLine.textContent = line || "";

    var examples = (skipped || []).slice(0, 6).map(function (s) {
      return s.path + " — " + s.reason + (s.why ? " (" + s.why + ")" : "");
    });
    D.skipMore.hidden = !examples.length;
    D.skipMore.textContent = examples.length ? "أمثلة: " + examples.join(" · ") : "";
  }

  function handleUpload(fileList) {
    var pre = prefilterByPath(fileList);
    if (!pre.keep.length && !pre.skipped.length) return;

    var jobs = pre.keep.map(function (f) {
      var path = f.webkitRelativePath || f.relativePath || f.name;
      if (f.size > MAX_FILE) {
        return Promise.resolve({ skipped: { path: path, reason: "أكبر من الحد", why: "الحد 300 ك.ب للملف (ملفات الاعتماديات 2 م.ب)" } });
      }
      if (!isTextFileName(f)) {
        return Promise.resolve({ skipped: { path: path, reason: "مش نص", why: "مفيش كود في النوع ده" } });
      }
      return readFileText(f)
        .then(function (text) { return { file: { path: path, content: text, source: "upload" } }; })
        .catch(function () { return { skipped: { path: path, reason: "اتقرش", why: "المتصفح مش قادر يقرا الملف، يمكن مقفول أو تالف" } }; });
    });

    Promise.all(jobs).then(function (results) {
      var skipped = pre.skipped.slice();
      var list = [];
      results.forEach(function (r) {
        if (r && r.file) list.push(r.file);
        if (r && r.skipped) skipped.push(r.skipped);
      });

      var filtered = C.filterUploads(list, { maxFile: MAX_FILE, maxTotal: MAX_TOTAL });
      filtered.skipped.forEach(function (s) { skipped.push(s); });

      /* ملفات قفل الاعتماديات (package-lock/composer.lock/pubspec.lock) بتروح
         للحزمة بدل ما تتشال، عشان محلل الاعتماديات يقرا الإصدارات المثبتة. */
      (filtered.deps || []).forEach(function (d) {
        if (!S.depFiles.some(function (x) { return x.path === d.path; })) S.depFiles.push(d);
      });

      var added = addFiles(filtered.files);
      renderSkipLine(skipped, added);
      if (added) toast("اتضاف " + n(added, "file") + " للفحص");
      else toast(skipped.length ? "مفيش ملف ينفع يتفحص في اللي اخترته — السبب مكتوب تحت" : "مفيش ملفات اتضافت", true);
    }).catch(function (e) {
      toast(C.friendlyError ? C.friendlyError(e) : "مش قادر أقرا الملفات دي. جرّب تاني.", true);
    });
  }

  /* ----------------------------- الفحص ----------------------------- */

  function withStatus(i) {
    i.status = i.after ? "fix_ready" : "open";
    return i;
  }

  function targetFiles() {
    return S.files.map(function (f) { return { path: f.path, content: f.current }; });
  }

  function setProgress(on, done, total, label) {
    D.scanProgress.hidden = !on;
    if (!on) return;
    var pct = total ? Math.round((done / total) * 100) : 0;
    D.scanBar.style.width = (done === 0 ? 8 : pct) + "%";
    D.scanProgressText.textContent = label || "";
  }

  async function reviewFile(file) {
    var r = await fetch("/api/review", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        file: { path: file.path, content: file.current },
        context: {
          files: S.files.map(function (f) { return f.path; }),
          isProject: S.files.length > 1,
          // "فيه اختبارات" بيتحسب لمشروع حقيقي بس، مش لمقتطف ملف واحد
          hasTests: S.files.length > 1 && S.files.some(function (f) { return /(^|\/)(__tests__|tests?|spec)\//i.test(f.path) || /\.(test|spec)\.[a-z0-9]+$/i.test(f.path); })
        }
      })
    });
    var data = await r.json().catch(function () { return {}; });
    if (!r.ok) {
      var e = new Error(data.error || "السيرفر مش راد دلوقتي.");
      e.code = data.code;
      e.userMessage = data.error || "السيرفر مش راد دلوقتي.";
      e.next = data.next || "";
      throw e;
    }
    if (data.model) S.ai.model = data.model;
    if (data.truncated) file.aiTruncated = true;
    var v = C.validateAiIssues(data.issues || [], file.path);
    return v.issues.map(function (i) { i.path = file.path; return i; });
  }

  async function runAi() {
    S.ai.status = "running";
    S.ai.done = 0;
    S.ai.total = S.files.length;
    S.ai.errors = [];
    S.ai.model = null;
    S.ai.reviewed = [];

    for (var idx = 0; idx < S.files.length; idx++) {
      var file = S.files[idx];
      setProgress(true, idx, S.files.length, "بيراجع " + (idx + 1) + " من " + S.files.length + ": " + file.path);
      try {
        var list = await reviewFile(file);
        list.forEach(function (ni) {
          var dup = S.issues.some(function (oi) {
            return oi.path === ni.path && (oi.line === ni.line || !ni.line) && (oi.rule === ni.rule || C.similarProblem(oi.problem, ni.problem));
          });
          if (!dup) S.issues.push(withStatus(ni));
        });
        S.ai.reviewed.push(file.path);
      } catch (e) {
        var why = C.friendlyError ? C.friendlyError(e) : "مراجعة الـ AI ما تمتش.";
        file.aiError = why;
        S.ai.errors.push(file.path + ": " + why);
      }
      S.ai.done = idx + 1;
      renderResults();
    }

    if (S.ai.errors.length && S.ai.reviewed.length === 0) S.ai.status = "failed";
    else S.ai.status = "done";
    setProgress(false);
    renderResults();
  }

  async function startScan() {
    if (S.scanning) return;
    if (!S.files.length) { toast("ضيف ملف الأول", true); switchTab("code"); return; }
    if (!S.rulesReady) {
      var ok = await loadRules();
      if (!ok) return;
    }

    S.scanning = true;
    S.lastMode = "code";
    S.issues = [];
    S.verifyLog = [];
    var wantAi = !!D.aiToggle.checked;
    var consented = !!D.aiConsent.checked;
    S.ai.enabled = wantAi && consented;
    S.ai.consent = consented;
    S.ai.errors = [];
    S.ai.reviewed = [];
    S.ai.done = 0;
    S.ai.total = S.files.length;
    D.scanBtn.disabled = true;

    var local = C.localScan(targetFiles());
    S.issues = local.issues.map(withStatus);
    S.localStats = local.stats;

    /* الاعتماديات: قراءة محلية في المتصفح، وبعدها اللي عايز OSV يضغط الزر. */
    S.deps = C.scanDependencies(targetFiles().concat(S.depFiles));
    S.sca = null;
    C.dependencyIssues(S.deps).forEach(function (i) { S.issues.push(withStatus(i)); });
    setProgress(true, 0, S.files.length, "فحص محلي…");
    renderResults();
    switchTab("results");

    if (S.ai.enabled) {
      if (!apiAvailable()) {
        S.ai.status = "unavailable";
        setProgress(false);
      } else {
        await runAi();
      }
    } else {
      S.ai.status = wantAi ? "needs_consent" : "off";
      setProgress(false);
      if (wantAi && !consented) toast("الـ AI محتاج موافقة صريحة الأول: علّم على مربع الموافقة تحت المفتاح. الفحص الساكن اشتغل.", true);
    }

    S.scanning = false;
    D.scanBtn.disabled = false;
    setProgress(false);
    renderResults();
    pushHistory("code");
    toast("خلص الفحص الساكن: " + n(S.issues.length, "result"));
  }

  /* ----------------------------- العرض ----------------------------- */

  function urlIssues() {
    if (!S.url || !S.url.issues) return [];
    return S.url.issues.map(function (i) {
      return Object.assign({}, i, {
        path: i.where || "الرابط",
        line: i.line || 0,
        status: (S.url.statuses && S.url.statuses[i.id]) || "open",
        isUrl: true
      });
    });
  }

  function apkIssues() {
    if (!S.apk || !S.apk.issues) return [];
    return S.apk.issues;
  }

  function allIssues() {
    return S.issues.concat(urlIssues()).concat(apkIssues());
  }

  function countsOf(list) {
    var c = { high: 0, med: 0, low: 0, verified: 0, unverified: 0, security: 0, quality: 0, notes: 0, review: 0 };
    list.forEach(function (i) {
      if (i.status === "fixed_verified") { c.verified++; return; }
      if (i.status === "fixed_unverified") { c.unverified++; return; }
      if (i.note) {
        c.notes++;
        if (i.confidence === "review") c.review++;
        return;
      }
      if (i.severity === "عالي") c.high++;
      else if (i.severity === "متوسط") c.med++;
      else c.low++;
      if (i.category === "security") c.security++; else c.quality++;
    });
    return c;
  }

  function confidenceChip(issue) {
    var conf = issue.confidence || "review";
    var label = issue.confidenceLabel || C.CONF_LABEL[conf] || "مراجعة";
    var chip = el("span", "chip conf conf-" + conf, label);
    chip.title = "مستوى ثقة فاحص في الحكم: " + label +
      (conf === "review" ? " — الأداة مش متأكدة، راجعها بنفسك" : conf === "likely" ? " — الشكل بيقول كده ومحتاج تأكيد" : " — الحكم مبني على دليل واضح في السطر");
    return chip;
  }

  function evidenceBlock(issue) {
    var ev = issue.evidence;
    if (!ev || (!ev.snippet && !ev.reason && !ev.line)) return null;
    var box = el("div", "evidence");
    var head = el("div", "evhead");
    head.appendChild(el("span", "evtitle", "الدليل"));
    if (ev.line) head.appendChild(el("span", "evline", "السطر " + ev.line));
    head.appendChild(confidenceChip(issue));
    box.appendChild(head);
    if (ev.snippet) {
      var pre = el("pre", "evsnip", ev.snippet);
      pre.setAttribute("dir", "ltr");
      box.appendChild(pre);
    }
    if (ev.reason) box.appendChild(setMixed(el("p", "evreason"), ev.reason));
    return box;
  }

  function renderResults() {
    var list = allIssues();
    var hasApk = !!S.apk;
    D.resEmpty.hidden = list.length > 0 || hasApk;
    D.resBody.hidden = list.length === 0 && !hasApk;
    D.navCount.textContent = String(list.filter(function (i) {
      return i.status !== "fixed_verified" && i.status !== "fixed_unverified" && !i.note;
    }).length);
    D.navCount.hidden = list.length === 0 && !hasApk;

    if (!list.length && !hasApk) return;

    var c = countsOf(list);
    clear(D.counts);
    [["عالي", c.high, "high"], ["متوسط", c.med, "med"], ["منخفض", c.low, "low"]].forEach(function (row) {
      var box = el("div", "count " + row[2]);
      box.appendChild(el("b", null, String(row[1])));
      box.appendChild(el("span", null, row[0]));
      D.counts.appendChild(box);
    });
    if (c.verified) {
      var v = el("div", "count ok");
      v.appendChild(el("b", null, String(c.verified)));
      v.appendChild(el("span", null, "مقفولة ومتأكد منها"));
      D.counts.appendChild(v);
    }
    if (c.unverified) {
      var u = el("div", "count med");
      u.appendChild(el("b", null, String(c.unverified)));
      u.appendChild(el("span", null, "محتاجة مراجعة"));
      D.counts.appendChild(u);
    }
    if (c.notes) {
      var nb = el("div", "count note");
      nb.appendChild(el("b", null, String(c.notes)));
      nb.appendChild(el("span", null, c.review ? ("ملاحظات وبنود محتاجة مراجعة (منها " + c.review + " مراجعة)") : "ملاحظات (مش ثغرات)"));
      D.counts.appendChild(nb);
    }

    // سطر الـ AI
    var ai = S.ai;
    var line = "";
    if (ai.status === "off") line = "فحص محلي ساكن بس (الـ AI مقفول، وده الافتراضي).";
    else if (ai.status === "needs_consent") line = "الـ AI مقفول لحد ما توافق صراحةً على إرسال محتوى الملفات لموديل Gemini. اللي اشتغل: الفحص الساكن.";
    else if (ai.status === "idle") line = "فحص محلي ساكن. الـ AI لسه ما اشتغلش.";
    else if (ai.status === "running") line = "بيراجع بالـ AI: " + ai.done + " من " + ai.total + "…";
    else if (ai.status === "unavailable") line = "الـ AI مش متاح هنا (الأداة مش شغالة على سيرفر). النتائج المعروضة فحص محلي بس.";
    else if (ai.status === "failed") line = "الـ AI مش راجع: " + (ai.errors[0] || "السبب مش واضح. الخطوة الجاية: جرّب تاني أو كمّل بالفحص الساكن.") + " النتائج المعروضة فحص ساكن بس.";
    else if (ai.status === "done") {
      line = "الـ AI راجع " + n(ai.reviewed.length, "file") + (ai.model ? " بنموذج " + ai.model : "") +
        (ai.errors.length ? "، وفشل في " + n(ai.errors.length, "file") + ": " + ai.errors[0] : "") +
        (S.files.some(function (f) { return f.aiTruncated; }) ? "، وفيه ملفات كبيرة اتبعت منها أول 16 ألف حرف بس" : "") +
        ". المراجعة على نفس قائمة rules.json.";
    }
    D.aiLine.textContent = line;

    if (S.url) {
      D.urlLine.hidden = false;
      D.urlLine.textContent = "رابط: " + S.url.url + (S.url.finalUrl && S.url.finalUrl !== S.url.url ? " → " + S.url.finalUrl : "") +
        " · " + n(S.url.issues ? S.url.issues.length : 0, "note") +
        (S.url.tech && S.url.tech.length ? " · التقنيات: " + S.url.tech.join("، ") : "") +
        (S.url.checked ? " · اتفحص " + n(S.url.checked.paths, "path") + " و" + n(S.url.checked.scripts, "script") : "");
      if (!S.url.ok && S.url.error) D.urlLine.textContent = "رابط: " + S.url.url + " · متعذّر: " + S.url.error;
    } else D.urlLine.hidden = true;

    if (S.verifyLog.length) {
      D.verifyLine.hidden = false;
      var last = S.verifyLog[0];
      D.verifyLine.textContent = "آخر إعادة فحص: " + last.path + (last.line ? ":" + last.line : "") + " — " + last.summary;
    } else D.verifyLine.hidden = true;

    renderFilters();
    renderIssues();
    renderPriorities();
    renderDeps();
    renderDomain();
    renderApkCard();
    renderUrlVerify();
    renderUrlHeaders();
    renderZipHint();
  }

  /* ------------------------- أولويات الإصلاح ------------------------- */

  function renderPriorities() {
    var card = D.priorityCard;
    if (!card) return;
    var list = allIssues();
    if (!list.length) { card.hidden = true; return; }
    card.hidden = false;

    var pr = C.priorities(list);
    clear(D.prioList);
    D.startHere.textContent = pr.startHere.line;
    D.priorityMeta.textContent = "عالي " + pr.counts.high + " · متوسط " + pr.counts.medium +
      " · منخفض " + pr.counts.low + " · ملاحظات " + pr.counts.notes;

    pr.list.slice(0, 8).forEach(function (row) {
      var i = row.issue;
      var li = el("li", "prio-row");
      li.appendChild(el("span", "prio-rank", String(row.rank)));
      li.appendChild(el("span", "chip " + (i.severity === "عالي" ? "sev-high" : i.severity === "متوسط" ? "sev-mid" : "sev-low"), i.severity));
      var body = el("div", "prio-body");
      body.appendChild(setMixed(el("span", "prio-problem"), i.problem));
      body.appendChild(el("span", "prio-where", (i.path || i.where || "الرابط") + (i.line ? ":" + i.line : "")));
      body.appendChild(el("em", "prio-why", row.reason));
      li.appendChild(body);
      D.prioList.appendChild(li);
    });

    if (pr.list.length > 8) {
      D.prioList.appendChild(el("li", "hint", "و" + (pr.list.length - 8) + " نتيجة تانية تحت في القائمة الكاملة."));
    }
  }

  /* --------------------------- المكتبات (SCA) --------------------------- */

  function scaResultFor(pkg) {
    if (!S.sca || !S.sca.results) return null;
    for (var i = 0; i < S.sca.results.length; i++) {
      var r = S.sca.results[i];
      if (r.name.toLowerCase() === pkg.name.toLowerCase() && r.version === pkg.version) return r;
    }
    return null;
  }

  function renderDeps() {
    var card = D.depCard;
    if (!card) return;
    var d = S.deps;
    if (!d || (!d.manifests.length && !d.errors.length)) { card.hidden = true; return; }
    card.hidden = false;

    D.depLine.textContent = d.line || "";
    D.depCount.textContent = d.counts.total ? (d.counts.total + " مكتبة مثبتة") : "";

    clear(D.depManifests);
    (d.manifests || []).forEach(function (m) {
      var row = el("div", "dep-man");
      row.appendChild(el("span", "chip", m.path));
      row.appendChild(el("span", "hint", m.pinned + " مثبتة" + (m.unpinned ? " · " + m.unpinned + " مفتوحة" : "")));
      D.depManifests.appendChild(row);
    });

    clear(D.depList);
    if (!d.packages.length) {
      D.depList.appendChild(el("p", "empty", "مفيش مكتبة بإصدار مثبت تتفحص. ثبّت الإصدارات (ملف قفل) وأعد الفحص."));
    } else {
      d.packages.slice(0, 60).forEach(function (p) {
        var r = scaResultFor(p);
        var row = el("div", "dep-row");
        row.appendChild(el("span", "dep-name", p.name));
        row.appendChild(el("span", "dep-ver", p.version));
        row.appendChild(el("span", "chip", p.ecosystem));
        if (p.dev) row.appendChild(el("span", "hint", "تطوير"));
        if (p.direct === false) row.appendChild(el("span", "hint", "غير مباشرة"));
        if (r && r.status === "vulnerable") {
          var worst = r.vulns.length ? r.vulns[0].severity : "";
          row.appendChild(el("span", "chip " + (worst === "عالي" ? "sev-high" : worst === "متوسط" ? "sev-mid" : "sev-low"),
            r.vulns.length + " ثغرة" + (r.fixedMin ? " · إصلاح " + r.fixedMin : "")));
        } else if (r) {
          row.appendChild(el("span", "chip ok", "سليمة في OSV"));
        }
        D.depList.appendChild(row);
      });
      if (d.packages.length > 60) {
        D.depList.appendChild(el("p", "hint", "عرضنا أول 60 مكتبة من " + d.packages.length + ". التقرير الكامل فيه الكل."));
      }
    }

    var canRun = !!d.packages.length && apiAvailable();
    D.scaBtn.hidden = !d.packages.length;
    D.scaBtn.disabled = !canRun;
    D.scaLine.textContent = S.sca
      ? S.sca.line
      : (d.packages.length && !apiAvailable() ? "فحص الثغرات المعروفة محتاج السيرفر (النسخة المنشورة). القراءة المحلية شغالة أوفلاين." : "");
  }

  async function runSca() {
    if (!S.deps || !S.deps.packages.length) { toast("مفيش مكتبات بإصدار مثبت تتفحص", true); return; }
    if (!apiAvailable()) { toast("فحص الثغرات محتاج السيرفر (النسخة المنشورة على Vercel)", true); return; }

    D.scaBtn.disabled = true;
    D.scaLine.textContent = "بيسأل قاعدة OSV العامة…";
    try {
      var r = await fetch("/api/sca", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          packages: S.deps.packages.map(function (p) {
            return { name: p.name, version: p.version, ecosystem: p.ecosystem, manifest: p.manifest, dev: p.dev, direct: p.direct };
          })
        })
      });
      var data = await r.json().catch(function () { return {}; });
      if (!r.ok || !data.ok) {
        D.scaLine.textContent = data.error || "مش قادر أفحص المكتبات. الخطوة الجاية: جرّب تاني بعد شوية.";
        return;
      }
      S.sca = data;
      var known = {};
      S.issues.forEach(function (i) { known[i.id] = true; });
      (data.issues || []).forEach(function (i) {
        if (known[i.id]) return;
        i.status = "open";
        S.issues.push(i);
        known[i.id] = true;
      });
      renderResults();
      if (data.verified) {
        var v = data.issuesTotal || 0;
        toast(v ? ("خلص فحص المكتبات: " + v + " ثغرة معروفة") : "خلص فحص المكتبات: مفيش ثغرة معروفة على الإصدارات دي");
      } else {
        toast("مش قادر أتحقق من OSV دلوقتي — مفيش حكم على المكتبات في الفحص ده", true);
      }
    } catch (e) {
      D.scaLine.textContent = C.friendlyError(e, "فحص المكتبات وقف. الخطوة الجاية: جرّب تاني.");
    } finally {
      D.scaBtn.disabled = false;
    }
  }

  /* ---------------------------- نطاق الموقع ---------------------------- */

  function renderDomain() {
    var card = D.domainCard;
    if (!card) return;
    var d = S.url && S.url.domain ? S.url.domain : null;
    if (!d) { card.hidden = true; return; }
    card.hidden = false;
    clear(D.domainList);
    D.domainMeta.textContent = d.apex && d.apex !== d.host ? (d.host + " → " + d.apex) : (d.host || "");

    function block(title) {
      var box = el("div", "dom-block");
      box.appendChild(el("h4", null, title));
      D.domainList.appendChild(box);
      return box;
    }
    function row(box, label, value, mono) {
      var r = el("div", "dom-row");
      r.appendChild(el("span", "dom-k", label));
      var val = el("span", mono ? "dom-v mono" : "dom-v", value || "مش متاح");
      if (mono) val.setAttribute("dir", "ltr");
      r.appendChild(val);
      box.appendChild(r);
      return r;
    }
    function list(list) {
      return (list && list.length) ? list.join(" · ") : "مفيش";
    }

    // DNS
    var dnsBox = block("DNS");
    row(dnsBox, "A", list(d.dns && d.dns.a), true);
    row(dnsBox, "AAAA", list(d.dns && d.dns.aaaa), true);
    row(dnsBox, "CNAME", list(d.dns && d.dns.cname), true);
    row(dnsBox, "MX", list(d.dns && d.dns.mx), true);
    row(dnsBox, "NS", list(d.dns && d.dns.ns), true);
    row(dnsBox, "CAA", list(d.dns && d.dns.caa), true);
    if (d.dns) row(dnsBox, "TXT", (d.dns.txt && d.dns.txt.length ? d.dns.txt.length + " سجل" : "مفيش"));

    // DNSSEC
    var sBox = block("DNSSEC");
    row(sBox, "الحالة", (d.dns && d.dns.dnssecText) || "مش قادر أتحقق");

    // TLS
    var tBox = block("شهادة TLS");
    if (d.tls && d.tls.ok) {
      row(tBox, "الجهة", d.tls.issuer || d.tls.subject, true);
      row(tBox, "ينتهي", d.tls.validTo + (d.tls.daysLeft != null ? " (باقي " + d.tls.daysLeft + " يوم)" : ""), true);
      row(tBox, "يبدأ", d.tls.validFrom, true);
      row(tBox, "البروتوكول", d.tls.protocol + (d.tls.cipher ? " · " + d.tls.cipher : ""), true);
      row(tBox, "مطابقة الاسم", d.tls.hostnameMatch === false ? "لأ — الشهادة مش مغطية الدومين" : d.tls.hostnameMatch === true ? "أيوه" : "مش قادر أحدد");
      row(tBox, "أسماء في الشهادة", d.tls.sanCount != null ? (d.tls.sanCount + " اسم") : "مش متاح");
      if (d.tls.authorizationError) row(tBox, "سلسلة الثقة", d.tls.authorizationError, true);
    } else {
      row(tBox, "الحالة", "مش قادر أقرا الشهادة: " + ((d.tls && d.tls.error) || "سبب غير معروف"));
    }

    // WHOIS
    var wBox = block("تسجيل النطاق");
    if (d.whois && d.whois.ok) {
      row(wBox, "المسجل", d.whois.registrar || "مش متاح");
      row(wBox, "التسجيل", d.whois.created || "مش متاح", true);
      row(wBox, "الانتهاء", d.whois.expires || "مش متاح", true);
      if (d.whois.ageText) row(wBox, "العمر", d.whois.ageText);
      if (d.whois.status && d.whois.status.length) row(wBox, "الحالة", d.whois.status.join("، "), true);
      if (d.whois.nameservers && d.whois.nameservers.length) row(wBox, "سيرفرات الأسماء", d.whois.nameservers.join("، "), true);
      row(wBox, "المصدر", d.whois.source || "", true);
    } else {
      row(wBox, "الحالة", "مش قادر أتحقق: " + ((d.whois && d.whois.error) || "سبب غير معروف"));
    }

    // البريد
    var mBox = block("البريد (SPF / DMARC / DKIM)");
    if (d.email) {
      row(mBox, "SPF", d.email.spfText || "مش متاح", true);
      row(mBox, "DMARC", d.email.dmarcText || "مش متاح", true);
      row(mBox, "DKIM", d.email.dkimText || "مش متاح");
      if (!d.email.hasMail) row(mBox, "ملاحظة", "مفيش MX: النطاق مش معلن استقبال بريد، فبنود البريد هنا للعلم");
    }

    // السيرفر
    var vBox = block("الخادم");
    if (d.server) {
      row(vBox, "Server", d.server.server || "مش معلن", true);
      if (d.server.poweredBy) row(vBox, "X-Powered-By", d.server.poweredBy, true);
      row(vBox, "IP", d.server.ip || "مش متاح", true);
      row(vBox, "البلد", d.server.geoOk ? ([d.server.city, d.server.country].filter(Boolean).join("، ") || "مش متاح") : (d.server.geoError || "مش قادر أتحقق"));
      if (d.server.asn || d.server.org) row(vBox, "الشبكة", [d.server.asn, d.server.org].filter(Boolean).join(" · "), true);
    }

    // الملفات العامة
    if (d.http) {
      var hBox = block("ملفات وصفحات عامة");
      row(hBox, "security.txt", d.http.securityTxt && d.http.securityTxt.found ? (d.http.securityTxt.contact || "موجود من غير Contact") : "مفيش", true);
      row(hBox, "robots.txt", d.http.robots && d.http.robots.present ? (d.http.robots.count + " مسار متاح" + (d.http.robots.sensitive && d.http.robots.sensitive.length ? " · " + d.http.robots.sensitive.length + " حساس" : "")) : "مفيش", true);
      if (d.http.notFound) {
        row(hBox, "صفحة 404", d.http.notFound.status
          ? ("رد " + d.http.notFound.status + (d.http.notFound.looksLikeSpa ? " · الموقع بيرجع صفحة التطبيق لكل مسار" : d.http.notFound.generic ? " · رد افتراضي" : ""))
          : "مش قادر أتحقق");
      }
    }

    if (d.unknown && d.unknown.length) {
      var uBox = block("مش قادر أتحقق منه");
      d.unknown.forEach(function (u) { row(uBox, u.what, u.reason || "مش متاح"); });
    }
  }

  /* ---------------------------- بطاقة الـ APK ---------------------------- */

  function renderApkCard() {
    var card = D.apkCard;
    if (!card) return;
    var a = S.apk;
    if (!a) { card.hidden = true; return; }
    card.hidden = false;
    clear(D.apkInfo);
    clear(D.apkPerms);
    clear(D.apkLibs);
    D.apkMeta.textContent = a.fileName || "";

    function block(title) {
      var box = el("div", "dom-block");
      box.appendChild(el("h4", null, title));
      D.apkInfo.appendChild(box);
      return box;
    }
    function row(box, label, value, mono) {
      var r = el("div", "dom-row");
      r.appendChild(el("span", "dom-k", label));
      var val = el("span", mono ? "dom-v mono" : "dom-v", value || "مش متاح");
      if (mono) val.setAttribute("dir", "ltr");
      r.appendChild(val);
      box.appendChild(r);
      return r;
    }

    var m = a.manifest || {};
    var b1 = block("بيانات التطبيق");
    row(b1, "Package", m.packageName || "مش مقروء", true);
    row(b1, "الإصدار", (m.versionName || "—") + (m.versionCode != null ? " · versionCode " + m.versionCode : ""));
    row(b1, "SDK", "min " + (m.minSdkVersion != null ? m.minSdkVersion : "—") +
      " · target " + (m.targetSdkVersion != null ? m.targetSdkVersion : "—") +
      (m.compileSdkVersion != null ? " · compile " + m.compileSdkVersion : ""));
    row(b1, "debuggable", m.debuggable ? "true" : "false");
    row(b1, "allowBackup", m.allowBackup ? ("true" + (m.dataExtractionRules ? " · dataExtractionRules موجود" : "")) : "false");
    row(b1, "usesCleartextTraffic", m.usesCleartextTraffic ? "true" : "false");
    row(b1, "networkSecurityConfig", m.networkSecurityConfig || "مفيش");
    if (a.components && a.components.counts) {
      var cc = a.components.counts;
      row(b1, "المكوّنات", "activities " + cc.activities + " · services " + cc.services +
        " · receivers " + cc.receivers + " · providers " + cc.providers);
      row(b1, "المصدَّر", cc.exported + " (منها " + cc.exportedWithoutPermission + " بدون permission)");
    }
    if (a.manifestError) row(b1, "المانيفست", a.manifestError);

    var b2 = block("التوقيع والبصمة");
    var sig = a.signature || {};
    row(b2, "التوقيع", sig.signed
      ? ("v1 " + (sig.v1 ? "موجود" : "لأ") + " · v2 " + (sig.v2 ? "موجود" : "لأ") + " · v3 " + (sig.v3 ? "موجود" : "لأ") +
        (sig.signingBlock ? " · APK Signing Block موجود" : " · مفيش APK Signing Block"))
      : "مفيش توقيع");
    if (sig.v1Files && sig.v1Files.length) row(b2, "ملفات v1", sig.v1Files.join(" · "), true);
    row(b2, "SHA-256", a.sha256 || "—", true);
    row(b2, "الحجم", fmtSize(a.size) + " · " + a.entryCount + " ملف جوه الـ APK");
    row(b2, "صحة الشهادة", "محتاج مراجعة: فاحص بيكشف وجود التوقيع وبصمة الملف بس، ومابيتحققش من سلسلة الشهادة ولا هوية الموقّع.");

    if (a.permissions && a.permissions.length) {
      D.apkPerms.appendChild(el("h4", "diff-title", "الصلاحيات (" + a.permissions.length + ")"));
      a.permissions.forEach(function (p) {
        var chip = el("span", "chip " + (p.dangerous ? "sev-high" : p.special ? "sev-mid" : ""),
          p.name + (p.dangerous && p.label ? " · " + p.label : "") + (p.special && p.label ? " · " + p.label : ""));
        chip.setAttribute("dir", "ltr");
        D.apkPerms.appendChild(chip);
      });
    }

    D.apkLibs.appendChild(el("h4", "diff-title", "مكتبات مرصودة"));
    var all = [];
    (a.libraries || []).forEach(function (l) { all.push({ kind: "مكتبة", name: l.name, cat: l.category, ev: l.evidence }); });
    (a.trackers || []).forEach(function (t) { all.push({ kind: "متتبع", name: t.name, cat: t.category, ev: t.evidence }); });
    if (!all.length) {
      D.apkLibs.appendChild(el("p", "hint", "مفيش مكتبة أو متتبع معروف اتلقط من مسارات الملفات أو نصوص classes.dex."));
    } else {
      all.forEach(function (x) {
        var r = el("div", "dep-row");
        r.appendChild(el("span", "dep-name", x.name));
        r.appendChild(el("span", "chip", x.kind));
        if (x.cat) r.appendChild(el("span", "hint", x.cat));
        var ev = el("span", "dep-ver", x.ev || "");
        ev.setAttribute("dir", "ltr");
        r.appendChild(ev);
        D.apkLibs.appendChild(r);
      });
    }
  }

  function renderFilters() {
    var current = D.fFile.value;
    var paths = [];
    allIssues().forEach(function (i) { if (paths.indexOf(i.path) === -1) paths.push(i.path); });
    clear(D.fFile);
    D.fFile.appendChild(new Option("الكل", ""));
    paths.forEach(function (p) { D.fFile.appendChild(new Option(p, p)); });
    if (paths.indexOf(current) !== -1) D.fFile.value = current;
  }

  function filteredIssues() {
    var sev = D.fSeverity.value;
    var cat = D.fCategory.value;
    var st = D.fStatus.value;
    var file = D.fFile.value;
    var q = (D.fQuery.value || "").trim().toLowerCase();

    return allIssues().filter(function (i) {
      if (sev && i.severity !== sev) return false;
      if (cat === "note") { if (!i.note) return false; }
      else if (cat) { if (i.category !== cat) return false; }
      if (st && i.status !== st) return false;
      if (file && i.path !== file) return false;
      if (q) {
        var hay = (i.problem + " " + i.why + " " + i.fix + " " + i.path + " " + (i.rule || "") + " " +
          (i.evidence && i.evidence.reason ? i.evidence.reason : "")).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    }).sort(function (a, b) {
      var sa = C.SEV_RANK[a.severity] == null ? 9 : C.SEV_RANK[a.severity];
      var sb = C.SEV_RANK[b.severity] == null ? 9 : C.SEV_RANK[b.severity];
      if (sa !== sb) return sa - sb;
      if (a.path !== b.path) return a.path < b.path ? -1 : 1;
      return (a.line || 0) - (b.line || 0);
    });
  }

  function statusChip(status) {
    var map = {
      open: ["chip st-open", "مفتوحة"],
      fix_ready: ["chip st-ready", "مقترح إصلاح جاهز"],
      fixed_verified: ["chip st-verified", "مقفولة ومتأكد منها"],
      fixed_unverified: ["chip st-unverified", "اتعدلت بس محتاجة مراجعة"]
    };
    var m = map[status] || map.open;
    return el("span", m[0], m[1]);
  }

  function renderIssues() {
    var list = filteredIssues();
    clear(D.issueList);
    D.issuesEmpty.hidden = list.length > 0;

    list.forEach(function (issue) {
      var card = el("article", "issue");
      card.setAttribute("data-sev", issue.severity);
      if (issue.status === "fixed_verified") card.classList.add("is-fixed");

      var head = el("div", "issue-head");
      head.appendChild(el("span", "chip " + (issue.severity === "عالي" ? "sev-high" : issue.severity === "متوسط" ? "sev-mid" : "sev-low"), issue.severity));
      head.appendChild(el("span", "chip " + (issue.category === "security" ? "kind-sec" : ""), issue.category === "security" ? "أمان" : "جودة"));
      if (issue.rule && issue.rule !== "ai") head.appendChild(el("span", "chip", C.ruleLabel(issue.rule)));
      head.appendChild(el("span", "loc", issue.path + (issue.line ? ":" + issue.line : "")));
      head.appendChild(statusChip(issue.status));
      card.appendChild(head);

      card.appendChild(setMixed(el("h3"), issue.problem));
      if (issue.why) card.appendChild(setMixed(el("p", "why"), issue.why));

      if (issue.owasp || issue.asvs) {
        // ملاحظة مرجعية
        card.appendChild(el("p", "hint", [issue.owasp, issue.asvs].filter(Boolean).join(" · ")));
      }

      if (issue.note) {
        card.appendChild(el("p", "hint note-tag", issue.confidence === "review"
          ? "بند محتاج مراجعة: الأداة مش متأكدة، فمش هتقوله ثغرة. مفيش إصلاح جاهز هنا."
          : "ملاحظة، مش ثغرة: مفيش إصلاح جاهز هنا ومفيش داعي تغيّر التنسيق."));
      }

      var ev = evidenceBlock(issue);
      if (ev) card.appendChild(ev);

      if (issue.fix) {
        var wrap = el("div", "fixwrap");
        var fh = el("div", "fixhead");
        fh.appendChild(el("span", null, issue.note ? "التوضيح" : "الإصلاح المقترح"));
        wrap.appendChild(fh);
        var fixPre = el("pre", null, issue.fix);
        fixPre.setAttribute("dir", "auto");
        wrap.appendChild(fixPre);
        card.appendChild(wrap);
      }

      var actions = el("div", "issue-actions");
      if (issue.fix) {
        var b1 = el("button", "btn small", "نسخ الإصلاح");
        b1.type = "button";
        b1.title = "بينسخ شرح الإصلاح والكود المقترح زي ما هما";
        b1.addEventListener("click", function () { copyText(issue.fix, "نسخ الإصلاح"); });
        actions.appendChild(b1);
      }
      if (issue.after) {
        var bCode = el("button", "btn small", "نسخ الكود المصحح");
        bCode.type = "button";
        bCode.title = "بينسخ السطر بعد الإصلاح بس، جاهز للصق";
        bCode.addEventListener("click", function () { copyText(issue.after, "نسخ الكود المصحح"); });
        actions.appendChild(bCode);
      }
      var hasTarget = !issue.isUrl && !!C.targetText(issue, fileOf(issue.path));
      if (!issue.isUrl && !issue.note && issue.status !== "fixed_verified" && hasTarget) {
        var b2 = el("button", "btn small primary", "تطبيق الإصلاح");
        b2.type = "button";
        b2.addEventListener("click", function () { openApply(issue); });
        actions.appendChild(b2);
      }
      if (!issue.isUrl) {
        var f = fileOf(issue.path);
        if (f && f.current !== f.original) {
          var b3 = el("button", "btn small ghost", "شوف النسخة المعدلة");
          b3.type = "button";
          b3.addEventListener("click", function () { showFileVersion(f); });
          actions.appendChild(b3);
        }
      }
      if (actions.children.length) card.appendChild(actions);

      if (issue.verification) card.appendChild(verifyBlock(issue.verification));
      D.issueList.appendChild(card);
    });
  }

  function verifyBlock(v) {
    var box = el("div", "verify");
    var head = el("b", null, v.status === "fixed_verified" ? "إعادة الفحص: الثغرة اتقفلت" : "إعادة الفحص: محتاجة مراجعة");
    box.appendChild(head);
    box.appendChild(el("div", null, v.summary));
    var ul = el("ul");
    (v.steps || []).forEach(function (s) {
      var li = el("li");
      var mark = s.ok === true ? "تم" : (s.ok === false ? "فشل" : "متعذّر");
      var span = el("span", s.ok === true ? "ok" : s.ok === false ? "no" : "na", "[" + mark + "] ");
      li.appendChild(span);
      li.appendChild(document.createTextNode(s.label + ": "));
      li.appendChild(mixed(s.detail));
      ul.appendChild(li);
    });
    box.appendChild(ul);
    return box;
  }

  function renderUrlVerify() {
    var card = D.urlVerifyCard;
    clear(card);
    if (!S.url || !S.url.verification || !S.url.verification.length) { card.hidden = true; return; }
    card.hidden = false;
    card.appendChild(el("h3", null, "إعادة فحص الرابط"));
    S.url.verification.forEach(function (v) {
      var row = el("div", "vrow");
      var tag = el("span", "vtag " + (v.result === "closed" ? "closed" : v.result === "still" ? "still" : "new"),
        v.result === "closed" ? "مقفولة ومتأكد منها" : v.result === "still" ? "لسه مفتوحة" : "ظهرت جديدة");
      row.appendChild(tag);
      var txt = setMixed(el("span"), v.detail + " — " + v.problem);
      row.appendChild(txt);
      card.appendChild(row);
    });
  }

  function renderUrlHeaders() {
    var card = D.urlHeadersCard;
    clear(card);
    var seen = S.url && S.url.headersSeen ? S.url.headersSeen : null;
    if (!seen || !Object.keys(seen).length) { card.hidden = true; return; }
    card.hidden = false;
    card.appendChild(el("h3", null, "الهيدرز اللي وصلت من السيرفر"));
    Object.keys(seen).forEach(function (k) {
      var row = el("div", "vrow");
      row.appendChild(el("span", "chip", k));
      var v = String(seen[k]);
      row.appendChild(el("span", null, v.length > 90 ? v.slice(0, 90) + "…" : v));
      card.appendChild(row);
    });
  }

  function renderZipHint() {
    var edited = S.files.filter(function (f) { return f.current !== f.original; });
    D.exportZip.disabled = edited.length === 0;
    D.zipHint.textContent = edited.length
      ? "فيه " + n(edited.length, "file") + " اتعدل. الـ zip فيه النسخ المعدلة بس، بنفس المسارات."
      : "مفيش ملفات معدلة لحد دلوقتي. طبّق إصلاح الأول.";
  }

  /* ----------------------------- المودال ----------------------------- */

  function updateDiff() {
    if (!S.pending) return;
    var file = fileOf(S.pending.path);
    var before = C.targetText(S.pending, file);
    var after = D.modalAfter.value;
    var ops = C.diffLines(before, after);
    var html = ops.map(function (op) {
      var cls = op.type === "+" ? "add" : op.type === "-" ? "del" : "same";
      return '<span class="' + cls + '">' + esc((op.type === " " ? "  " : op.type + " ") + op.text) + "</span>";
    }).join("");
    D.modalDiff.innerHTML = html;
  }

  function openApply(issue) {
    S.pending = issue;
    var file = fileOf(issue.path);
    var before = C.targetText(issue, file);
    D.modalTitle.textContent = "تطبيق الإصلاح";
    D.modalSub.textContent = issue.path + (issue.line ? ":" + issue.line : "") + " — " + issue.problem;
    D.modalBefore.textContent = before || "(مفيش سطر محدد)";
    D.modalAfter.value = issue.after || before || "";
    D.modalWarn.hidden = true;
    D.modalApply.disabled = false;
    updateDiff();
    D.overlay.hidden = false;
    D.modalAfter.focus();
  }

  function closeModal() {
    D.overlay.hidden = true;
    S.pending = null;
  }

  async function confirmApply() {
    var issue = S.pending;
    if (!issue) return;
    var file = fileOf(issue.path);
    if (!file) { toast("الملف مش موجود", true); return; }

    var afterText = D.modalAfter.value;
    if (!afterText.trim()) {
      D.modalWarn.hidden = false;
      D.modalWarn.textContent = "خانة «بعد» فاضية، اكتب الإصلاح الأول.";
      return;
    }

    var baseline = C.securityRulesOf(file);
    var res = C.applyFix(issue, file, afterText);
    if (!res.ok) {
      D.modalWarn.hidden = false;
      D.modalWarn.textContent = res.reason;
      return;
    }

    file.current = res.content;
    issue.appliedAfter = afterText;
    issue.appliedAt = new Date().toISOString();
    D.modalApply.disabled = true;
    closeModal();
    toast("اتطبق. جاري إعادة الفحص…");
    renderResults();

    var v = await C.verifyFix(issue, S.files.map(function (f) { return { path: f.path, current: f.current, original: f.original }; }), {
      previousContent: res.previous,
      baselineRules: baseline,
      ambiguous: !!res.ambiguous,
      aiReview: issue.source === "ai" ? reviewFile : null
    });

    issue.verification = v;
    issue.status = v.status;
    S.verifyLog.unshift({ path: issue.path, line: issue.line, summary: v.summary, at: v.at, status: v.status });

    renderFiles();
    renderResults();
    toast(v.status === "fixed_verified" ? "الثغرة اتقفلت واتأكدنا منها" : "اتعدل، بس التحقق محتاج مراجعة", v.status !== "fixed_verified");
  }

  function showFileVersion(file) {
    var w = window.open("", "_blank");
    if (!w) { toast("المتصفح منع النافذة، اسمح بالنوافذ المنبثقة", true); return; }
    w.document.write('<!doctype html><html dir="rtl"><head><meta charset="utf-8"><title>' + esc(file.path) +
      '</title><style>body{background:#0b1210;color:#eaf5f0;font-family:monospace;padding:16px}pre{white-space:pre-wrap;direction:ltr;text-align:left}</style></head><body><h3>' +
      esc(file.path) + "</h3><pre>" + esc(file.current) + "</pre></body></html>");
    w.document.close();
  }

  /* ----------------------------- فحص الرابط ----------------------------- */

  function showUrlError(msg) {
    D.urlError.hidden = false;
    D.urlError.textContent = msg;
  }

  function compareUrlRun(prev, next) {
    var out = [];
    var usedNext = {};
    var prevIds = {};
    prev.forEach(function (p) { prevIds[p.id] = true; });

    prev.forEach(function (p) {
      var exact = next.filter(function (n) { return n.id === p.id && !usedNext[n.id]; })[0];
      var match = exact || next.filter(function (n) { return !usedNext[n.id] && C.similarProblem(n.problem, p.problem); })[0];
      if (match) {
        usedNext[match.id] = true;
        out.push({ result: "still", problem: p.problem, detail: "الفحص التاني لقاها لسه موجودة" });
      } else {
        out.push({ result: "closed", problem: p.problem, detail: "الفحص التاني مش لاقيها، فالثغرة اتقفلت" });
      }
    });

    next.forEach(function (n) {
      if (usedNext[n.id] || prevIds[n.id]) return;
      var was = prev.some(function (p) { return C.similarProblem(p.problem, n.problem); });
      if (was) return;
      out.push({ result: "new", problem: n.problem, detail: "ظهرت في الفحص التاني وكانت مش موجودة قبل كده" });
    });

    return out;
  }

  async function scanUrl(isRescan) {
    var url = D.urlInput.value.trim();
    if (!url) { toast("اكتب الرابط", true); return; }
    if (!D.consent.checked) { toast("لازم تأكد إن الموقع بتاعك أو عندك تصريح بفحصه", true); return; }
    if (!apiAvailable()) { showUrlError("فحص الرابط محتاج السيرفر. افتح الأداة من اللينك المنشور على Vercel."); return; }

    D.urlError.hidden = true;
    D.urlResultLine.hidden = true;
    D.urlProgress.hidden = false;
    D.urlProgressText.textContent = "بيجيب الصفحة…";
    D.scanUrlBtn.disabled = true;
    D.urlBar.style.width = "20%";

    try {
      var r = await fetch("/api/scan-url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url, consent: true, ai: !!(D.urlAiConsent && D.urlAiConsent.checked) })
      });
      D.urlBar.style.width = "70%";
      var data = await r.json().catch(function () { return {}; });

      if (!r.ok || !data.ok) {
        D.urlBar.style.width = "0";
        var msg = data.error || "مش قادر أفحص الرابط. الخطوة الجاية: جرّب تاني بعد شوية، ولو اتكررت اتأكد إن الرابط مفتوح للعامة.";
        showUrlError(msg);
        if (S.url && isRescan) S.url.ok = false;
        return;
      }

      var comparison = isRescan && S.url && S.url.issues ? compareUrlRun(S.url.issues, data.issues) : null;

      var statuses = {};
      (data.issues || []).forEach(function (i) { statuses[i.id] = "open"; });

      S.url = {
        url: data.url,
        finalUrl: data.finalUrl,
        ok: true,
        error: null,
        tech: data.tech || [],
        issues: data.issues || [],
        statuses: statuses,
        headersSeen: data.headersSeen || {},
        checked: data.checked || null,
        domain: data.domain || null,
        ai: data.ai || null,
        warning: data.warning || null,
        scannedAt: data.scannedAt,
        verification: comparison,
        previousIssues: isRescan && S.url ? S.url.issues : null
      };

      if (comparison) {
        var closed = comparison.filter(function (v) { return v.result === "closed"; }).length;
        var still = comparison.filter(function (v) { return v.result === "still"; }).length;
        var fresh = comparison.filter(function (v) { return v.result === "new"; }).length;
        S.verifyLog.unshift({
          path: data.url,
          line: 0,
          summary: "أعدت فحص الرابط: " + closed + " اتقفلت، " + still + " لسه مفتوحة، " + fresh + " ظهرت جديدة.",
          at: data.scannedAt,
          status: closed && !still ? "fixed_verified" : "mixed"
        });
      }

      D.urlBar.style.width = "100%";
      D.urlResultLine.hidden = false;
      var aiBit = "مقفولة";
      if (data.ai && data.ai.status === "done") aiBit = "راجع " + n(data.ai.count, "note");
      else if (data.ai && data.ai.error) aiBit = data.ai.error + (data.ai.next ? " " + data.ai.next : "");
      D.urlResultLine.textContent = "اتفحص: " + n(data.issues.length, "note") + " · التقنيات: " +
        (data.tech.length ? data.tech.join("، ") : "مش واضحة") +
        " · مراجعة الـ JS بالـ AI: " + aiBit;

      S.lastMode = "url";
      D.rescanUrlBtn.hidden = false;
      renderResults();
      switchTab("results");
      pushHistory("url");
      if (comparison) toast("خلصت إعادة الفحص: " + closed + " اتقفلت");
      else toast("خلص فحص الرابط: " + data.issues.length + " ملاحظة");
    } catch (e) {
      showUrlError("النت قطع أو السيرفر مش راد. جرّب تاني.");
    } finally {
      D.urlProgress.hidden = true;
      D.scanUrlBtn.disabled = false;
      D.rescanUrlBtn.hidden = !S.url;
    }
  }

  /* ----------------------------- فحص APK ----------------------------- */

  function setApkFile(file) {
    if (!file) return;
    S.apkFile = file;
    S.apk = null;
    D.apkFileName.textContent = file.name + " · " + fmtSize(file.size);
    D.apkError.hidden = true;
    D.apkResultLine.hidden = true;
    renderResults();
  }

  async function scanApk() {
    if (S.apkBusy) return;
    if (!S.apkFile) { toast("اختار ملف APK الأول", true); return; }
    if (!C.analyzeApk) { toast("فحص APK مش متاح في النسخة دي", true); return; }
    S.apkBusy = true;
    D.apkError.hidden = true;
    D.apkProgress.hidden = false;
    D.apkBar.style.width = "10%";
    D.apkProgressText.textContent = "بيقرا الملف محليًا…";
    D.scanApkBtn.disabled = true;
    try {
      var buf = await S.apkFile.arrayBuffer();
      D.apkBar.style.width = "35%";
      D.apkProgressText.textContent = "بيفك المانيفست ويفحص التوقيع والمكتبات…";
      var res = await C.analyzeApk(new Uint8Array(buf), { fileName: S.apkFile.name });
      if (!res || !res.ok) {
        S.apk = null;
        D.apkError.hidden = false;
        D.apkError.textContent = (res && res.error) || "مش قادر أقرا الملف ده كـ APK.";
        D.apkResultLine.hidden = true;
        renderResults();
        return;
      }
      res.fileName = res.fileName || S.apkFile.name;
      S.apk = res;
      S.lastMode = "apk";
      D.apkBar.style.width = "100%";
      D.apkResultLine.hidden = false;
      D.apkResultLine.textContent = res.line || "";
      renderResults();
      switchTab("results");
      pushHistory("apk");
      toast("خلص فحص الـ APK: " + n(res.issues.length, "result"));
    } catch (e) {
      S.apk = null;
      D.apkError.hidden = false;
      D.apkError.textContent = C.friendlyError ? C.friendlyError(e, "مش قادر أقرا ملف الـ APK ده.") : "مش قادر أقرا ملف الـ APK ده.";
      renderResults();
    } finally {
      S.apkBusy = false;
      D.scanApkBtn.disabled = false;
      D.apkProgress.hidden = true;
    }
  }

  /* ----------------------------- التصدير ----------------------------- */

  function exportReport() {
    var md = C.buildReport({
      files: S.files,
      issues: S.issues,
      ai: S.ai,
      deps: S.deps,
      sca: S.sca,
      apk: S.apk,
      urlScan: S.url ? {
        url: S.url.url,
        ok: S.url.ok,
        finalUrl: S.url.finalUrl,
        error: S.url.error,
        tech: S.url.tech,
        issues: S.url.issues,
        statuses: S.url.statuses,
        verification: S.url.verification,
        domain: S.url.domain,
        scannedAt: S.url.scannedAt
      } : null
    });
    var d = new Date();
    var name = "fahes-report-" + d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0") + ".md";
    download(name, new Blob([md], { type: "text/markdown;charset=utf-8" }));
    toast("التقرير اتنزّل");
  }

  function exportZip() {
    var edited = S.files.filter(function (f) { return f.current !== f.original; });
    if (!edited.length) { toast("مفيش ملفات معدلة", true); return; }
    try {
      var bytes = C.toZip(edited.map(function (f) { return { path: f.path, content: f.current }; }));
      download("fahes-fixed.zip", new Blob([bytes], { type: "application/zip" }));
      toast("الـ zip اتنزّل (" + edited.length + " ملف)");
    } catch (e) {
      edited.forEach(function (f, i) {
        setTimeout(function () {
          download(f.path.split("/").pop(), new Blob([f.current], { type: "text/plain;charset=utf-8" }));
        }, i * 300);
      });
      toast("الـ zip مش ممكن هنا، بنزّل الملفات واحدة واحدة", true);
    }
  }

  /* ------------------------ إعدادات المشروع ------------------------ */

  function exportSettings() {
    if (!C.buildSettings) { toast("تصدير الإعدادات مش متاح في النسخة دي", true); return; }
    var settings = C.buildSettings({ name: "", ai: S.ai, files: S.files, skipped: S.skipped });
    download(C.settingsFileName(), new Blob([JSON.stringify(settings, null, 2)], { type: "application/json;charset=utf-8" }));
    D.settingsLine.hidden = false;
    D.settingsLine.textContent = "اتنزّل ملف الإعدادات: " + n(S.files.length, "file") + " في القائمة" +
      (S.ai.enabled ? " ومراجعة الـ AI مفعّلة" : " ومراجعة الـ AI مقفولة");
  }

  function applySettings(st) {
    D.aiToggle.checked = !!st.aiReview;
    D.aiConsentRow.hidden = !st.aiReview;
    if (!st.aiReview) D.aiConsent.checked = false;
    if (st.maxFile) MAX_FILE = st.maxFile;
    if (st.maxTotal) MAX_TOTAL = st.maxTotal;
    D.settingsLine.hidden = false;
    D.settingsLine.textContent = "الإعدادات اتقريت: " + n(st.files.length, "file") + " في القائمة، وحد الملف " +
      Math.round(st.maxFile / 1024) + " ك.ب" + (st.name ? " · المشروع: " + st.name : "") +
      (st.savedAt ? " · محفوظة " + fmtWhen(st.savedAt) : "");
    if (!S.files.length) {
      toast("الإعدادات اتقريت. ارفع ملفات المشروع بعدها — ملف الإعدادات بيحفظ الأسماء مش الكود.");
    } else {
      toast("الإعدادات اتقريت");
    }
  }

  function importSettingsFile(file) {
    if (!file) return;
    readFileText(file)
      .then(function (text) {
        var parsed = C.parseSettings(text);
        if (!parsed.ok) {
          D.settingsLine.hidden = false;
          D.settingsLine.textContent = parsed.error;
          toast(parsed.error, true);
          return;
        }
        applySettings(parsed.settings);
        if (parsed.note) setTimeout(function () { toast(parsed.note); }, 700);
      })
      .catch(function (e) {
        var msg = C.friendlyError ? C.friendlyError(e, "مش قادر أقرا ملف الإعدادات ده.") : "مش قادر أقرا ملف الإعدادات ده.";
        D.settingsLine.hidden = false;
        D.settingsLine.textContent = msg;
        toast(msg, true);
      });
  }

  /* ---------------------------- تقرير JSON ---------------------------- */

  function exportJsonReport() {
    if (!C.buildJsonReport) { toast("تقرير JSON مش متاح في النسخة دي", true); return; }
    var data = C.buildJsonReport({ files: S.files, issues: S.issues, urlScan: S.url, deps: S.deps, sca: S.sca, apk: S.apk });
    download(C.reportFileName(new Date(), "json"), new Blob([JSON.stringify(data, null, 2)], { type: "application/json;charset=utf-8" }));
    toast("تقرير JSON اتنزّل");
  }

  /* ------------------------ سجل الفحص المحلي ------------------------ */

  function loadHistory() {
    try {
      var raw = localStorage.getItem(HISTORY_KEY);
      var list = raw ? JSON.parse(raw) : [];
      return Array.isArray(list) ? list : [];
    } catch (e) { return []; }
  }

  function saveHistory(list) {
    try { localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, HISTORY_MAX))); }
    catch (e) { /* التخزين مقفول أو مليان: السجل بيشتغل في الجلسة بس */ }
  }

  function pushHistory(mode) {
    if (!C.historyEntry) return;
    try {
      var entry = C.historyEntry({ files: S.files, issues: S.issues, urlScan: S.url, apk: S.apk, ai: S.ai, skipped: S.skipped }, mode);
      var list = loadHistory();
      list.unshift(entry);
      saveHistory(list);
      renderHistory();
    } catch (e) { /* السجل مش جزء من نتيجة الفحص */ }
  }

  function fmtWhen(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return "وقت مش معروف";
    function p(x) { return x < 10 ? "0" + x : "" + x; }
    var sameDay = d.toDateString() === new Date().toDateString();
    var day = sameDay ? "النهارده" : (p(d.getDate()) + "/" + p(d.getMonth() + 1));
    return day + " " + p(d.getHours()) + ":" + p(d.getMinutes());
  }

  function renderHistory() {
    if (!D.historyList) return;
    var list = loadHistory();
    clear(D.historyList);
    D.historyEmpty.hidden = list.length > 0;

    list.forEach(function (h) {
      var row = el("div", "hrow");
      var top = el("div", "htop");
      top.appendChild(el("span", "chip", h.mode === "url" ? "رابط" : h.mode === "apk" ? "APK" : "كود"));
      top.appendChild(el("span", "hwhen", fmtWhen(h.at)));
      top.appendChild(setMixed(el("span", "htarget"), h.target || "—"));
      row.appendChild(top);

      var c = h.counts || {};
      var bits = [];
      if (c.high) bits.push(c.high + " عالي");
      if (c.med) bits.push(c.med + " متوسط");
      if (c.low) bits.push(c.low + " منخفض");
      if (c.notes) bits.push(c.notes + " ملاحظة");
      if (c.verified) bits.push(c.verified + " مقفولة");
      row.appendChild(el("div", "hmeta", bits.length ? bits.join(" · ") : "مفيش نتائج"));
      if (h.top && h.top.length) row.appendChild(setMixed(el("div", "hissues"), h.top.join(" · ")));
      D.historyList.appendChild(row);
    });
  }

  function clearHistory() {
    try { localStorage.removeItem(HISTORY_KEY); } catch (e) { /* مفيش تخزين، مفيش سجل */ }
    renderHistory();
    toast("اتمسح سجل الفحص");
  }

  /* ------------------------ PWA وأخطاء عامة ------------------------ */

  function registerSw() {
    if (!("serviceWorker" in navigator)) return;
    if (!apiAvailable()) return;
    navigator.serviceWorker.register("sw.js").catch(function () {
      /* الأوفلاين بيقف لوحده لو المتصفح رفض التسجيل؛ الفحص مش متأثر */
    });
  }

  function bindGlobalErrors() {
    window.addEventListener("error", function (ev) {
      if (!ev) return;
      toast(C.friendlyError ? C.friendlyError(ev.error || ev.message) : "حصل خطأ غير متوقع. جرّب تحديث الصفحة.", true);
    });
    window.addEventListener("unhandledrejection", function (ev) {
      toast(C.friendlyError ? C.friendlyError(ev && ev.reason) : "حصل خطأ غير متوقع. جرّب تحديث الصفحة.", true);
    });
  }

  /* ----------------------------- الربط ----------------------------- */

  /* «امسح الكل»: الملفات + اللصق + اسم الملف + النتائج + التقرير + الرابط + حالة الـ AI
     + الفلاتر، كلها ترجع للحالة الأولى. */
  function clearAll() {
    S.files = [];
    S.depFiles = [];
    S.deps = null;
    S.sca = null;
    S.issues = [];
    S.verifyLog = [];
    S.url = null;
    S.apk = null;
    S.apkFile = null;
    S.apkBusy = false;
    S.pending = null;
    S.scanning = false;
    S.localStats = null;
    S.lastMode = "code";
    S.ai = { enabled: false, consent: false, status: "off", done: 0, total: 0, model: null, errors: [], reviewed: [] };

    D.pasteBox.value = "";
    D.singleName.value = "code.txt";
    if (D.fileInput) D.fileInput.value = "";
    D.aiToggle.checked = false;
    D.aiConsent.checked = false;
    D.aiConsentRow.hidden = true;
    if (D.urlInput) D.urlInput.value = "";
    if (D.consent) D.consent.checked = false;
    if (D.urlAiConsent) D.urlAiConsent.checked = false;

    ["fSeverity", "fCategory", "fStatus", "fFile", "fQuery"].forEach(function (k) { if (D[k]) D[k].value = ""; });

    D.urlResultLine.hidden = true;
    D.urlError.hidden = true;
    if (D.apkInput) D.apkInput.value = "";
    if (D.apkError) D.apkError.hidden = true;
    if (D.apkResultLine) D.apkResultLine.hidden = true;
    if (D.apkProgress) D.apkProgress.hidden = true;
    if (D.apkFileName) D.apkFileName.textContent = "لسه مفيش ملف";
    if (D.skipLine) D.skipLine.hidden = true;
    if (D.skipMore) D.skipMore.hidden = true;
    if (D.settingsLine) D.settingsLine.hidden = true;
    S.skipped = [];
    D.urlProgress.hidden = true;
    D.rescanUrlBtn.hidden = true;
    D.urlVerifyCard.hidden = true;
    D.urlHeadersCard.hidden = true;
    D.verifyLine.hidden = true;
    D.navCount.hidden = true;
    D.navCount.textContent = "0";
    D.scanProgress.hidden = true;
    D.scanBar.style.width = "0%";
    if (D.overlay && !D.overlay.hidden) closeModal();

    renderFiles();
    renderResults();
    renderFilters();
    toast("اتمسح كله: الملفات والنتائج والتقرير");
  }

  function bind() {
    Array.prototype.forEach.call(document.querySelectorAll(".tab"), function (t) {
      t.addEventListener("click", function () { switchTab(t.getAttribute("data-tab")); });
    });

    D.addPaste.addEventListener("click", function () {
      var text = D.pasteBox.value;
      if (!text.trim()) { toast("الصق كود الأول", true); return; }
      var parsed = C.parsePaste(text, D.singleName.value.trim() || "code.txt");
      if (!parsed.files.length) { toast("مفيش كود مفهوم في اللصق", true); return; }
      var added = addFiles(parsed.files);
      if (added) { D.pasteBox.value = ""; toast("اتضاف " + added + " ملف"); }
      if (parsed.warnings.length) setTimeout(function () { toast(parsed.warnings[0]); }, 600);
    });

    D.clearPaste.addEventListener("click", function () { D.pasteBox.value = ""; });

    D.dropZone.addEventListener("click", function () { D.fileInput.click(); });
    D.dropZone.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); D.fileInput.click(); }
    });
    D.fileInput.addEventListener("change", function () { handleUpload(D.fileInput.files); D.fileInput.value = ""; });
    if (D.pickFolder) D.pickFolder.addEventListener("click", function () { D.folderInput.click(); });
    if (D.folderInput) D.folderInput.addEventListener("change", function () {
      handleUpload(D.folderInput.files);
      D.folderInput.value = "";
    });

    ["dragenter", "dragover"].forEach(function (ev) {
      D.dropZone.addEventListener(ev, function (e) { e.preventDefault(); D.dropZone.classList.add("is-over"); });
    });
    ["dragleave", "drop"].forEach(function (ev) {
      D.dropZone.addEventListener(ev, function (e) { e.preventDefault(); D.dropZone.classList.remove("is-over"); });
    });
    D.dropZone.addEventListener("drop", function (e) {
      if (e.dataTransfer && e.dataTransfer.files) handleUpload(e.dataTransfer.files);
    });

    D.scanBtn.addEventListener("click", startScan);
    D.clearFilesBtn.addEventListener("click", clearAll);

    D.aiToggle.addEventListener("change", function () {
      D.aiConsentRow.hidden = !D.aiToggle.checked;
      if (!D.aiToggle.checked) D.aiConsent.checked = false;
    });

    D.rescanBtn.addEventListener("click", function () {
      if (S.lastMode === "url" && S.url) scanUrl(true);
      else if (S.lastMode === "apk" && S.apkFile) scanApk();
      else startScan();
    });

    ["fSeverity", "fCategory", "fStatus", "fFile"].forEach(function (k) {
      D[k].addEventListener("change", renderIssues);
    });
    D.fQuery.addEventListener("input", renderIssues);

    D.scanUrlBtn.addEventListener("click", function () { scanUrl(false); });
    D.rescanUrlBtn.addEventListener("click", function () { scanUrl(true); });
    D.urlInput.addEventListener("keydown", function (e) { if (e.key === "Enter") scanUrl(false); });
    if (D.scaBtn) D.scaBtn.addEventListener("click", runSca);

    if (D.apkDropZone) {
      D.apkDropZone.addEventListener("click", function () { D.apkInput.click(); });
      D.apkDropZone.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); D.apkInput.click(); }
      });
      ["dragenter", "dragover"].forEach(function (ev) {
        D.apkDropZone.addEventListener(ev, function (e) { e.preventDefault(); D.apkDropZone.classList.add("is-over"); });
      });
      ["dragleave", "drop"].forEach(function (ev) {
        D.apkDropZone.addEventListener(ev, function (e) { e.preventDefault(); D.apkDropZone.classList.remove("is-over"); });
      });
      D.apkDropZone.addEventListener("drop", function (e) {
        var f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (f) setApkFile(f);
      });
    }
    if (D.apkInput) D.apkInput.addEventListener("change", function () {
      setApkFile(D.apkInput.files && D.apkInput.files[0]);
      D.apkInput.value = "";
    });
    if (D.scanApkBtn) D.scanApkBtn.addEventListener("click", scanApk);
    if (D.clearApkBtn) D.clearApkBtn.addEventListener("click", function () {
      S.apk = null;
      S.apkFile = null;
      D.apkFileName.textContent = "لسه مفيش ملف";
      D.apkError.hidden = true;
      D.apkResultLine.hidden = true;
      D.apkProgress.hidden = true;
      renderResults();
    });

    D.exportMd.addEventListener("click", exportReport);
    D.exportZip.addEventListener("click", exportZip);
    if (D.exportJson) D.exportJson.addEventListener("click", exportJsonReport);
    if (D.exportSettings) D.exportSettings.addEventListener("click", exportSettings);
    if (D.importSettings) D.importSettings.addEventListener("click", function () { D.settingsInput.click(); });
    if (D.settingsInput) D.settingsInput.addEventListener("change", function () {
      importSettingsFile(D.settingsInput.files && D.settingsInput.files[0]);
      D.settingsInput.value = "";
    });
    if (D.clearHistory) D.clearHistory.addEventListener("click", clearHistory);

    D.modalAfter.addEventListener("input", updateDiff);
    D.modalApply.addEventListener("click", confirmApply);
    D.modalCancel.addEventListener("click", closeModal);
    D.modalClose.addEventListener("click", closeModal);
    D.overlay.addEventListener("click", function (e) { if (e.target === D.overlay) closeModal(); });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && !D.overlay.hidden) closeModal();
    });

    D.rulesFilter.addEventListener("input", renderRules);
  }

  function cache() {
    ["toast", "rulesMeta", "pasteBox", "singleName", "addPaste", "clearPaste", "fileInput", "dropZone",
      "filesList", "filesEmpty", "filesCount", "aiToggle", "aiConsent", "aiConsentRow", "scanBtn", "clearFilesBtn", "scanProgress",
      "scanProgressText", "scanBar", "urlInput", "consent", "scanUrlBtn", "rescanUrlBtn", "urlProgress",
      "urlBar", "urlProgressText", "urlError", "urlResultLine", "urlAiConsent", "resEmpty", "resBody", "counts", "aiLine",
      "urlLine", "verifyLine", "fSeverity", "fCategory", "fStatus", "fFile", "fQuery", "issueList",
      "issuesEmpty", "urlVerifyCard", "urlHeadersCard", "exportMd", "exportZip", "zipHint", "rescanBtn", "overlay",
      "modalTitle", "modalSub", "modalBefore", "modalAfter", "modalDiff", "modalWarn", "modalApply",
      "modalCancel", "modalClose", "navCount", "rulesInfo", "rulesFilter", "rulesList",
      "pickFolder", "folderInput", "skipLine", "skipMore", "exportSettings", "importSettings", "settingsInput", "settingsLine",
      "exportJson", "historyList", "historyEmpty", "clearHistory",
      "priorityCard", "priorityMeta", "startHere", "prioList",
      "depCard", "depCount", "depLine", "depManifests", "scaBtn", "scaLine", "depList",
      "domainCard", "domainMeta", "domainList",
      "apkCard", "apkMeta", "apkInfo", "apkPerms", "apkLibs",
      "apkDropZone", "apkInput", "apkFileName", "scanApkBtn", "clearApkBtn",
      "apkProgress", "apkBar", "apkProgressText", "apkError", "apkResultLine"
    ].forEach(function (id) { D[id] = $(id); });
  }

  cache();
  bindGlobalErrors();
  bind();
  renderFiles();
  renderResults();
  renderHistory();
  loadRules();
  registerSw();

  window.FahesApp = { state: S, startScan: startScan, scanUrl: scanUrl, scanApk: scanApk, setApkFile: setApkFile, openApply: openApply, confirmApply: confirmApply, renderResults: renderResults };
})();
